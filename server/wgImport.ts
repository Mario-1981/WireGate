import { x25519 } from '@noble/curves/ed25519.js';
import {
  buildNatHooks,
  computeClientIpv4,
  formatBigIntToIpv6,
  formatUint32ToIpv4,
  generateSafeId,
  parseIpv4CidrRange,
  parseIpv4ToUint32,
  parseIpv6CidrRange,
  parseIpv6ToBigInt,
  type StoredClient,
  type StoredUser,
  type WireGateDatabase,
} from './store.ts';

const MAX_WG_CONF_BYTES = 262_144;
const WG_KEY_RE = /^[A-Za-z0-9+/]{42,43}=$/;
const IFACE_NAME_RE = /^[a-zA-Z0-9_-]{1,15}$/;
const WAN_IFACE_RE = /^[a-zA-Z0-9._-]{1,15}$/;

export interface ParsedWgPeer {
  name: string;
  publicKey: string;
  presharedKey: string;
  ipv4Address: string;
  ipv4RoutedSubnets: string;
  ipv6Address: string;
  ipv6RoutedSubnets: string;
  hostOffset: number;
  persistentKeepalive: number | null;
  notes: string;
}

export interface WgImportPreview {
  interfaceName: string;
  serverPublicKey: string;
  listenPort: number;
  mtu: number;
  dns: string;
  ipv4Cidr: string;
  ipv6Enabled: boolean;
  ipv6Cidr: string;
  ipv6Nat66Enabled: boolean;
  wanInterface: string;
  detectedWanInterface: string | null;
  originalPostUp: string[];
  originalPostDown: string[];
  generatedPostUp: string;
  generatedPostDown: string;
  peers: Array<{
    name: string;
    publicKeyPreview: string;
    hasPresharedKey: boolean;
    ipv4Address: string;
    ipv4RoutedSubnets: string;
    ipv6Address: string;
    ipv6RoutedSubnets: string;
  }>;
  warnings: string[];
}

export interface ParsedWgImportResult {
  serverPrivateKey: string;
  serverPublicKey: string;
  interfaceName: string;
  listenPort: number;
  mtu: number;
  dns: string;
  ipv4Cidr: string;
  ipv6Enabled: boolean;
  ipv6Cidr: string;
  ipv6Nat66Enabled: boolean;
  wanInterface: string;
  detectedWanInterface: string | null;
  originalPostUp: string[];
  originalPostDown: string[];
  generatedPostUp: string;
  generatedPostDown: string;
  peers: ParsedWgPeer[];
  nextHostOffset: number;
  releasedOffsets: number[];
  warnings: string[];
  preview: WgImportPreview;
}

export function isValidWgKey(raw: string): boolean {
  const trimmed = raw.trim();
  if (!WG_KEY_RE.test(trimmed)) return false;
  try {
    return Buffer.from(trimmed, 'base64').length === 32;
  } catch {
    return false;
  }
}

export function deriveWgPublicKey(privateKeyB64: string): string | null {
  if (!isValidWgKey(privateKeyB64)) return null;
  try {
    const secretBytes = new Uint8Array(Buffer.from(privateKeyB64.trim(), 'base64'));
    if (secretBytes.length !== 32) return null;
    const pubBytes = x25519.getPublicKey(secretBytes);
    return Buffer.from(pubBytes).toString('base64');
  } catch {
    return null;
  }
}

export function sanitizeWgInterfaceName(raw?: string): string {
  if (!raw || typeof raw !== 'string') return 'wg0';
  const stripped = raw
    .trim()
    .replace(/^.*[\\/]/, '')
    .replace(/\.conf$/i, '')
    .replace(/[^a-zA-Z0-9_-]/g, '')
    .slice(0, 15);
  return stripped && IFACE_NAME_RE.test(stripped) ? stripped : 'wg0';
}

export function sanitizeWanInterface(raw?: string): string | null {
  if (!raw || typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed === '%i' || !WAN_IFACE_RE.test(trimmed)) return null;
  return trimmed;
}

function detectWanInterfaceFromHooks(hooks: string[]): string | null {
  for (const line of hooks) {
    // Match "-o <iface>" typically used in iptables/ip6tables MASQUERADE or FORWARD rules
    const matches = line.matchAll(/(?:^|\s)-o\s+([a-zA-Z0-9._-]{1,15})(?:\s|;|$)/g);
    for (const m of matches) {
      const candidate = m[1];
      if (!candidate || candidate === '%i' || candidate === 'lo' || candidate.startsWith('wg')) {
        continue;
      }
      if (WAN_IFACE_RE.test(candidate)) {
        return candidate;
      }
    }
    // Also check nftables "oifname <iface>"
    const nftMatches = line.matchAll(/oifname\s+"?([a-zA-Z0-9._-]{1,15})"?/g);
    for (const m of nftMatches) {
      const candidate = m[1];
      if (!candidate || candidate === '%i' || candidate === 'lo' || candidate.startsWith('wg')) {
        continue;
      }
      if (WAN_IFACE_RE.test(candidate)) {
        return candidate;
      }
    }
  }
  return null;
}

function extractPeerNameFromComments(comments: string[], fallbackIndex: number): string {
  for (let i = comments.length - 1; i >= 0; i--) {
    const raw = comments[i].trim();
    if (!raw) continue;

    // PiVPN format: "### begin Alice ###"
    const pivpn = raw.match(/^#+\s*begin\s+(.+?)\s*#*$/i);
    if (pivpn?.[1]?.trim()) {
      return pivpn[1].trim().slice(0, 64);
    }

    // Ignore PiVPN end markers or pure separator lines
    if (/^#+\s*end\s+/i.test(raw) || /^[#=\-_*~\s]+$/.test(raw)) {
      continue;
    }

    const stripped = raw.replace(/^#+\s*/, '').trim();
    if (!stripped) continue;

    // WireGate format: "Client: MacBook Pro (user@example.com) | Subnetz: ..."
    const wgGate = stripped.match(/^(?:Client|Peer|Name|Friendly\s*Name|Device|User)\s*[:=]\s*(.+)$/i);
    if (wgGate?.[1]) {
      const cleaned = wgGate[1]
        .split('|')[0]
        .replace(/\([^)]*@[^)]*\)\s*$/, '')
        .trim();
      if (cleaned) return cleaned.slice(0, 64);
    }

    // Ignore commented-out WireGuard directives like "# Endpoint = ..." or "# PresharedKey = ..."
    if (/^(?:PublicKey|PrivateKey|PresharedKey|AllowedIPs|Endpoint|PersistentKeepalive|Address|ListenPort|PostUp|PostDown|DNS|MTU)\s*=/i.test(stripped)) {
      continue;
    }

    return stripped.slice(0, 64);
  }
  return `Imported Peer ${fallbackIndex}`;
}

export function parseWgServerConf(
  rawConf: string,
  options?: {
    filename?: string;
    wanInterfaceOverride?: string;
    interfaceNameOverride?: string;
    ipv4DelegationPrefix?: string;
    ipv6DelegationPrefix?: string;
    defaultDns?: string;
  }
): { ok: true; data: ParsedWgImportResult } | { ok: false; error: string } {
  if (typeof rawConf !== 'string' || !rawConf.trim()) {
    return { ok: false, error: 'Bitte lade eine gültige wg.conf-Datei hoch oder füge ihren Inhalt ein.' };
  }
  if (Buffer.byteLength(rawConf, 'utf-8') > MAX_WG_CONF_BYTES) {
    return { ok: false, error: 'Die Konfigurationsdatei überschreitet das Maximum von 256 KB.' };
  }

  const lines = rawConf.replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n');
  let currentSection: 'none' | 'interface' | 'peer' = 'none';
  let sawInterface = false;

  const ifaceFields = new Map<string, string[]>();
  const rawPeers: Array<{ comments: string[]; fields: Map<string, string[]> }> = [];
  let pendingComments: string[] = [];
  let activePeer: { comments: string[]; fields: Map<string, string[]> } | null = null;

  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed) {
      if (currentSection !== 'peer') {
        // Keep nearby comments right before [Peer], reset stale blocks separated by multiple blank lines
        if (pendingComments.length > 4) pendingComments = [];
      }
      continue;
    }

    if (trimmed.startsWith('#') || trimmed.startsWith(';')) {
      pendingComments.push(trimmed);
      if (pendingComments.length > 8) {
        pendingComments = pendingComments.slice(-8);
      }
      continue;
    }

    const sectionMatch = trimmed.match(/^\[([A-Za-z0-9_-]+)\]$/);
    if (sectionMatch) {
      const sec = sectionMatch[1].toLowerCase();
      if (sec === 'interface') {
        currentSection = 'interface';
        sawInterface = true;
        activePeer = null;
        pendingComments = [];
      } else if (sec === 'peer') {
        currentSection = 'peer';
        activePeer = { comments: [...pendingComments], fields: new Map() };
        rawPeers.push(activePeer);
        pendingComments = [];
      } else {
        currentSection = 'none';
        activePeer = null;
        pendingComments = [];
      }
      continue;
    }

    const eqIdx = trimmed.indexOf('=');
    if (eqIdx === -1) continue;

    const key = trimmed.slice(0, eqIdx).trim().toLowerCase();
    // Strip trailing inline comments ONLY when preceded by whitespace + '#'
    let value = trimmed.slice(eqIdx + 1).trim();
    if (key !== 'postup' && key !== 'postdown' && key !== 'preup' && key !== 'predown') {
      const hashIdx = value.indexOf(' #');
      if (hashIdx !== -1) {
        value = value.slice(0, hashIdx).trim();
      }
    }

    if (!key || !value) continue;

    if (currentSection === 'interface') {
      const existing = ifaceFields.get(key) || [];
      existing.push(value);
      ifaceFields.set(key, existing);
      pendingComments = [];
    } else if (currentSection === 'peer' && activePeer) {
      const existing = activePeer.fields.get(key) || [];
      existing.push(value);
      activePeer.fields.set(key, existing);
      pendingComments = [];
    }
  }

  if (!sawInterface) {
    return {
      ok: false,
      error: 'Kein [Interface]-Abschnitt in der Datei gefunden. Bitte eine gültige WireGuard-Serverkonfiguration (wg0.conf) angeben.',
    };
  }

  const serverPrivateKey = (ifaceFields.get('privatekey')?.[0] || '').trim();
  if (!serverPrivateKey) {
    return {
      ok: false,
      error: 'Im Abschnitt [Interface] fehlt der Server-PrivateKey.',
    };
  }
  const serverPublicKey = deriveWgPublicKey(serverPrivateKey);
  if (!serverPublicKey) {
    return {
      ok: false,
      error: 'Der PrivateKey im Abschnitt [Interface] ist kein gültiger WireGuard-Schlüssel (32 Byte Base64).',
    };
  }

  const warnings: string[] = [];

  // Parse Address entries (IPv4 + optional IPv6)
  const rawAddresses = (ifaceFields.get('address') || [])
    .flatMap((line) => line.split(','))
    .map((s) => s.trim())
    .filter(Boolean);

  let ipv4Cidr = '10.8.0.0/24';
  let foundIpv4 = false;
  let ipv6Cidr = 'fd00:8::/64';
  let ipv6Enabled = false;

  for (const addr of rawAddresses) {
    if (addr.includes(':')) {
      const withPrefix = addr.includes('/') ? addr : `${addr}/64`;
      const parsed6 = parseIpv6CidrRange(withPrefix);
      if (parsed6 && !ipv6Enabled) {
        ipv6Cidr = `${formatBigIntToIpv6(parsed6.network)}/${parsed6.prefix}`;
        ipv6Enabled = true;
      }
    } else {
      const withPrefix = addr.includes('/') ? addr : `${addr}/24`;
      const parsed4 = parseIpv4CidrRange(withPrefix);
      if (parsed4 && !foundIpv4) {
        ipv4Cidr = `${formatUint32ToIpv4(parsed4.network)}/${parsed4.prefix}`;
        foundIpv4 = true;
      }
    }
  }

  if (!foundIpv4) {
    warnings.push(
      'Keine IPv4-Adresse im Abschnitt [Interface] gefunden — Standard-Subnetz 10.8.0.0/24 wird verwendet.'
    );
  }

  // ListenPort
  let listenPort = 51820;
  const rawPort = ifaceFields.get('listenport')?.[0];
  if (rawPort) {
    const numPort = Number(rawPort);
    if (Number.isInteger(numPort) && numPort >= 1 && numPort <= 65535) {
      listenPort = numPort;
    } else {
      warnings.push(`Ungültiger ListenPort "${rawPort}" wurde auf 51820 zurückgesetzt.`);
    }
  }

  // MTU
  let mtu = 1420;
  const rawMtu = ifaceFields.get('mtu')?.[0];
  if (rawMtu) {
    const numMtu = Number(rawMtu);
    if (Number.isInteger(numMtu) && numMtu >= 1280 && numMtu <= 1500) {
      mtu = numMtu;
    } else {
      warnings.push(`Ungültige MTU "${rawMtu}" wurde auf 1420 zurückgesetzt.`);
    }
  }

  // DNS (optional)
  const rawDns = (ifaceFields.get('dns') || [])
    .flatMap((line) => line.split(','))
    .map((s) => s.trim())
    .filter(Boolean)
    .join(', ')
    .slice(0, 120);
  const dns = rawDns || options?.defaultDns || (ipv6Enabled ? '1.1.1.1, 2606:4700:4700::1111' : '1.1.1.1');

  // Interface name from override or filename
  const interfaceName = sanitizeWgInterfaceName(options?.interfaceNameOverride || options?.filename || 'wg0');

  // Inspect old PostUp / PostDown ONLY to extract WAN interface & IPv6 NAT hint (never execute or copy raw commands)
  const originalPostUp = ifaceFields.get('postup') || [];
  const originalPostDown = ifaceFields.get('postdown') || [];
  const allOldHooks = [...originalPostUp, ...originalPostDown];
  const detectedWanInterface = detectWanInterfaceFromHooks(allOldHooks);
  const wanInterface =
    sanitizeWanInterface(options?.wanInterfaceOverride) || detectedWanInterface || 'eth0';
  const ipv6Nat66Enabled = ipv6Enabled;

  if (originalPostUp.length > 0 || originalPostDown.length > 0) {
    warnings.push(
      `Alte PostUp/PostDown-Regeln (${originalPostUp.length} PostUp, ${originalPostDown.length} PostDown) werden aus Sicherheits- und NAT-Stabilitätsgründen automatisch durch saubere WireGate-NAT-Regeln (WAN: ${wanInterface}) ersetzt.`
    );
  }

  const ipv4DelegationPrefix = options?.ipv4DelegationPrefix || '10.100.0.0/16';
  const ipv6DelegationPrefix = options?.ipv6DelegationPrefix || 'fd00:8:1::/48';
  const generatedHooks = buildNatHooks({
    ipv4Cidr,
    ipv4DelegationPrefix,
    ipv6Enabled,
    ipv6Cidr,
    ipv6DelegationPrefix,
    ipv6Nat66Enabled,
    wanInterface,
  });

  // Parse all [Peer] sections
  const tunnelIpv4Range = parseIpv4CidrRange(ipv4Cidr);
  const seenPublicKeys = new Set<string>();
  const usedOffsets = new Set<number>([1]);
  const parsedPeers: ParsedWgPeer[] = [];

  for (let i = 0; i < rawPeers.length; i++) {
    const rawPeer = rawPeers[i];
    const peerPub = (rawPeer.fields.get('publickey')?.[0] || '').trim();
    const peerName = extractPeerNameFromComments(rawPeer.comments, i + 1);

    if (!peerPub || !isValidWgKey(peerPub)) {
      warnings.push(`Peer #${i + 1} ("${peerName}") übersprungen: ungültiger oder fehlender PublicKey.`);
      continue;
    }
    if (seenPublicKeys.has(peerPub)) {
      warnings.push(`Peer "${peerName}" übersprungen: doppelter PublicKey.`);
      continue;
    }
    seenPublicKeys.add(peerPub);

    const rawPsk = (rawPeer.fields.get('presharedkey')?.[0] || '').trim();
    let presharedKey = '';
    if (rawPsk) {
      if (isValidWgKey(rawPsk)) {
        presharedKey = rawPsk;
      } else {
        warnings.push(`Peer "${peerName}": ungültiger PresharedKey ignoriert.`);
      }
    }

    const allowedEntries = (rawPeer.fields.get('allowedips') || [])
      .flatMap((line) => line.split(','))
      .map((s) => s.trim())
      .filter(Boolean);

    let ipv4Address = '';
    const ipv4Routed: string[] = [];
    let ipv6Address = '';
    const ipv6Routed: string[] = [];

    for (const entry of allowedEntries) {
      if (entry.includes(':')) {
        const hasMask = entry.includes('/');
        const [ipPart, maskPart] = entry.split('/');
        const mask = hasMask ? Number(maskPart) : 128;
        const parsedIp6 = parseIpv6ToBigInt(ipPart);
        if (parsedIp6 === null || !Number.isInteger(mask) || mask < 0 || mask > 128) continue;

        if (mask === 128 && !ipv6Address) {
          ipv6Address = formatBigIntToIpv6(parsedIp6);
        } else {
          const range6 = parseIpv6CidrRange(`${ipPart}/${mask}`);
          if (range6) {
            const canonical = `${formatBigIntToIpv6(range6.network)}/${range6.prefix}`;
            if (!ipv6Routed.includes(canonical)) ipv6Routed.push(canonical);
          }
        }
      } else {
        const hasMask = entry.includes('/');
        const [ipPart, maskPart] = entry.split('/');
        const mask = hasMask ? Number(maskPart) : 32;
        const parsedIp4 = parseIpv4ToUint32(ipPart);
        if (parsedIp4 === null || !Number.isInteger(mask) || mask < 0 || mask > 32) continue;

        if (mask === 32 && !ipv4Address) {
          ipv4Address = formatUint32ToIpv4(parsedIp4);
        } else {
          const range4 = parseIpv4CidrRange(`${ipPart}/${mask}`);
          if (range4) {
            const canonical = `${formatUint32ToIpv4(range4.network)}/${range4.prefix}`;
            if (!ipv4Routed.includes(canonical)) ipv4Routed.push(canonical);
          }
        }
      }
    }

    // Determine hostOffset within tunnel range (or allocate next available)
    let hostOffset = 0;
    if (ipv4Address && tunnelIpv4Range) {
      const ipUint = parseIpv4ToUint32(ipv4Address);
      if (
        ipUint !== null &&
        ipUint > tunnelIpv4Range.network &&
        ipUint < tunnelIpv4Range.end
      ) {
        const candidateOffset = ipUint - tunnelIpv4Range.network;
        if (candidateOffset >= 2 && candidateOffset <= 254 && !usedOffsets.has(candidateOffset)) {
          hostOffset = candidateOffset;
        }
      }
    }

    if (!hostOffset) {
      let nextCandidate = 2;
      while (usedOffsets.has(nextCandidate) && nextCandidate < 254) {
        nextCandidate += 1;
      }
      hostOffset = nextCandidate;
      if (!ipv4Address) {
        ipv4Address = computeClientIpv4(ipv4Cidr, hostOffset);
        warnings.push(
          `Peer "${peerName}" hatte keine IPv4 /32-Adresse — ${ipv4Address} wurde automatisch zugewiesen.`
        );
      }
    }
    usedOffsets.add(hostOffset);

    let persistentKeepalive: number | null = null;
    const rawKa = rawPeer.fields.get('persistentkeepalive')?.[0];
    if (rawKa !== undefined) {
      const numKa = Number(rawKa);
      if (Number.isInteger(numKa) && numKa >= 0 && numKa <= 300) {
        persistentKeepalive = numKa;
      }
    }

    const peerEndpoint = (rawPeer.fields.get('endpoint')?.[0] || '').trim();
    const noteParts = ['Aus wg.conf importiert'];
    if (peerEndpoint) {
      noteParts.push(`Endpoint: ${peerEndpoint.slice(0, 80)}`);
    }

    parsedPeers.push({
      name: peerName,
      publicKey: peerPub,
      presharedKey,
      ipv4Address,
      ipv4RoutedSubnets: ipv4Routed.join(', '),
      ipv6Address,
      ipv6RoutedSubnets: ipv6Routed.join(', '),
      hostOffset,
      persistentKeepalive,
      notes: noteParts.join(' · ').slice(0, 240),
    });
  }

  // Synchronize IP pool so future clients never collide with imported peer offsets
  const assignedClientOffsets = parsedPeers
    .map((p) => p.hostOffset)
    .filter((o) => o >= 2 && o <= 254);
  const maxOffset = assignedClientOffsets.length > 0 ? Math.max(...assignedClientOffsets) : 1;
  const nextHostOffset = Math.min(254, Math.max(2, maxOffset + 1));
  const releasedOffsets: number[] = [];
  for (let o = 2; o < nextHostOffset; o++) {
    if (!usedOffsets.has(o)) {
      releasedOffsets.push(o);
    }
  }

  const preview: WgImportPreview = {
    interfaceName,
    serverPublicKey,
    listenPort,
    mtu,
    dns,
    ipv4Cidr,
    ipv6Enabled,
    ipv6Cidr,
    ipv6Nat66Enabled,
    wanInterface,
    detectedWanInterface,
    originalPostUp,
    originalPostDown,
    generatedPostUp: generatedHooks.postUp,
    generatedPostDown: generatedHooks.postDown,
    peers: parsedPeers.map((p) => ({
      name: p.name,
      publicKeyPreview: `${p.publicKey.slice(0, 10)}…${p.publicKey.slice(-6)}`,
      hasPresharedKey: Boolean(p.presharedKey),
      ipv4Address: p.ipv4Address,
      ipv4RoutedSubnets: p.ipv4RoutedSubnets,
      ipv6Address: p.ipv6Address,
      ipv6RoutedSubnets: p.ipv6RoutedSubnets,
    })),
    warnings,
  };

  return {
    ok: true,
    data: {
      serverPrivateKey,
      serverPublicKey,
      interfaceName,
      listenPort,
      mtu,
      dns,
      ipv4Cidr,
      ipv6Enabled,
      ipv6Cidr,
      ipv6Nat66Enabled,
      wanInterface,
      detectedWanInterface,
      originalPostUp,
      originalPostDown,
      generatedPostUp: generatedHooks.postUp,
      generatedPostDown: generatedHooks.postDown,
      peers: parsedPeers,
      nextHostOffset,
      releasedOffsets,
      warnings,
      preview,
    },
  };
}

export function applyParsedWgConfToDb(
  db: WireGateDatabase,
  parsed: ParsedWgImportResult,
  owner: StoredUser,
  now: string
): StoredClient[] {
  db.serverSettings.interfaceName = parsed.interfaceName;
  db.serverSettings.serverPublicKey = parsed.serverPublicKey;
  db.serverSettings.listenPort = parsed.listenPort;
  db.serverSettings.mtu = parsed.mtu;
  db.serverSettings.dns = parsed.dns;
  db.serverSettings.ipv4Cidr = parsed.ipv4Cidr;
  db.serverSettings.ipv6Enabled = parsed.ipv6Enabled;
  db.serverSettings.ipv6Cidr = parsed.ipv6Cidr;
  db.serverSettings.ipv6Nat66Enabled = parsed.ipv6Nat66Enabled;
  db.serverSettings.wanInterface = parsed.wanInterface;
  db.serverSettings.defaultAllowedIPs = parsed.ipv6Enabled ? '0.0.0.0/0, ::/0' : '0.0.0.0/0';
  db.serverSettings.updatedBy = owner.uid;
  db.serverSettings.updatedAt = now;

  db.serverSecrets.serverPrivateKey = parsed.serverPrivateKey;
  db.serverSecrets.postUp = parsed.generatedPostUp;
  db.serverSecrets.postDown = parsed.generatedPostDown;
  db.serverSecrets.updatedBy = owner.uid;
  db.serverSecrets.updatedAt = now;

  const importedClients: StoredClient[] = parsed.peers.map((p) => ({
    id: generateSafeId('wg'),
    ownerId: owner.uid,
    ownerEmail: owner.email,
    ownerName: owner.displayName,
    name: p.name,
    enabled: true,
    hostOffset: p.hostOffset,
    ipv4Address: p.ipv4Address,
    ipv4RoutedSubnets: p.ipv4RoutedSubnets,
    ipv6Address: p.ipv6Address,
    ipv6RoutedSubnets: p.ipv6RoutedSubnets,
    publicKey: p.publicKey,
    privateKey: '',
    presharedKey: p.presharedKey,
    allowedIPs: db.serverSettings.defaultAllowedIPs,
    dns: db.serverSettings.dns,
    persistentKeepalive: p.persistentKeepalive ?? db.serverSettings.persistentKeepalive,
    notes: p.notes,
    transferRx: 0,
    transferTx: 0,
    createdAt: now,
    updatedAt: now,
  }));

  db.clients = importedClients;
  db.ipPool = {
    nextHostOffset: parsed.nextHostOffset,
    releasedOffsets: parsed.releasedOffsets,
    updatedAt: now,
  };

  return importedClients;
}
