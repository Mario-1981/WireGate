import { x25519 } from '@noble/curves/ed25519.js';
import type { ServerSecrets, ServerSettings, WireGuardClient } from '../types/wireguard';

function bytesToBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

/**
 * Generates a cryptographically valid WireGuard Curve25519 keypair (44-char base64).
 */
export function generateWireGuardKeypair(): { privateKey: string; publicKey: string } {
  const { secretKey, publicKey } = x25519.keygen();
  return {
    privateKey: bytesToBase64(secretKey),
    publicKey: bytesToBase64(publicKey),
  };
}

/**
 * Generates a 32-byte random WireGuard PresharedKey (44-char base64).
 */
export function generatePresharedKey(): string {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  return bytesToBase64(bytes);
}

/**
 * Computes client IPv4 address from server CIDR (e.g. "10.8.0.0/24") and host offset.
 */
export function computeClientIpv4(ipv4Cidr: string, hostOffset: number): string {
  const baseIp = ipv4Cidr.split('/')[0]?.trim() || '10.8.0.0';
  const octets = baseIp.split('.').map((n) => parseInt(n, 10));
  if (octets.length !== 4 || octets.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return `10.8.0.${hostOffset}`;
  }
  return `${octets[0]}.${octets[1]}.${octets[2]}.${Math.min(254, Math.max(2, hostOffset))}`;
}

/**
 * Computes server gateway IPv4 CIDR (e.g. "10.8.0.1/24") from configured ipv4Cidr.
 */
export function computeServerIpv4(ipv4Cidr: string): string {
  const [baseIp, prefix] = ipv4Cidr.split('/');
  const octets = (baseIp || '10.8.0.0').trim().split('.').map((n) => parseInt(n, 10));
  const mask = prefix?.trim() || '24';
  if (octets.length !== 4 || octets.some((n) => Number.isNaN(n))) {
    return '10.8.0.1/24';
  }
  return `${octets[0]}.${octets[1]}.${octets[2]}.1/${mask}`;
}

/**
 * Computes client IPv6 ULA address from server IPv6 CIDR (e.g. "fd00:8::/64") and host offset.
 */
export function computeClientIpv6(ipv6Cidr: string, hostOffset: number): string {
  const base = ipv6Cidr.split('/')[0]?.trim() || 'fd00:8::';
  const clean = base.endsWith('::') ? base : `${base.replace(/:+$/, '')}::`;
  return `${clean}${hostOffset.toString(16)}`;
}

export function isValidIpv6UlaCidr(cidr: string): boolean {
  const parts = cidr.trim().split('/');
  if (parts.length !== 2) return false;
  const [addr, prefixStr] = parts;
  if (!/^fd[0-9a-f]{2}:/i.test(addr)) return false;
  if (!/^\d+$/.test(prefixStr)) return false;
  const prefix = parseInt(prefixStr, 10);
  if (prefix < 8 || prefix > 128) return false;
  const doubleColonCount = (addr.match(/::/g) || []).length;
  if (doubleColonCount > 1 || addr.includes(':::')) return false;
  const segments = addr.split(':').filter((s) => s.length > 0);
  if (segments.length === 0 || segments.length > 8) return false;
  return segments.every((seg) => /^[0-9a-f]{1,4}$/i.test(seg));
}

export function parseIpv6SubnetList(raw: string): string[] {
  return raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

export function suggestNextIpv6Subnet(
  delegationPrefix: string,
  clients: Array<{ ipv6RoutedSubnets?: string }>
): string {
  const addrPart = (delegationPrefix.split('/')[0] || 'fd00:8:1::').replace(/:+$/, '');
  const hextets = addrPart.split(':').filter(Boolean);
  while (hextets.length < 3) {
    hextets.push('0');
  }
  const baseThree = hextets.slice(0, 3).join(':');

  const used = new Set<string>();
  for (const client of clients) {
    for (const subnet of parseIpv6SubnetList(client.ipv6RoutedSubnets || '')) {
      used.add(subnet.toLowerCase());
    }
  }

  for (let idx = 1; idx <= 65534; idx++) {
    const candidate = `${baseThree}:${idx.toString(16)}::/64`;
    if (!used.has(candidate.toLowerCase())) {
      return candidate;
    }
  }
  return `${baseThree}:1::/64`;
}

export function buildNatHooks(params: {
  ipv4Cidr: string;
  ipv6Enabled: boolean;
  ipv6Cidr: string;
  ipv6DelegationPrefix: string;
  ipv6Nat66Enabled: boolean;
  wanInterface: string;
}): { postUp: string; postDown: string } {
  const wan = (params.wanInterface || 'eth0').trim() || 'eth0';
  const ipv4 = (params.ipv4Cidr || '10.8.0.0/24').trim();
  const ipv6 = (params.ipv6Cidr || 'fd00:8::/64').trim();
  const deleg = (params.ipv6DelegationPrefix || 'fd00:8:1::/48').trim();

  const upParts: string[] = [
    params.ipv6Enabled
      ? 'sysctl -w net.ipv4.ip_forward=1 net.ipv6.conf.all.forwarding=1'
      : 'sysctl -w net.ipv4.ip_forward=1',
    `iptables -A FORWARD -i %i -j ACCEPT; iptables -A FORWARD -o %i -j ACCEPT`,
    `iptables -t nat -A POSTROUTING -s ${ipv4} -o ${wan} -j MASQUERADE`,
  ];

  const downParts: string[] = [
    `iptables -D FORWARD -i %i -j ACCEPT; iptables -D FORWARD -o %i -j ACCEPT`,
    `iptables -t nat -D POSTROUTING -s ${ipv4} -o ${wan} -j MASQUERADE`,
  ];

  if (params.ipv6Enabled && params.ipv6Nat66Enabled) {
    upParts.push(`ip6tables -A FORWARD -i %i -j ACCEPT; ip6tables -A FORWARD -o %i -j ACCEPT`);
    upParts.push(`ip6tables -t nat -A POSTROUTING -s ${ipv6} -o ${wan} -j MASQUERADE`);
    downParts.push(`ip6tables -D FORWARD -i %i -j ACCEPT; ip6tables -D FORWARD -o %i -j ACCEPT`);
    downParts.push(`ip6tables -t nat -D POSTROUTING -s ${ipv6} -o ${wan} -j MASQUERADE`);

    if (deleg && deleg.toLowerCase() !== ipv6.toLowerCase()) {
      upParts.push(`ip6tables -t nat -A POSTROUTING -s ${deleg} -o ${wan} -j MASQUERADE`);
      downParts.push(`ip6tables -t nat -D POSTROUTING -s ${deleg} -o ${wan} -j MASQUERADE`);
    }
  }

  return {
    postUp: upParts.join('; '),
    postDown: downParts.join('; '),
  };
}

/**
 * Builds the WireGuard client .conf file content (used for download and QR code).
 */
export function buildClientConfig(
  client: WireGuardClient,
  server: ServerSettings
): string {
  const addresses = [`${client.ipv4Address}/32`];
  if (server.ipv6Enabled && client.ipv6Address) {
    addresses.push(`${client.ipv6Address}/128`);
  }

  const routedSubnets = parseIpv6SubnetList(client.ipv6RoutedSubnets || '');
  const lines: string[] = [
    `# WireGate Client: ${client.name}`,
    `# Besitzer: ${client.ownerEmail}`,
  ];
  if (routedSubnets.length > 0) {
    lines.push(`# Delegierte IPv6-Subnetze (Server-seitig geroutet + NAT66): ${routedSubnets.join(', ')}`);
  }

  lines.push('[Interface]');
  lines.push(`PrivateKey = ${client.privateKey}`);
  lines.push(`Address = ${addresses.join(', ')}`);

  if (client.dns.trim()) {
    lines.push(`DNS = ${client.dns.trim()}`);
  }
  if (server.mtu > 0) {
    lines.push(`MTU = ${server.mtu}`);
  }

  lines.push('');
  lines.push('[Peer]');
  lines.push(`PublicKey = ${server.serverPublicKey}`);
  if (client.presharedKey) {
    lines.push(`PresharedKey = ${client.presharedKey}`);
  }
  lines.push(`AllowedIPs = ${client.allowedIPs.trim()}`);
  lines.push(`Endpoint = ${server.endpoint.trim()}:${server.listenPort}`);
  if (client.persistentKeepalive > 0) {
    lines.push(`PersistentKeepalive = ${client.persistentKeepalive}`);
  }

  return `${lines.join('\n')}\n`;
}

/**
 * Builds the full WireGuard server wg0.conf file content for Admins (including NAT66 & routed client IPv6 subnets).
 */
export function buildServerConfig(
  server: ServerSettings,
  secrets: ServerSecrets | null,
  clients: WireGuardClient[]
): string {
  const addresses = [computeServerIpv4(server.ipv4Cidr)];
  if (server.ipv6Enabled && server.ipv6Cidr) {
    const base6 = server.ipv6Cidr.split('/')[0]?.trim() || 'fd00:8::';
    const mask6 = server.ipv6Cidr.split('/')[1]?.trim() || '64';
    const clean6 = base6.endsWith('::') ? `${base6}1` : `${base6.replace(/:+$/, '')}::1`;
    addresses.push(`${clean6}/${mask6}`);
  }

  const lines: string[] = [
    `# WireGate Server Configuration (${server.interfaceName})`,
    server.ipv6Enabled && server.ipv6Nat66Enabled
      ? `# IPv6 ULA (${server.ipv6Cidr}) + NAT66 -> WAN (${server.wanInterface || 'eth0'})`
      : '# IPv4 Tunneling',
    '[Interface]',
    `PrivateKey = ${secrets?.serverPrivateKey || '<SERVER_PRIVATE_KEY>'}`,
    `Address = ${addresses.join(', ')}`,
    `ListenPort = ${server.listenPort}`,
  ];

  if (server.mtu > 0) {
    lines.push(`MTU = ${server.mtu}`);
  }
  if (secrets?.postUp?.trim()) {
    lines.push(`PostUp = ${secrets.postUp.trim()}`);
  }
  if (secrets?.postDown?.trim()) {
    lines.push(`PostDown = ${secrets.postDown.trim()}`);
  }

  const activeClients = clients.filter((c) => c.enabled);
  for (const client of activeClients) {
    const allowed = [`${client.ipv4Address}/32`];
    if (server.ipv6Enabled && client.ipv6Address) {
      allowed.push(`${client.ipv6Address}/128`);
    }
    const routedSubnets = server.ipv6Enabled
      ? parseIpv6SubnetList(client.ipv6RoutedSubnets || '')
      : [];
    for (const subnet of routedSubnets) {
      if (!allowed.includes(subnet)) {
        allowed.push(subnet);
      }
    }

    lines.push('');
    lines.push(
      `# Client: ${client.name} (${client.ownerEmail})${
        routedSubnets.length > 0 ? ` | IPv6-Subnetz: ${routedSubnets.join(', ')}` : ''
      }`
    );
    lines.push('[Peer]');
    lines.push(`PublicKey = ${client.publicKey}`);
    if (client.presharedKey) {
      lines.push(`PresharedKey = ${client.presharedKey}`);
    }
    lines.push(`AllowedIPs = ${allowed.join(', ')}`);
  }

  return `${lines.join('\n')}\n`;
}

export function triggerFileDownload(filename: string, content: string): void {
  const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}

export function sanitizeFilename(name: string): string {
  const clean = name
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '-')
    .replace(/^-+|-+$/g, '');
  return clean || 'wireguard-client';
}

export function generateSafeDocId(prefix = 'id'): string {
  const rand = crypto.getRandomValues(new Uint8Array(8));
  const hex = Array.from(rand, (b) => b.toString(16).padStart(2, '0')).join('');
  return `${prefix}_${Date.now().toString(36)}_${hex}`;
}

export function formatGermanDate(
  dateInput: string | Date | { toDate?: () => Date } | null | undefined
): string {
  if (!dateInput) return '—';
  let date: Date;
  if (typeof dateInput === 'string') {
    date = new Date(dateInput);
  } else if (typeof (dateInput as { toDate?: () => Date }).toDate === 'function') {
    date = (dateInput as { toDate: () => Date }).toDate();
  } else {
    date = dateInput as Date;
  }
  if (!(date instanceof Date) || Number.isNaN(date.getTime())) return '—';
  return new Intl.DateTimeFormat('de-DE', {
    day: '2-digit',
    month: '2-digit',
    year: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
  }).format(date);
}
