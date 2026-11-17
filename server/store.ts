import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { x25519 } from '@noble/curves/ed25519.js';
import { fileURLToPath } from 'url';
import YAML from 'yaml';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DATA_DIR = process.env.WIREGATE_DATA_DIR
  ? path.resolve(process.env.WIREGATE_DATA_DIR)
  : path.resolve(__dirname, '..', 'data');
const DB_FILE = path.join(DATA_DIR, 'wiregate.json');
export const YAML_FILE = process.env.WIREGATE_CONFIG_YAML
  ? path.resolve(process.env.WIREGATE_CONFIG_YAML)
  : path.join(DATA_DIR, 'wiregate.yaml');

export type UserRole = 'admin' | 'user';
export type UserStatus = 'active' | 'suspended';

export interface StoredUser {
  uid: string;
  username: string;
  email: string;
  displayName: string;
  photoURL?: string;
  role: UserRole;
  status: UserStatus;
  maxConnections: number;
  ssoProvider: 'local' | 'google.com' | string;
  passwordHash?: string;
  passwordSalt?: string;
  mustChangePassword?: boolean;
  lastLoginAt: string;
  createdAt: string;
  updatedAt: string;
}

export interface PublicUserProfile {
  uid: string;
  username: string;
  email: string;
  displayName: string;
  photoURL?: string;
  role: UserRole;
  status: UserStatus;
  maxConnections: number;
  connectionCount: number;
  ssoProvider: string;
  mustChangePassword?: boolean;
  lastLoginAt: string;
  createdAt: string;
  updatedAt: string;
}

export interface StoredInvite {
  id: string;
  email: string;
  role: UserRole;
  maxConnections: number;
  claimed: boolean;
  createdBy: string;
  createdAt: string;
  updatedAt: string;
}

export interface StoredServerSettings {
  interfaceName: string;
  endpoint: string;
  listenPort: number;
  serverPublicKey: string;
  ipv4Cidr: string;
  ipv6Cidr: string;
  ipv6Enabled: boolean;
  ipv6DelegationPrefix: string;
  ipv6Nat66Enabled: boolean;
  wanInterface: string;
  dns: string;
  mtu: number;
  persistentKeepalive: number;
  defaultAllowedIPs: string;
  defaultConnectionLimit: number;
  ssoAllowedDomains: string;
  ssoAutoProvision: boolean;
  updatedBy: string;
  updatedAt: string;
}

export interface StoredServerSecrets {
  serverPrivateKey: string;
  postUp: string;
  postDown: string;
  ssoClientSecret: string;
  updatedBy: string;
  updatedAt: string;
}

export interface StoredAuthConfig {
  ssoEnabled: boolean;
  googleSsoEnabled: boolean;
  oidcEnabled: boolean;
  ssoProviderName: string;
  ssoIssuerUrl: string;
  ssoClientId: string;
  localAuthEnabled: boolean;
  localSelfRegisterEnabled: boolean;
  localMinPasswordLength: number;
  updatedBy: string;
  updatedAt: string;
}

export interface StoredIpPool {
  nextHostOffset: number;
  releasedOffsets: number[];
  updatedAt: string;
}

export interface StoredClient {
  id: string;
  ownerId: string;
  ownerEmail: string;
  ownerName: string;
  name: string;
  enabled: boolean;
  hostOffset: number;
  ipv4Address: string;
  ipv6Address: string;
  ipv6RoutedSubnets: string;
  publicKey: string;
  privateKey: string;
  presharedKey: string;
  allowedIPs: string;
  dns: string;
  persistentKeepalive: number;
  notes: string;
  transferRx: number;
  transferTx: number;
  createdAt: string;
  updatedAt: string;
}

export interface StoredAuditLog {
  id: string;
  actorUid: string;
  actorEmail: string;
  action: string;
  target: string;
  detail: string;
  createdAt: string;
}

export interface WireGateDatabase {
  sessionSecret: string;
  users: StoredUser[];
  invites: StoredInvite[];
  clients: StoredClient[];
  auditLogs: StoredAuditLog[];
  serverSettings: StoredServerSettings;
  serverSecrets: StoredServerSecrets;
  authConfig: StoredAuthConfig;
  ipPool: StoredIpPool;
}

export function generateSafeId(prefix = 'id'): string {
  return `${prefix}_${Date.now().toString(36)}_${crypto.randomBytes(6).toString('hex')}`;
}

export function generateKeypair(): { privateKey: string; publicKey: string } {
  const { secretKey, publicKey } = x25519.keygen();
  return {
    privateKey: Buffer.from(secretKey).toString('base64'),
    publicKey: Buffer.from(publicKey).toString('base64'),
  };
}

export function generatePresharedKey(): string {
  return crypto.randomBytes(32).toString('base64');
}

export function hashPassword(password: string): { salt: string; hash: string } {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(password, salt, 64).toString('hex');
  return { salt, hash: derived };
}

export function verifyPassword(password: string, salt?: string, expectedHash?: string): boolean {
  if (!salt || !expectedHash) return false;
  const derived = crypto.scryptSync(password, salt, 64);
  const expectedBuf = Buffer.from(expectedHash, 'hex');
  if (derived.length !== expectedBuf.length) return false;
  return crypto.timingSafeEqual(derived, expectedBuf);
}

export function computeClientIpv4(ipv4Cidr: string, hostOffset: number): string {
  const baseIp = ipv4Cidr.split('/')[0]?.trim() || '10.8.0.0';
  const octets = baseIp.split('.').map((n) => parseInt(n, 10));
  if (octets.length !== 4 || octets.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
    return `10.8.0.${hostOffset}`;
  }
  return `${octets[0]}.${octets[1]}.${octets[2]}.${Math.min(254, Math.max(2, hostOffset))}`;
}

export function computeClientIpv6(ipv6Cidr: string, hostOffset: number): string {
  const base = ipv6Cidr.split('/')[0]?.trim() || 'fd00:8::';
  const clean = base.endsWith('::') ? base : `${base.replace(/:+$/, '')}::`;
  return `${clean}${hostOffset.toString(16)}`;
}

export function parseIpv6ToBigInt(addr: string): bigint | null {
  const clean = addr.trim().toLowerCase();
  if (!clean || clean.includes('%')) return null;
  const doubleColonParts = clean.split('::');
  if (doubleColonParts.length > 2) return null;

  let groups: string[];
  if (doubleColonParts.length === 2) {
    const left = doubleColonParts[0] ? doubleColonParts[0].split(':') : [];
    const right = doubleColonParts[1] ? doubleColonParts[1].split(':') : [];
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    groups = [...left, ...Array(missing).fill('0'), ...right];
  } else {
    groups = clean.split(':');
    if (groups.length !== 8) return null;
  }

  let value = 0n;
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    value = (value << 16n) | BigInt(parseInt(g, 16));
  }
  return value;
}

export function formatBigIntToIpv6(val: bigint): string {
  const hextets: number[] = [];
  for (let i = 7; i >= 0; i--) {
    hextets.push(Number((val >> BigInt(i * 16)) & 0xffffn));
  }
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;
  for (let i = 0; i < 8; i++) {
    if (hextets[i] === 0) {
      if (curStart === -1) {
        curStart = i;
        curLen = 1;
      } else {
        curLen++;
      }
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  if (bestLen < 2) {
    return hextets.map((h) => h.toString(16)).join(':');
  }
  const left = hextets.slice(0, bestStart).map((h) => h.toString(16)).join(':');
  const right = hextets.slice(bestStart + bestLen).map((h) => h.toString(16)).join(':');
  return `${left}::${right}`;
}

export interface Ipv6CidrRange {
  prefix: number;
  addr: bigint;
  network: bigint;
  end: bigint;
  canonical: string;
  isAligned: boolean;
}

export function parseIpv6CidrRange(cidr: string): Ipv6CidrRange | null {
  const parts = cidr.trim().split('/');
  if (parts.length !== 2) return null;
  const [addrStr, prefixStr] = parts;
  if (!/^\d+$/.test(prefixStr)) return null;
  const prefix = parseInt(prefixStr, 10);
  if (prefix < 0 || prefix > 128) return null;
  const addr = parseIpv6ToBigInt(addrStr);
  if (addr === null) return null;

  const hostBits = BigInt(128 - prefix);
  const hostMask = (1n << hostBits) - 1n;
  const network = addr & ~hostMask;
  const end = network | hostMask;
  return {
    prefix,
    addr,
    network,
    end,
    canonical: `${formatBigIntToIpv6(network)}/${prefix}`,
    isAligned: addr === network,
  };
}

export function isValidIpv6UlaCidr(cidr: string): boolean {
  const range = parseIpv6CidrRange(cidr);
  if (!range) return false;
  if (range.prefix < 8 || range.prefix > 128) return false;
  return (range.addr >> 120n) === 0xfdn;
}

export function validateIpv6ClientSubnetCidr(cidr: string): {
  valid: boolean;
  canonical?: string;
  error?: string;
} {
  const range = parseIpv6CidrRange(cidr);
  if (!range || (range.addr >> 120n) !== 0xfdn) {
    return {
      valid: false,
      error: `Ungültiges IPv6 ULA-Subnetz "${cidr}". Erwartet wird ein fd...-Präfix (z. B. fd00:8:1:100::/56 oder fd00:8:1:1::/64).`,
    };
  }
  if (range.prefix < 56 || range.prefix > 64) {
    return {
      valid: false,
      error: `Subnetz "${cidr}" hat Präfixlänge /${range.prefix}. Erlaubt sind Präfixe von /56 bis /64.`,
    };
  }
  if (!range.isAligned) {
    return {
      valid: false,
      error: `Subnetz "${cidr}" ist für /${range.prefix} nicht ausgerichtet (Host-Bits gesetzt). Gültige Netzadresse wäre "${range.canonical}".`,
    };
  }
  return { valid: true, canonical: range.canonical };
}

export function parseIpv6SubnetList(raw: string): string[] {
  return raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

export function allocateNextIpv6Subnet(
  delegationPrefix: string,
  existingClients: Array<{ ipv6RoutedSubnets?: string }>,
  targetPrefixLength = 64
): string {
  const targetPrefix = Math.max(56, Math.min(64, Math.round(targetPrefixLength || 64)));
  const pool =
    parseIpv6CidrRange(delegationPrefix) || parseIpv6CidrRange('fd00:8:1::/48')!;
  const effectivePrefix = Math.max(targetPrefix, pool.prefix);

  const usedRanges: Array<{ start: bigint; end: bigint }> = [];
  for (const client of existingClients) {
    for (const subnet of parseIpv6SubnetList(client.ipv6RoutedSubnets || '')) {
      const r = parseIpv6CidrRange(subnet);
      if (r) {
        usedRanges.push({ start: r.network, end: r.end });
      }
    }
  }

  const blockSize = 1n << BigInt(128 - effectivePrefix);
  const totalBlocks = 1n << BigInt(effectivePrefix - pool.prefix);
  const maxCheck = totalBlocks > 65535n ? 65535n : totalBlocks;

  const tryIndices: bigint[] = [];
  if (totalBlocks > 1n) {
    for (let i = 1n; i < maxCheck; i++) {
      tryIndices.push(i);
    }
    tryIndices.push(0n);
  } else {
    tryIndices.push(0n);
  }

  for (const idx of tryIndices) {
    const start = pool.network + idx * blockSize;
    const end = start + blockSize - 1n;
    const overlaps = usedRanges.some((u) => start <= u.end && u.start <= end);
    if (!overlaps) {
      return `${formatBigIntToIpv6(start)}/${effectivePrefix}`;
    }
  }

  const fallback = totalBlocks > 1n ? pool.network + blockSize : pool.network;
  return `${formatBigIntToIpv6(fallback)}/${effectivePrefix}`;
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

function createInitialDatabase(): WireGateDatabase {
  const now = new Date().toISOString();
  const serverKeys = generateKeypair();

  const defaultIpv4Cidr = '10.8.0.0/24';
  const defaultIpv6Cidr = 'fd00:8::/64';
  const defaultDelegationPrefix = 'fd00:8:1::/48';
  const defaultWan = 'eth0';
  const hooks = buildNatHooks({
    ipv4Cidr: defaultIpv4Cidr,
    ipv6Enabled: true,
    ipv6Cidr: defaultIpv6Cidr,
    ipv6DelegationPrefix: defaultDelegationPrefix,
    ipv6Nat66Enabled: true,
    wanInterface: defaultWan,
  });

  return {
    sessionSecret: process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex'),
    users: [],
    invites: [],
    clients: [],
    auditLogs: [
      {
        id: generateSafeId('log'),
        actorUid: 'system',
        actorEmail: 'system@wiregate.local',
        action: 'SERVER_INITIALIZED',
        target: 'wiregate',
        detail:
          'WireGate initialisiert – Ersteinrichtung (Admin-Konto) über Einrichtungsassistent ausstehend',
        createdAt: now,
      },
    ],
    serverSettings: {
      interfaceName: 'wg0',
      endpoint: 'vpn.example.com',
      listenPort: 51820,
      serverPublicKey: serverKeys.publicKey,
      ipv4Cidr: defaultIpv4Cidr,
      ipv6Cidr: defaultIpv6Cidr,
      ipv6Enabled: true,
      ipv6DelegationPrefix: defaultDelegationPrefix,
      ipv6Nat66Enabled: true,
      wanInterface: defaultWan,
      dns: '1.1.1.1, 2606:4700:4700::1111',
      mtu: 1420,
      persistentKeepalive: 25,
      defaultAllowedIPs: '0.0.0.0/0, ::/0',
      defaultConnectionLimit: 4,
      ssoAllowedDomains: '',
      ssoAutoProvision: true,
      updatedBy: 'system',
      updatedAt: now,
    },
    serverSecrets: {
      serverPrivateKey: serverKeys.privateKey,
      postUp: hooks.postUp,
      postDown: hooks.postDown,
      ssoClientSecret: '',
      updatedBy: 'system',
      updatedAt: now,
    },
    authConfig: {
      ssoEnabled: false,
      googleSsoEnabled: true,
      oidcEnabled: false,
      ssoProviderName: 'Google Workspace / OIDC',
      ssoIssuerUrl: '',
      ssoClientId: '',
      localAuthEnabled: true,
      localSelfRegisterEnabled: false,
      localMinPasswordLength: 8,
      updatedBy: 'system',
      updatedAt: now,
    },
    ipPool: {
      nextHostOffset: 2,
      releasedOffsets: [],
      updatedAt: now,
    },
  };
}

export function isInitialSetupRequired(db: WireGateDatabase): boolean {
  return !db.users.some((u) => u.role === 'admin');
}

export interface WireGateYamlConfig {
  recovery?: {
    resetToSetup?: boolean;
    resetAdminToDefault?: boolean;
  };
  auth?: {
    localAuthEnabled?: boolean;
    localSelfRegisterEnabled?: boolean;
    localMinPasswordLength?: number;
    ssoEnabled?: boolean;
    googleSsoEnabled?: boolean;
    oidcEnabled?: boolean;
    ssoProviderName?: string;
    ssoIssuerUrl?: string;
    ssoClientId?: string;
    ssoClientSecret?: string;
    ssoAllowedDomains?: string;
    ssoAutoProvision?: boolean;
  };
  server?: {
    interfaceName?: string;
    endpoint?: string;
    listenPort?: number;
    ipv4Cidr?: string;
    ipv6Enabled?: boolean;
    ipv6Cidr?: string;
    ipv6DelegationPrefix?: string;
    ipv6Nat66Enabled?: boolean;
    wanInterface?: string;
    dns?: string;
    mtu?: number;
    persistentKeepalive?: number;
    defaultAllowedIPs?: string;
    defaultConnectionLimit?: number;
    postUp?: string;
    postDown?: string;
  };
}

let cachedDb: WireGateDatabase | null = null;
let lastYamlMtimeMs = 0;
let lastWrittenYamlContent = '';

export function renderWireGateYaml(db: WireGateDatabase): string {
  const payload = {
    recovery: {
      resetToSetup: false,
      resetAdminToDefault: false,
    },
    auth: {
      localAuthEnabled: db.authConfig.localAuthEnabled,
      localSelfRegisterEnabled: db.authConfig.localSelfRegisterEnabled,
      localMinPasswordLength: db.authConfig.localMinPasswordLength,
      ssoEnabled: db.authConfig.ssoEnabled,
      googleSsoEnabled: db.authConfig.googleSsoEnabled,
      oidcEnabled: db.authConfig.oidcEnabled,
      ssoProviderName: db.authConfig.ssoProviderName,
      ssoIssuerUrl: db.authConfig.ssoIssuerUrl,
      ssoClientId: db.authConfig.ssoClientId,
      ssoClientSecret: db.serverSecrets.ssoClientSecret,
      ssoAllowedDomains: db.serverSettings.ssoAllowedDomains,
      ssoAutoProvision: db.serverSettings.ssoAutoProvision,
    },
    server: {
      interfaceName: db.serverSettings.interfaceName,
      endpoint: db.serverSettings.endpoint,
      listenPort: db.serverSettings.listenPort,
      ipv4Cidr: db.serverSettings.ipv4Cidr,
      ipv6Enabled: db.serverSettings.ipv6Enabled,
      ipv6Cidr: db.serverSettings.ipv6Cidr,
      ipv6DelegationPrefix: db.serverSettings.ipv6DelegationPrefix,
      ipv6Nat66Enabled: db.serverSettings.ipv6Nat66Enabled,
      wanInterface: db.serverSettings.wanInterface,
      dns: db.serverSettings.dns,
      mtu: db.serverSettings.mtu,
      persistentKeepalive: db.serverSettings.persistentKeepalive,
      defaultAllowedIPs: db.serverSettings.defaultAllowedIPs,
      defaultConnectionLimit: db.serverSettings.defaultConnectionLimit,
      postUp: db.serverSecrets.postUp,
      postDown: db.serverSecrets.postDown,
    },
  };

  const header = [
    '# ============================================================================',
    '# WireGate Konfiguration (bidirektional synchronisiert mit der Web-Oberflaeche)',
    '# ============================================================================',
    '# Diese Datei kann direkt ueber die Linux-Konsole (z. B. nano / vim) bearbeitet',
    '# werden. Aenderungen werden automatisch bei der naechsten Anfrage uebernommen.',
    '#',
    '# NOTFALL-WIEDERHERSTELLUNG (wenn Admin-Zugang oder SSO ausgesperrt ist):',
    '#   1. Setze recovery.resetToSetup auf true -> oeffnet den',
    '#      Einrichtungsassistenten erneut, um ein neues Admin-Konto festzulegen',
    '#      (bestehende WireGuard-Clients bleiben erhalten).',
    '#   2. Oder setze recovery.resetAdminToDefault auf true -> stellt den',
    '#      Notfall-Admin (admin / Admin!2026) wieder her (Flag wird zurueckgesetzt).',
    '#   3. Oder setze auth.localAuthEnabled: true und auth.ssoEnabled: false.',
    '# ============================================================================',
    '',
  ].join('\n');

  return `${header}${YAML.stringify(payload, { lineWidth: 0 })}`;
}

function writeJsonFile(db: WireGateDatabase): void {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  const tmpFile = `${DB_FILE}.tmp`;
  fs.writeFileSync(tmpFile, JSON.stringify(db, null, 2), 'utf-8');
  fs.renameSync(tmpFile, DB_FILE);
  cachedDb = db;
}

function writeYamlFile(db: WireGateDatabase): void {
  const dir = path.dirname(YAML_FILE);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }
  const content = renderWireGateYaml(db);
  const tmpFile = `${YAML_FILE}.tmp`;
  fs.writeFileSync(tmpFile, content, 'utf-8');
  fs.renameSync(tmpFile, YAML_FILE);
  lastWrittenYamlContent = content;
  try {
    lastYamlMtimeMs = fs.statSync(YAML_FILE).mtimeMs;
  } catch {
    lastYamlMtimeMs = Date.now();
  }
}

export function resetDefaultAdminAccount(db: WireGateDatabase): void {
  const now = new Date().toISOString();
  const { salt, hash } = hashPassword('Admin!2026');
  const existing = db.users.find(
    (u) => u.uid === 'usr_default_admin' || u.username.toLowerCase() === 'admin'
  );

  if (existing) {
    existing.username = 'admin';
    existing.email = 'admin@wiregate.local';
    existing.displayName = 'Administrator';
    existing.role = 'admin';
    existing.status = 'active';
    existing.ssoProvider = 'local';
    existing.passwordHash = hash;
    existing.passwordSalt = salt;
    existing.mustChangePassword = true;
    existing.updatedAt = now;
  } else {
    db.users.unshift({
      uid: 'usr_default_admin',
      username: 'admin',
      email: 'admin@wiregate.local',
      displayName: 'Administrator',
      role: 'admin',
      status: 'active',
      maxConnections: db.serverSettings.defaultConnectionLimit || 4,
      ssoProvider: 'local',
      passwordHash: hash,
      passwordSalt: salt,
      mustChangePassword: true,
      lastLoginAt: now,
      createdAt: now,
      updatedAt: now,
    });
  }

  db.authConfig.localAuthEnabled = true;
  db.authConfig.updatedBy = 'yaml-recovery';
  db.authConfig.updatedAt = now;

  appendAuditLog(
    db,
    'yaml-recovery',
    'console@localhost',
    'ADMIN_RESET_FROM_YAML',
    'usr_default_admin',
    'Notfall-Admin (admin / Admin!2026) ueber wiregate.yaml wiederhergestellt und lokale Anmeldung aktiviert'
  );
}

export function resetToSetupWizard(db: WireGateDatabase): void {
  const now = new Date().toISOString();
  db.users = db.users
    .filter((u) => {
      if (u.role !== 'admin') return true;
      const ownsClients = db.clients.some((c) => c.ownerId === u.uid);
      return ownsClients;
    })
    .map((u) =>
      u.role === 'admin'
        ? { ...u, role: 'user', updatedAt: now }
        : u
    );

  db.authConfig.localAuthEnabled = true;
  db.authConfig.updatedBy = 'yaml-recovery';
  db.authConfig.updatedAt = now;

  appendAuditLog(
    db,
    'yaml-recovery',
    'console@localhost',
    'SETUP_WIZARD_REOPENED_FROM_YAML',
    'wiregate',
    'Einrichtungsassistent ueber wiregate.yaml wieder aktiviert (Admin-Rollen zurueckgesetzt)'
  );
}

export function syncFromYamlIfChanged(db: WireGateDatabase, force = false): boolean {
  if (!fs.existsSync(YAML_FILE)) {
    writeYamlFile(db);
    return false;
  }

  let stat: fs.Stats;
  try {
    stat = fs.statSync(YAML_FILE);
  } catch {
    return false;
  }

  if (!force && stat.mtimeMs === lastYamlMtimeMs) {
    return false;
  }

  try {
    const raw = fs.readFileSync(YAML_FILE, 'utf-8');
    const parsed = YAML.parse(raw) as WireGateYamlConfig | null;
    if (!parsed || typeof parsed !== 'object') {
      lastYamlMtimeMs = stat.mtimeMs;
      return false;
    }

    const now = new Date().toISOString();
    const beforeSnapshot = JSON.stringify({
      auth: db.authConfig,
      server: db.serverSettings,
      secrets: db.serverSecrets,
    });

    if (parsed.auth && typeof parsed.auth === 'object') {
      const a = parsed.auth;
      if (typeof a.localAuthEnabled === 'boolean') db.authConfig.localAuthEnabled = a.localAuthEnabled;
      if (typeof a.localSelfRegisterEnabled === 'boolean') {
        db.authConfig.localSelfRegisterEnabled = a.localSelfRegisterEnabled;
      }
      if (typeof a.localMinPasswordLength === 'number' && Number.isFinite(a.localMinPasswordLength)) {
        db.authConfig.localMinPasswordLength = Math.max(6, Math.min(32, Math.round(a.localMinPasswordLength)));
      }
      if (typeof a.ssoEnabled === 'boolean') db.authConfig.ssoEnabled = a.ssoEnabled;
      if (typeof a.googleSsoEnabled === 'boolean') db.authConfig.googleSsoEnabled = a.googleSsoEnabled;
      if (typeof a.oidcEnabled === 'boolean') db.authConfig.oidcEnabled = a.oidcEnabled;
      if (typeof a.ssoProviderName === 'string') db.authConfig.ssoProviderName = a.ssoProviderName.trim().slice(0, 64);
      if (typeof a.ssoIssuerUrl === 'string') db.authConfig.ssoIssuerUrl = a.ssoIssuerUrl.trim().slice(0, 300);
      if (typeof a.ssoClientId === 'string') db.authConfig.ssoClientId = a.ssoClientId.trim().slice(0, 200);
      if (typeof a.ssoClientSecret === 'string') db.serverSecrets.ssoClientSecret = a.ssoClientSecret.trim().slice(0, 256);
      if (typeof a.ssoAllowedDomains === 'string') db.serverSettings.ssoAllowedDomains = a.ssoAllowedDomains.trim().slice(0, 300);
      if (typeof a.ssoAutoProvision === 'boolean') db.serverSettings.ssoAutoProvision = a.ssoAutoProvision;
      db.authConfig.updatedBy = 'yaml-console';
      db.authConfig.updatedAt = now;
    }

    let ipv6CidrChanged = false;
    if (parsed.server && typeof parsed.server === 'object') {
      const s = parsed.server;
      if (typeof s.interfaceName === 'string' && s.interfaceName.trim()) {
        db.serverSettings.interfaceName = s.interfaceName.trim().slice(0, 32);
      }
      if (typeof s.endpoint === 'string' && s.endpoint.trim()) {
        db.serverSettings.endpoint = s.endpoint.trim().slice(0, 253);
      }
      if (typeof s.listenPort === 'number' && Number.isFinite(s.listenPort)) {
        db.serverSettings.listenPort = Math.max(1, Math.min(65535, Math.round(s.listenPort)));
      }
      if (typeof s.ipv4Cidr === 'string' && s.ipv4Cidr.trim()) {
        db.serverSettings.ipv4Cidr = s.ipv4Cidr.trim().slice(0, 64);
      }
      if (typeof s.ipv6Enabled === 'boolean') {
        db.serverSettings.ipv6Enabled = s.ipv6Enabled;
      }
      if (typeof s.ipv6Cidr === 'string' && isValidIpv6UlaCidr(s.ipv6Cidr)) {
        const cleanV6 = s.ipv6Cidr.trim();
        if (cleanV6 !== db.serverSettings.ipv6Cidr) {
          db.serverSettings.ipv6Cidr = cleanV6;
          ipv6CidrChanged = true;
        }
      }
      if (typeof s.ipv6DelegationPrefix === 'string' && isValidIpv6UlaCidr(s.ipv6DelegationPrefix)) {
        db.serverSettings.ipv6DelegationPrefix = s.ipv6DelegationPrefix.trim();
      }
      if (typeof s.ipv6Nat66Enabled === 'boolean') {
        db.serverSettings.ipv6Nat66Enabled = s.ipv6Nat66Enabled;
      }
      if (typeof s.wanInterface === 'string' && s.wanInterface.trim()) {
        db.serverSettings.wanInterface = s.wanInterface.trim().slice(0, 32);
      }
      if (typeof s.dns === 'string') {
        db.serverSettings.dns = s.dns.trim().slice(0, 120);
      }
      if (typeof s.mtu === 'number' && Number.isFinite(s.mtu)) {
        db.serverSettings.mtu = Math.max(1200, Math.min(9000, Math.round(s.mtu)));
      }
      if (typeof s.persistentKeepalive === 'number' && Number.isFinite(s.persistentKeepalive)) {
        db.serverSettings.persistentKeepalive = Math.max(0, Math.min(300, Math.round(s.persistentKeepalive)));
      }
      if (typeof s.defaultAllowedIPs === 'string' && s.defaultAllowedIPs.trim()) {
        db.serverSettings.defaultAllowedIPs = s.defaultAllowedIPs.trim().slice(0, 200);
      }
      if (typeof s.defaultConnectionLimit === 'number' && Number.isFinite(s.defaultConnectionLimit)) {
        db.serverSettings.defaultConnectionLimit = Math.max(0, Math.min(100, Math.round(s.defaultConnectionLimit)));
      }
      if (typeof s.postUp === 'string') {
        db.serverSecrets.postUp = s.postUp.trim().slice(0, 800);
      }
      if (typeof s.postDown === 'string') {
        db.serverSecrets.postDown = s.postDown.trim().slice(0, 800);
      }
      db.serverSettings.updatedBy = 'yaml-console';
      db.serverSettings.updatedAt = now;
    }

    // Safety guard: never allow both login methods disabled
    if (!db.authConfig.localAuthEnabled && !db.authConfig.ssoEnabled) {
      db.authConfig.localAuthEnabled = true;
    }

    if (ipv6CidrChanged && db.serverSettings.ipv6Enabled) {
      for (const client of db.clients) {
        client.ipv6Address = computeClientIpv6(db.serverSettings.ipv6Cidr, client.hostOffset);
      }
    }

    const resetToSetupRequested = parsed.recovery?.resetToSetup === true;
    const resetDefaultRequested = parsed.recovery?.resetAdminToDefault === true;
    const resetRequested = resetToSetupRequested || resetDefaultRequested;

    if (resetToSetupRequested) {
      resetToSetupWizard(db);
    } else if (resetDefaultRequested) {
      resetDefaultAdminAccount(db);
    }

    const afterSnapshot = JSON.stringify({
      auth: db.authConfig,
      server: db.serverSettings,
      secrets: db.serverSecrets,
    });
    const changed = resetRequested || beforeSnapshot !== afterSnapshot;

    if (changed) {
      if (!resetRequested) {
        appendAuditLog(
          db,
          'yaml-console',
          'console@localhost',
          'YAML_CONFIG_APPLIED',
          'wiregate.yaml',
          `Konfiguration aus ${path.basename(YAML_FILE)} uebernommen (Lokal=${db.authConfig.localAuthEnabled}, SSO=${db.authConfig.ssoEnabled})`
        );
      }
      writeJsonFile(db);
      if (resetRequested) {
        writeYamlFile(db);
      } else {
        lastWrittenYamlContent = renderWireGateYaml(db);
        lastYamlMtimeMs = stat.mtimeMs;
      }
    } else {
      lastWrittenYamlContent = renderWireGateYaml(db);
      lastYamlMtimeMs = stat.mtimeMs;
    }

    return changed;
  } catch (err) {
    console.warn('Warnung: wiregate.yaml konnte nicht geparst werden:', err);
    return false;
  }
}

export function getConfigYamlState(): { path: string; yaml: string } {
  const db = loadDb();
  const yaml = fs.existsSync(YAML_FILE)
    ? fs.readFileSync(YAML_FILE, 'utf-8')
    : renderWireGateYaml(db);
  return {
    path: YAML_FILE,
    yaml,
  };
}

export function loadDb(): WireGateDatabase {
  if (cachedDb) {
    syncFromYamlIfChanged(cachedDb);
    return cachedDb;
  }

  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }

  if (fs.existsSync(DB_FILE)) {
    try {
      const raw = fs.readFileSync(DB_FILE, 'utf-8');
      const parsed = JSON.parse(raw) as WireGateDatabase;
      if (parsed && Array.isArray(parsed.users) && parsed.serverSettings && parsed.authConfig) {
        let mutated = false;
        // One-time upgrade for existing DBs created before IPv6 NAT66 defaults were added
        if (typeof parsed.serverSettings.ipv6Nat66Enabled !== 'boolean') {
          parsed.serverSettings.ipv6Enabled = true;
          if (!parsed.serverSettings.ipv6Cidr || !/^fd[0-9a-f]{2}:/i.test(parsed.serverSettings.ipv6Cidr)) {
            parsed.serverSettings.ipv6Cidr = 'fd00:8::/64';
          }
          parsed.serverSettings.ipv6DelegationPrefix =
            parsed.serverSettings.ipv6DelegationPrefix || 'fd00:8:1::/48';
          parsed.serverSettings.ipv6Nat66Enabled = true;
          parsed.serverSettings.wanInterface = parsed.serverSettings.wanInterface || 'eth0';

          const hooks = buildNatHooks({
            ipv4Cidr: parsed.serverSettings.ipv4Cidr,
            ipv6Enabled: true,
            ipv6Cidr: parsed.serverSettings.ipv6Cidr,
            ipv6DelegationPrefix: parsed.serverSettings.ipv6DelegationPrefix,
            ipv6Nat66Enabled: true,
            wanInterface: parsed.serverSettings.wanInterface,
          });
          if (!parsed.serverSecrets.postUp || !parsed.serverSecrets.postUp.includes('ip6tables')) {
            parsed.serverSecrets.postUp = hooks.postUp;
          }
          if (!parsed.serverSecrets.postDown || !parsed.serverSecrets.postDown.includes('ip6tables')) {
            parsed.serverSecrets.postDown = hooks.postDown;
          }
          mutated = true;
        }

        if (Array.isArray(parsed.clients)) {
          for (const client of parsed.clients) {
            if (!client.ipv6Address && parsed.serverSettings.ipv6Enabled) {
              client.ipv6Address = computeClientIpv6(
                parsed.serverSettings.ipv6Cidr,
                client.hostOffset
              );
              mutated = true;
            }
            if (typeof client.ipv6RoutedSubnets !== 'string') {
              client.ipv6RoutedSubnets = '';
              mutated = true;
            }
          }
        }

        cachedDb = parsed;
        if (mutated) {
          saveDb(parsed);
        }
        syncFromYamlIfChanged(cachedDb);
        return cachedDb;
      }
    } catch {
      // Fall through to re-seed if file is corrupted
    }
  }

  cachedDb = createInitialDatabase();
  saveDb(cachedDb);
  return cachedDb;
}

export function saveDb(db: WireGateDatabase): void {
  writeJsonFile(db);
  const nextYaml = renderWireGateYaml(db);
  if (!fs.existsSync(YAML_FILE) || nextYaml !== lastWrittenYamlContent) {
    writeYamlFile(db);
  }
}

export function toPublicUser(db: WireGateDatabase, u: StoredUser): PublicUserProfile {
  const connectionCount = db.clients.filter((c) => c.ownerId === u.uid).length;
  return {
    uid: u.uid,
    username: u.username,
    email: u.email,
    displayName: u.displayName,
    photoURL: u.photoURL,
    role: u.role,
    status: u.status,
    maxConnections: u.maxConnections,
    connectionCount,
    ssoProvider: u.ssoProvider,
    mustChangePassword: u.mustChangePassword,
    lastLoginAt: u.lastLoginAt,
    createdAt: u.createdAt,
    updatedAt: u.updatedAt,
  };
}

export function appendAuditLog(
  db: WireGateDatabase,
  actorUid: string,
  actorEmail: string,
  action: string,
  target: string,
  detail: string
): void {
  db.auditLogs.unshift({
    id: generateSafeId('log'),
    actorUid,
    actorEmail,
    action,
    target,
    detail: detail.slice(0, 280),
    createdAt: new Date().toISOString(),
  });
  if (db.auditLogs.length > 500) {
    db.auditLogs = db.auditLogs.slice(0, 500);
  }
}

export function signSessionToken(uid: string, secret: string): string {
  const payload = Buffer.from(
    JSON.stringify({
      uid,
      exp: Date.now() + 7 * 24 * 60 * 60 * 1000,
    })
  ).toString('base64url');
  const sig = crypto
    .createHmac('sha256', secret)
    .update(payload)
    .digest('base64url');
  return `${payload}.${sig}`;
}

export function verifySessionToken(token: string, secret: string): string | null {
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payload, sig] = parts;
  const expectedSig = crypto
    .createHmac('sha256', secret)
    .update(payload)
    .digest('base64url');

  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expectedSig);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }

  try {
    const decoded = JSON.parse(Buffer.from(payload, 'base64url').toString('utf-8')) as {
      uid?: string;
      exp?: number;
    };
    if (!decoded.uid || !decoded.exp || decoded.exp < Date.now()) {
      return null;
    }
    return decoded.uid;
  } catch {
    return null;
  }
}
