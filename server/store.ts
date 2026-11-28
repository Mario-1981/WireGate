import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { x25519 } from '@noble/curves/ed25519.js';
import { fileURLToPath } from 'url';
import YAML from 'yaml';
import {
  closeActiveMariaDbPool,
  closeAllDatabaseDrivers,
  closeSqliteConnection,
  connectActiveMariaDbPool,
  countDatabaseRecords,
  createMariaDbPool,
  enqueueMariaDbWrite,
  flushMariaDbWrites,
  getActiveMariaDbPool,
  getActiveMariaDbState,
  getDatabaseConfigPath,
  hasEnvDatabaseOverrides,
  inspectSqliteFile,
  isMariaDbConfigured,
  loadDatabaseRuntimeConfig,
  readWireGateFromMariaDb,
  readWireGateFromSqlite,
  resolveSafeSqlitePath,
  saveDatabaseRuntimeConfig,
  testMariaDbConnection,
  toPublicMariaDbConfig,
  validateMariaDbConfig,
  writeWireGateToMariaDb,
  writeWireGateToSqlite,
  type DatabaseEngine,
  type DatabaseMigrationResult,
  type DatabaseMigrationSummary,
  type DatabaseRuntimeConfig,
  type DatabaseStatusInfo,
  type MariaDbTestResult,
  type ValidateMariaDbInput,
} from './database.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const DATA_DIR = process.env.WIREGATE_DATA_DIR
  ? path.resolve(process.env.WIREGATE_DATA_DIR)
  : path.resolve(__dirname, '..', 'data');
const LEGACY_JSON_FILE = path.join(DATA_DIR, 'wiregate.json');
const LEGACY_JSON_BACKUP = path.join(DATA_DIR, 'wiregate.json.migrated.bak');
export const YAML_FILE = process.env.WIREGATE_CONFIG_YAML
  ? path.resolve(process.env.WIREGATE_CONFIG_YAML)
  : path.join(DATA_DIR, 'wiregate.yaml');

export type UserRole = 'admin' | 'user';
export type UserStatus = 'active' | 'suspended';

export const ALL_PERMISSIONS = [
  'clients.manage_own',
  'subnets.request_own',
  'gateways.select_own',
  'api.use',
  'clients.manage_all',
  'status.view',
  'firewall.manage',
  'server.manage',
  'server.control',
  'users.manage',
  'groups.manage',
  'settings.manage',
] as const;

export type PermissionKey = (typeof ALL_PERMISSIONS)[number];

export const DEFAULT_ADMIN_GROUP_ID = 'admin';
export const DEFAULT_USER_GROUP_ID = 'user';
export const GATEWAY_DIRECT_OVERRIDE = '__direct__';

export type GatewayAssignmentSource = 'client' | 'user' | 'group' | 'default';

export interface StoredInternetGateway {
  id: string;
  name: string;
  description: string;
  enabled: boolean;
  slot: number;
  interfaceName: string;
  listenPort: number;
  routingTable: number;
  tunnelServerIpv4: string;
  tunnelClientIpv4: string;
  tunnelServerIpv6: string;
  tunnelClientIpv6: string;
  serverPrivateKey: string;
  serverPublicKey: string;
  clientPrivateKey: string;
  clientPublicKey: string;
  presharedKey: string;
  gatewayWanInterface: string;
  includeMasqueradeHook: boolean;
  mtu: number;
  persistentKeepalive: number;
  createdAt: string;
  updatedAt: string;
}

export interface PublicInternetGatewaySummary {
  id: string;
  name: string;
  description: string;
  enabled: boolean;
  interfaceName: string;
  listenPort: number;
  routingTable: number;
}

export interface PublicInternetGateway extends PublicInternetGatewaySummary {
  slot: number;
  tunnelServerIpv4: string;
  tunnelClientIpv4: string;
  tunnelServerIpv6: string;
  tunnelClientIpv6: string;
  serverPublicKey: string;
  clientPublicKey: string;
  clientPrivateKey: string;
  presharedKey: string;
  gatewayWanInterface: string;
  includeMasqueradeHook: boolean;
  mtu: number;
  persistentKeepalive: number;
  assignedGroupCount: number;
  assignedUserCount: number;
  assignedClientCount: number;
  effectiveClientCount: number;
  configText: string;
  createdAt: string;
  updatedAt: string;
}

export interface EffectiveGatewayResolution {
  gateway: StoredInternetGateway | null;
  gatewayId: string | null;
  gatewayName: string | null;
  source: GatewayAssignmentSource;
}

export interface StoredUserGroup {
  id: string;
  name: string;
  description: string;
  isSystem: boolean;
  isReadOnly: boolean;
  permissions: PermissionKey[];
  maxConnections: number | null;
  maxIpv4SubnetPrefix: number | null;
  maxIpv6SubnetPrefix: number | null;
  internetGatewayId?: string | null;
  allowedInternetGatewayIds?: string[];
  createdAt: string;
  updatedAt: string;
}

export interface PublicUserGroup extends StoredUserGroup {
  memberCount: number;
  inviteCount: number;
}

export interface StoredUser {
  uid: string;
  username: string;
  email: string;
  displayName: string;
  photoURL?: string;
  role: UserRole;
  groupId?: string;
  status: UserStatus;
  maxConnections: number;
  canRequestIpv4Subnets?: boolean;
  maxIpv4SubnetPrefix?: number | null;
  maxIpv6SubnetPrefix?: number | null;
  internetGatewayId?: string | null;
  ssoProvider: 'local' | 'oidc' | string;
  passwordHash?: string;
  passwordSalt?: string;
  mustChangePassword?: boolean;
  termsAcceptedAt?: string | null;
  termsAcceptedVersion?: number | null;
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
  groupId: string;
  groupName: string;
  permissions: PermissionKey[];
  status: UserStatus;
  maxConnections: number | null;
  canRequestIpv4Subnets: boolean;
  maxIpv4SubnetPrefix: number | null;
  maxIpv6SubnetPrefix: number | null;
  internetGatewayId: string | null;
  allowedInternetGatewayIds: string[];
  connectionCount: number;
  ssoProvider: string;
  mustChangePassword?: boolean;
  termsAcceptedAt: string | null;
  termsAcceptedVersion: number | null;
  requiresTermsAcceptance: boolean;
  lastLoginAt: string;
  createdAt: string;
  updatedAt: string;
}

export interface StoredInvite {
  id: string;
  email: string;
  role: UserRole;
  groupId?: string;
  maxConnections: number;
  canRequestIpv4Subnets?: boolean;
  maxIpv4SubnetPrefix?: number | null;
  maxIpv6SubnetPrefix?: number | null;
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
  ipv4DelegationPrefix: string;
  ipv4DelegationMaxSizePrefix: number;
  ipv6Cidr: string;
  ipv6Enabled: boolean;
  ipv6DelegationPrefix: string;
  ipv6DelegationMaxSizePrefix: number;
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

export interface StoredApiToken {
  id: string;
  userId: string;
  name: string;
  tokenPrefix: string;
  tokenHash: string;
  expiresAt: string | null;
  lastUsedAt: string | null;
  createdAt: string;
}

export interface PublicApiToken {
  id: string;
  userId: string;
  userEmail: string;
  userDisplayName: string;
  userGroupName: string;
  name: string;
  tokenPrefix: string;
  expiresAt: string | null;
  lastUsedAt: string | null;
  createdAt: string;
}

export interface StoredServerSecrets {
  serverPrivateKey: string;
  postUp: string;
  postDown: string;
  ssoClientSecret: string;
  updatedBy: string;
  updatedAt: string;
}

export type ImprintMode = 'none' | 'text' | 'url';

export function sanitizeImprintUrl(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim().slice(0, 500);
  if (!trimmed) return '';
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return null;
    }
    return parsed.toString();
  } catch {
    return null;
  }
}

export interface StoredAuthConfig {
  ssoEnabled: boolean;
  oidcEnabled: boolean;
  ssoProviderName: string;
  ssoIssuerUrl: string;
  ssoClientId: string;
  localAuthEnabled: boolean;
  localSelfRegisterEnabled: boolean;
  localMinPasswordLength: number;
  imprintMode: ImprintMode;
  imprintUrl: string;
  imprintText: string;
  privacyMode: ImprintMode;
  privacyUrl: string;
  privacyText: string;
  termsMode: ImprintMode;
  termsUrl: string;
  termsText: string;
  termsVersion: number;
  termsUpdatedAt: string | null;
  updatedBy: string;
  updatedAt: string;
}

export function getCurrentTermsVersion(
  authConfig?: Pick<StoredAuthConfig, 'termsVersion'> | null
): number {
  const raw = Number(authConfig?.termsVersion);
  if (!Number.isFinite(raw) || raw < 1) return 1;
  return Math.min(1000000, Math.floor(raw));
}

export function hasConfiguredTerms(
  authConfig?: Pick<StoredAuthConfig, 'termsMode' | 'termsUrl' | 'termsText'> | null
): boolean {
  if (!authConfig) return false;
  if (authConfig.termsMode === 'url') {
    return Boolean(sanitizeImprintUrl(authConfig.termsUrl));
  }
  if (authConfig.termsMode === 'text') {
    return Boolean((authConfig.termsText || '').trim());
  }
  return false;
}

export function isTermsAcceptanceRequired(
  db: WireGateDatabase,
  user: Pick<StoredUser, 'termsAcceptedAt' | 'termsAcceptedVersion'>
): boolean {
  if (!hasConfiguredTerms(db.authConfig)) return false;
  if (!user.termsAcceptedAt) return true;
  const currentVersion = getCurrentTermsVersion(db.authConfig);
  const acceptedVersion =
    typeof user.termsAcceptedVersion === 'number' &&
    Number.isFinite(user.termsAcceptedVersion) &&
    user.termsAcceptedVersion >= 1
      ? Math.floor(user.termsAcceptedVersion)
      : 1;
  return acceptedVersion < currentVersion;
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
  ipv4RoutedSubnets: string;
  ipv6Address: string;
  ipv6RoutedSubnets: string;
  publicKey: string;
  privateKey: string;
  presharedKey: string;
  allowedIPs: string;
  dns: string;
  persistentKeepalive: number;
  notes: string;
  internetGatewayId?: string | null;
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

export type StoredFirewallDefaultPolicy = 'internet-only' | 'allow-all-vpn';
export type StoredFirewallAction = 'allow' | 'deny';
export type StoredFirewallProtocol = 'all' | 'tcp' | 'udp' | 'icmp';
export type StoredFirewallSourceType = 'all-vpn' | 'user' | 'client';
export type StoredFirewallTargetType = 'client' | 'user' | 'all-vpn' | 'subnet' | 'internet';

export interface StoredFirewallRule {
  id: string;
  enabled: boolean;
  name: string;
  action: StoredFirewallAction;
  sourceType: StoredFirewallSourceType;
  sourceId: string;
  targetType: StoredFirewallTargetType;
  targetId: string;
  bidirectional: boolean;
  protocol: StoredFirewallProtocol;
  ports: string;
  createdAt: string;
  updatedAt: string;
}

export interface StoredFirewallConfig {
  defaultPolicy: StoredFirewallDefaultPolicy;
  allowSameUserCommunication: boolean;
  rules: StoredFirewallRule[];
  updatedBy: string;
  updatedAt: string;
}

export interface WireGateDatabase {
  sessionSecret: string;
  groups: StoredUserGroup[];
  users: StoredUser[];
  invites: StoredInvite[];
  clients: StoredClient[];
  internetGateways: StoredInternetGateway[];
  apiTokens: StoredApiToken[];
  auditLogs: StoredAuditLog[];
  serverSettings: StoredServerSettings;
  serverSecrets: StoredServerSecrets;
  authConfig: StoredAuthConfig;
  ipPool: StoredIpPool;
  firewall: StoredFirewallConfig;
}

const VALID_PERMISSION_SET = new Set<string>(ALL_PERMISSIONS);

export function sanitizePermissions(raw: unknown): PermissionKey[] {
  if (!Array.isArray(raw)) return [];
  const seen = new Set<PermissionKey>();
  const clean: PermissionKey[] = [];
  for (const item of raw) {
    if (typeof item === 'string' && VALID_PERMISSION_SET.has(item)) {
      const perm = item as PermissionKey;
      if (!seen.has(perm)) {
        seen.add(perm);
        clean.push(perm);
      }
    }
  }
  return clean;
}

export function buildDefaultGroups(
  now = new Date().toISOString(),
  defaultUserLimit = 4
): StoredUserGroup[] {
  const clampedLimit = Math.max(0, Math.min(100, Math.round(defaultUserLimit)));
  return [
    {
      id: DEFAULT_ADMIN_GROUP_ID,
      name: 'Admin',
      description: 'Vollzugriff auf alle Funktionen, Systemeinstellungen und Gruppen (schreibgeschützt).',
      isSystem: true,
      isReadOnly: true,
      permissions: [...ALL_PERMISSIONS],
      maxConnections: null,
      maxIpv4SubnetPrefix: null,
      maxIpv6SubnetPrefix: null,
      allowedInternetGatewayIds: [],
      createdAt: now,
      updatedAt: now,
    },
    {
      id: DEFAULT_USER_GROUP_ID,
      name: 'User',
      description: 'Standard-Benutzergruppe für eigene VPN-Verbindungen (Self-Service).',
      isSystem: true,
      isReadOnly: false,
      permissions: ['clients.manage_own'],
      maxConnections: clampedLimit,
      maxIpv4SubnetPrefix: null,
      maxIpv6SubnetPrefix: null,
      allowedInternetGatewayIds: [],
      createdAt: now,
      updatedAt: now,
    },
  ];
}

export function ensureSystemGroups(db: WireGateDatabase): boolean {
  const now = new Date().toISOString();
  const defaultLimit =
    typeof db.serverSettings?.defaultConnectionLimit === 'number' &&
    Number.isFinite(db.serverSettings.defaultConnectionLimit)
      ? Math.max(0, Math.min(100, Math.round(db.serverSettings.defaultConnectionLimit)))
      : 4;
  let mutated = false;
  if (!Array.isArray(db.groups)) {
    db.groups = buildDefaultGroups(now, defaultLimit);
    mutated = true;
  }

  // Enforce immutable read-only Admin group with ALL permissions and unlimited quotas
  const adminIdx = db.groups.findIndex((g) => g.id === DEFAULT_ADMIN_GROUP_ID);
  if (adminIdx === -1) {
    db.groups.unshift(buildDefaultGroups(now, defaultLimit)[0]);
    mutated = true;
  } else {
    const adminGroup = db.groups[adminIdx];
    const hasAll =
      adminGroup.permissions.length === ALL_PERMISSIONS.length &&
      ALL_PERMISSIONS.every((p) => adminGroup.permissions.includes(p));
    if (
      !adminGroup.isSystem ||
      !adminGroup.isReadOnly ||
      !hasAll ||
      adminGroup.maxConnections !== null ||
      adminGroup.maxIpv4SubnetPrefix !== null ||
      adminGroup.maxIpv6SubnetPrefix !== null
    ) {
      adminGroup.isSystem = true;
      adminGroup.isReadOnly = true;
      adminGroup.permissions = [...ALL_PERMISSIONS];
      adminGroup.maxConnections = null;
      adminGroup.maxIpv4SubnetPrefix = null;
      adminGroup.maxIpv6SubnetPrefix = null;
      adminGroup.name = adminGroup.name || 'Admin';
      mutated = true;
    }
  }

  // Ensure default fallback User group exists
  const userIdx = db.groups.findIndex((g) => g.id === DEFAULT_USER_GROUP_ID);
  if (userIdx === -1) {
    const defaultUserGroup = buildDefaultGroups(now, defaultLimit)[1];
    db.groups.splice(1, 0, defaultUserGroup);
    mutated = true;
  } else {
    const userGroup = db.groups[userIdx];
    if (!userGroup.isSystem) {
      userGroup.isSystem = true;
      mutated = true;
    }
    if (userGroup.isReadOnly) {
      userGroup.isReadOnly = false;
      mutated = true;
    }
    const cleanPerms = sanitizePermissions(userGroup.permissions);
    if (cleanPerms.length !== userGroup.permissions.length) {
      userGroup.permissions = cleanPerms;
      mutated = true;
    }
    if (userGroup.maxConnections === undefined) {
      userGroup.maxConnections = defaultLimit;
      mutated = true;
    } else if (userGroup.maxConnections !== null) {
      const clamped = Math.max(0, Math.min(100, Math.round(Number(userGroup.maxConnections))));
      if (clamped !== userGroup.maxConnections) {
        userGroup.maxConnections = clamped;
        mutated = true;
      }
    }
    if (userGroup.maxIpv4SubnetPrefix === undefined) {
      userGroup.maxIpv4SubnetPrefix = null;
      mutated = true;
    }
    if (userGroup.maxIpv6SubnetPrefix === undefined) {
      userGroup.maxIpv6SubnetPrefix = null;
      mutated = true;
    }
    if (!Array.isArray(userGroup.allowedInternetGatewayIds)) {
      userGroup.allowedInternetGatewayIds = [];
      mutated = true;
    }
  }

  // Sanitize custom groups
  for (const g of db.groups) {
    if (g.id !== DEFAULT_ADMIN_GROUP_ID && g.id !== DEFAULT_USER_GROUP_ID) {
      const cleanPerms = sanitizePermissions(g.permissions);
      if (cleanPerms.length !== g.permissions.length) {
        g.permissions = cleanPerms;
        mutated = true;
      }
      if (g.isSystem) {
        g.isSystem = false;
        mutated = true;
      }
      if (g.isReadOnly) {
        g.isReadOnly = false;
        mutated = true;
      }
      if (g.maxConnections === undefined) {
        g.maxConnections = defaultLimit;
        mutated = true;
      } else if (g.maxConnections !== null) {
        const clamped = Math.max(0, Math.min(100, Math.round(Number(g.maxConnections))));
        if (clamped !== g.maxConnections) {
          g.maxConnections = clamped;
          mutated = true;
        }
      }
      if (g.maxIpv4SubnetPrefix === undefined) {
        g.maxIpv4SubnetPrefix = null;
        mutated = true;
      }
      if (g.maxIpv6SubnetPrefix === undefined) {
        g.maxIpv6SubnetPrefix = null;
        mutated = true;
      }
      if (!Array.isArray(g.allowedInternetGatewayIds)) {
        g.allowedInternetGatewayIds = [];
        mutated = true;
      }
    }
  }

  const validGroupIds = new Set(db.groups.map((g) => g.id));

  // Backfill & keep role/groupId consistent on all users
  if (Array.isArray(db.users)) {
    for (const u of db.users) {
      const expectedFallback = u.role === 'admin' ? DEFAULT_ADMIN_GROUP_ID : DEFAULT_USER_GROUP_ID;
      if (!u.groupId || !validGroupIds.has(u.groupId)) {
        u.groupId = expectedFallback;
        mutated = true;
      }
      const syncedRole: UserRole = u.groupId === DEFAULT_ADMIN_GROUP_ID ? 'admin' : 'user';
      if (u.role !== syncedRole) {
        u.role = syncedRole;
        mutated = true;
      }
    }
  }

  // Backfill & keep role/groupId consistent on all invites
  if (Array.isArray(db.invites)) {
    for (const inv of db.invites) {
      const expectedFallback = inv.role === 'admin' ? DEFAULT_ADMIN_GROUP_ID : DEFAULT_USER_GROUP_ID;
      if (!inv.groupId || !validGroupIds.has(inv.groupId)) {
        inv.groupId = expectedFallback;
        mutated = true;
      }
      const syncedRole: UserRole = inv.groupId === DEFAULT_ADMIN_GROUP_ID ? 'admin' : 'user';
      if (inv.role !== syncedRole) {
        inv.role = syncedRole;
        mutated = true;
      }
    }
  }

  return mutated;
}

export function isAdminUser(u: Pick<StoredUser, 'role' | 'groupId'>): boolean {
  return u.groupId === DEFAULT_ADMIN_GROUP_ID || u.role === 'admin';
}

export function resolveUserGroup(db: WireGateDatabase, u: Pick<StoredUser, 'role' | 'groupId'>): StoredUserGroup {
  const targetId = u.groupId || (u.role === 'admin' ? DEFAULT_ADMIN_GROUP_ID : DEFAULT_USER_GROUP_ID);
  const found = db.groups.find((g) => g.id === targetId);
  if (found) return found;
  return (
    db.groups.find((g) => g.id === DEFAULT_USER_GROUP_ID) || buildDefaultGroups()[1]
  );
}

export function getUserPermissions(
  db: WireGateDatabase,
  u: Pick<StoredUser, 'role' | 'groupId' | 'status'>
): PermissionKey[] {
  if (u.status !== 'active') return [];
  if (isAdminUser(u)) return [...ALL_PERMISSIONS];
  const group = resolveUserGroup(db, u);
  if (group.id === DEFAULT_ADMIN_GROUP_ID) return [...ALL_PERMISSIONS];
  return sanitizePermissions(group.permissions);
}

export function userHasPermission(
  db: WireGateDatabase,
  u: Pick<StoredUser, 'role' | 'groupId' | 'status'>,
  permission: PermissionKey
): boolean {
  if (u.status !== 'active') return false;
  if (isAdminUser(u)) return true;
  return getUserPermissions(db, u).includes(permission);
}

export function toPublicGroup(db: WireGateDatabase, g: StoredUserGroup): PublicUserGroup {
  const memberCount = db.users.filter(
    (u) => (u.groupId || (u.role === 'admin' ? DEFAULT_ADMIN_GROUP_ID : DEFAULT_USER_GROUP_ID)) === g.id
  ).length;
  const inviteCount = db.invites.filter(
    (inv) =>
      !inv.claimed &&
      (inv.groupId || (inv.role === 'admin' ? DEFAULT_ADMIN_GROUP_ID : DEFAULT_USER_GROUP_ID)) === g.id
  ).length;
  return {
    ...g,
    internetGatewayId: g.internetGatewayId || null,
    allowedInternetGatewayIds:
      g.id === DEFAULT_ADMIN_GROUP_ID
        ? (db.internetGateways || []).map((gw) => gw.id)
        : sanitizeAllowedGatewayIds(db, g.allowedInternetGatewayIds),
    permissions: g.id === DEFAULT_ADMIN_GROUP_ID ? [...ALL_PERMISSIONS] : sanitizePermissions(g.permissions),
    isReadOnly: g.id === DEFAULT_ADMIN_GROUP_ID ? true : Boolean(g.isReadOnly),
    memberCount,
    inviteCount,
  };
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

export function findIpv6SubnetOverlap(
  cidrs: string[],
  otherClients: Array<{ name?: string; ipv6Address?: string; ipv6RoutedSubnets?: string }>,
  tunnelIpv6Cidr?: string
): string | null {
  const newRanges: Array<{ cidr: string; start: bigint; end: bigint }> = [];
  for (const cidr of cidrs) {
    const r = parseIpv6CidrRange(cidr);
    if (!r) continue;
    for (const prev of newRanges) {
      if (r.network <= prev.end && prev.start <= r.end) {
        return `Die IPv6-Subnetze "${r.canonical}" und "${prev.cidr}" überlappen sich.`;
      }
    }
    newRanges.push({ cidr: r.canonical, start: r.network, end: r.end });
  }

  const tunnelRange = tunnelIpv6Cidr ? parseIpv6CidrRange(tunnelIpv6Cidr) : null;
  if (tunnelRange) {
    for (const item of newRanges) {
      if (item.start <= tunnelRange.end && tunnelRange.network <= item.end) {
        return `IPv6-Subnetz "${item.cidr}" überlappt mit dem WireGuard-IPv6-Tunnelnetz "${tunnelRange.canonical}".`;
      }
    }
  }

  for (const other of otherClients) {
    if (other.ipv6Address) {
      const hostAddr = parseIpv6CidrRange(`${other.ipv6Address.trim()}/128`);
      if (hostAddr) {
        for (const item of newRanges) {
          if (item.start <= hostAddr.end && hostAddr.network <= item.end) {
            return `IPv6-Subnetz "${item.cidr}" kollidiert mit der Tunnel-IP "${hostAddr.canonical}" von "${other.name || 'anderer Client'}".`;
          }
        }
      }
    }
    for (const otherCidr of parseIpv6SubnetList(other.ipv6RoutedSubnets || '')) {
      const r = parseIpv6CidrRange(otherCidr);
      if (!r) continue;
      for (const item of newRanges) {
        if (item.start <= r.end && r.network <= item.end) {
          return `IPv6-Subnetz "${item.cidr}" überschneidet sich mit "${r.canonical}" (bereits zugewiesen an "${other.name || 'anderer Client'}").`;
        }
      }
    }
  }

  return null;
}

export function allocateNextIpv6Subnet(
  delegationPrefix: string,
  existingClients: Array<{ ipv6Address?: string; ipv6RoutedSubnets?: string }>,
  targetPrefixLength = 64,
  excludeCidrs: string[] = []
): string | null {
  const targetPrefix = Math.max(56, Math.min(64, Math.round(targetPrefixLength || 64)));
  const pool =
    parseIpv6CidrRange(delegationPrefix) || parseIpv6CidrRange('fd00:8:1::/48')!;
  const effectivePrefix = Math.max(targetPrefix, pool.prefix);

  const usedRanges: Array<{ start: bigint; end: bigint }> = [];
  for (const cidr of excludeCidrs) {
    const r = parseIpv6CidrRange(cidr);
    if (r) usedRanges.push({ start: r.network, end: r.end });
  }
  for (const client of existingClients) {
    if (client.ipv6Address) {
      const h = parseIpv6CidrRange(`${client.ipv6Address.trim()}/128`);
      if (h) usedRanges.push({ start: h.network, end: h.end });
    }
    for (const subnet of parseIpv6SubnetList(client.ipv6RoutedSubnets || '')) {
      const r = parseIpv6CidrRange(subnet);
      if (r) {
        usedRanges.push({ start: r.network, end: r.end });
      }
    }
  }

  const blockSize = 1n << BigInt(128 - effectivePrefix);
  const totalBlocks = 1n << BigInt(effectivePrefix - pool.prefix);
  const maxCheck = totalBlocks > 65536n ? 65536n : totalBlocks;

  const checkBlock = (idx: bigint): string | null => {
    const start = pool.network + idx * blockSize;
    const end = start + blockSize - 1n;
    const overlaps = usedRanges.some((u) => start <= u.end && u.start <= end);
    if (!overlaps) {
      return `${formatBigIntToIpv6(start)}/${effectivePrefix}`;
    }
    return null;
  };

  if (totalBlocks > 1n) {
    for (let i = 1n; i < maxCheck; i++) {
      const found = checkBlock(i);
      if (found) return found;
    }
    return checkBlock(0n);
  }
  return checkBlock(0n);
}

export interface Ipv4CidrRange {
  prefix: number;
  addr: number;
  network: number;
  end: number;
  canonical: string;
  isAligned: boolean;
}

export function parseIpv4ToUint32(ip: string): number | null {
  const parts = ip.trim().split('.');
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!/^\d+$/.test(part)) return null;
    const octet = parseInt(part, 10);
    if (octet < 0 || octet > 255) return null;
    value = ((value << 8) | octet) >>> 0;
  }
  return value >>> 0;
}

export function formatUint32ToIpv4(val: number): string {
  const u = val >>> 0;
  return [(u >>> 24) & 255, (u >>> 16) & 255, (u >>> 8) & 255, u & 255].join('.');
}

export function parseIpv4CidrRange(cidr: string): Ipv4CidrRange | null {
  const parts = cidr.trim().split('/');
  if (parts.length !== 2) return null;
  const [addrStr, prefixStr] = parts;
  if (!/^\d+$/.test(prefixStr)) return null;
  const prefix = parseInt(prefixStr, 10);
  if (prefix < 0 || prefix > 32) return null;
  const addr = parseIpv4ToUint32(addrStr);
  if (addr === null) return null;

  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
  const network = (addr & mask) >>> 0;
  const hostMask = (~mask) >>> 0;
  const end = (network | hostMask) >>> 0;
  return {
    prefix,
    addr,
    network,
    end,
    canonical: `${formatUint32ToIpv4(network)}/${prefix}`,
    isAligned: addr === network,
  };
}

export function parseIpv4SubnetList(raw: string): string[] {
  return raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
}

export function validateIpv4DelegationPoolCidr(cidr: string): {
  valid: boolean;
  canonical?: string;
  prefix?: number;
  error?: string;
} {
  const range = parseIpv4CidrRange(cidr);
  if (!range) {
    return {
      valid: false,
      error: `Ungültiger IPv4-Delegations-Pool "${cidr}". Erwartet wird ein IPv4-CIDR wie 10.100.0.0/16.`,
    };
  }
  if (range.prefix < 8 || range.prefix > 16) {
    return {
      valid: false,
      error: `Der zentrale IPv4-Delegations-Pool "${cidr}" muss /16 oder größer sein (Präfixlänge /8 bis /16).`,
    };
  }
  if (!range.isAligned) {
    return {
      valid: false,
      error: `IPv4-Pool "${cidr}" ist nicht auf /${range.prefix} ausgerichtet. Gültige Netzadresse wäre "${range.canonical}".`,
    };
  }
  return { valid: true, canonical: range.canonical, prefix: range.prefix };
}

export function validateIpv4ClientSubnetCidr(
  cidr: string,
  minPrefix = 8,
  maxPrefix = 32
): {
  valid: boolean;
  canonical?: string;
  range?: Ipv4CidrRange;
  error?: string;
} {
  const range = parseIpv4CidrRange(cidr);
  if (!range) {
    return {
      valid: false,
      error: `Ungültiges IPv4-Subnetz "${cidr}". Erwartet wird z. B. 10.100.1.0/24.`,
    };
  }
  if (range.prefix < minPrefix || range.prefix > maxPrefix) {
    return {
      valid: false,
      error: `IPv4-Subnetz "${cidr}" hat Präfixlänge /${range.prefix}. Erlaubt sind /${minPrefix} bis /${maxPrefix}.`,
    };
  }
  if (!range.isAligned) {
    return {
      valid: false,
      error: `IPv4-Subnetz "${cidr}" ist für /${range.prefix} nicht ausgerichtet (Host-Bits gesetzt). Gültige Netzadresse wäre "${range.canonical}".`,
    };
  }
  return { valid: true, canonical: range.canonical, range };
}

export function findIpv4SubnetOverlap(
  cidrs: string[],
  otherClients: Array<{ name?: string; ipv4Address?: string; ipv4RoutedSubnets?: string }>,
  tunnelIpv4Cidr?: string
): string | null {
  const newRanges: Array<{ cidr: string; start: number; end: number }> = [];
  for (const cidr of cidrs) {
    const r = parseIpv4CidrRange(cidr);
    if (!r) continue;
    for (const prev of newRanges) {
      if (r.network <= prev.end && prev.start <= r.end) {
        return `Die IPv4-Subnetze "${r.canonical}" und "${prev.cidr}" überlappen sich.`;
      }
    }
    newRanges.push({ cidr: r.canonical, start: r.network, end: r.end });
  }

  const tunnelRange = tunnelIpv4Cidr ? parseIpv4CidrRange(tunnelIpv4Cidr) : null;
  if (tunnelRange) {
    for (const item of newRanges) {
      if (item.start <= tunnelRange.end && tunnelRange.network <= item.end) {
        return `IPv4-Subnetz "${item.cidr}" überlappt mit dem WireGuard-Tunnelnetz "${tunnelRange.canonical}".`;
      }
    }
  }

  for (const other of otherClients) {
    if (other.ipv4Address) {
      const hostRange = parseIpv4CidrRange(`${other.ipv4Address.trim()}/32`);
      if (hostRange) {
        for (const item of newRanges) {
          if (item.start <= hostRange.end && hostRange.network <= item.end) {
            return `IPv4-Subnetz "${item.cidr}" kollidiert mit der Tunnel-IP "${hostRange.canonical}" von "${other.name || 'anderer Client'}".`;
          }
        }
      }
    }
    for (const otherCidr of parseIpv4SubnetList(other.ipv4RoutedSubnets || '')) {
      const r = parseIpv4CidrRange(otherCidr);
      if (!r) continue;
      for (const item of newRanges) {
        if (item.start <= r.end && r.network <= item.end) {
          return `IPv4-Subnetz "${item.cidr}" überschneidet sich mit "${r.canonical}" (bereits zugewiesen an "${other.name || 'anderer Client'}").`;
        }
      }
    }
  }

  return null;
}

export function allocateNextIpv4Subnet(
  delegationPrefix: string,
  existingClients: Array<{ ipv4Address?: string; ipv4RoutedSubnets?: string }>,
  targetPrefixLength = 24,
  excludeCidrs: string[] = []
): string | null {
  const pool =
    parseIpv4CidrRange(delegationPrefix) || parseIpv4CidrRange('10.100.0.0/16')!;
  const effectivePrefix = Math.max(
    pool.prefix,
    Math.min(30, Math.round(targetPrefixLength || 24))
  );

  const usedRanges: Array<{ start: number; end: number }> = [];
  for (const cidr of excludeCidrs) {
    const r = parseIpv4CidrRange(cidr);
    if (r) usedRanges.push({ start: r.network, end: r.end });
  }
  for (const client of existingClients) {
    if (client.ipv4Address) {
      const h = parseIpv4CidrRange(`${client.ipv4Address.trim()}/32`);
      if (h) usedRanges.push({ start: h.network, end: h.end });
    }
    for (const subnet of parseIpv4SubnetList(client.ipv4RoutedSubnets || '')) {
      const r = parseIpv4CidrRange(subnet);
      if (r) usedRanges.push({ start: r.network, end: r.end });
    }
  }

  const blockSize = Math.pow(2, 32 - effectivePrefix);
  const totalBlocks = Math.pow(2, effectivePrefix - pool.prefix);
  const maxCheck = Math.min(totalBlocks, 65536);

  const checkBlock = (idx: number): string | null => {
    const start = pool.network + idx * blockSize;
    const end = start + blockSize - 1;
    const overlaps = usedRanges.some((u) => start <= u.end && u.start <= end);
    if (!overlaps) {
      return `${formatUint32ToIpv4(start)}/${effectivePrefix}`;
    }
    return null;
  };

  if (totalBlocks > 1) {
    for (let i = 1; i < maxCheck; i++) {
      const found = checkBlock(i);
      if (found) return found;
    }
    return checkBlock(0);
  }
  return checkBlock(0);
}

export function buildNatHooks(params: {
  ipv4Cidr: string;
  ipv4DelegationPrefix?: string;
  ipv6Enabled: boolean;
  ipv6Cidr: string;
  ipv6DelegationPrefix: string;
  ipv6Nat66Enabled: boolean;
  wanInterface: string;
}): { postUp: string; postDown: string } {
  const wan = (params.wanInterface || 'eth0').trim() || 'eth0';
  const ipv4 = (params.ipv4Cidr || '10.8.0.0/24').trim();
  const ipv4Deleg = (params.ipv4DelegationPrefix || '').trim();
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

  if (ipv4Deleg && ipv4Deleg.toLowerCase() !== ipv4.toLowerCase()) {
    upParts.push(`iptables -t nat -A POSTROUTING -s ${ipv4Deleg} -o ${wan} -j MASQUERADE`);
    downParts.push(`iptables -t nat -D POSTROUTING -s ${ipv4Deleg} -o ${wan} -j MASQUERADE`);
  }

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
  const defaultIpv4DelegationPrefix = '10.100.0.0/16';
  const defaultIpv4MaxSizePrefix = 24;
  const defaultIpv6Cidr = 'fd00:8::/64';
  const defaultDelegationPrefix = 'fd00:8:1::/48';
  const defaultWan = 'eth0';
  const hooks = buildNatHooks({
    ipv4Cidr: defaultIpv4Cidr,
    ipv4DelegationPrefix: defaultIpv4DelegationPrefix,
    ipv6Enabled: true,
    ipv6Cidr: defaultIpv6Cidr,
    ipv6DelegationPrefix: defaultDelegationPrefix,
    ipv6Nat66Enabled: true,
    wanInterface: defaultWan,
  });

  return {
    sessionSecret: process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex'),
    groups: buildDefaultGroups(now),
    users: [],
    invites: [],
    clients: [],
    internetGateways: [],
    apiTokens: [],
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
      ipv4DelegationPrefix: defaultIpv4DelegationPrefix,
      ipv4DelegationMaxSizePrefix: defaultIpv4MaxSizePrefix,
      ipv6Cidr: defaultIpv6Cidr,
      ipv6Enabled: true,
      ipv6DelegationPrefix: defaultDelegationPrefix,
      ipv6DelegationMaxSizePrefix: 64,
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
      oidcEnabled: true,
      ssoProviderName: 'OpenID Connect (OIDC)',
      ssoIssuerUrl: '',
      ssoClientId: '',
      localAuthEnabled: true,
      localSelfRegisterEnabled: false,
      localMinPasswordLength: 8,
      imprintMode: 'none',
      imprintUrl: '',
      imprintText: '',
      privacyMode: 'none',
      privacyUrl: '',
      privacyText: '',
      termsMode: 'none',
      termsUrl: '',
      termsText: '',
      termsVersion: 1,
      termsUpdatedAt: null,
      updatedBy: 'system',
      updatedAt: now,
    },
    ipPool: {
      nextHostOffset: 2,
      releasedOffsets: [],
      updatedAt: now,
    },
    firewall: {
      defaultPolicy: 'internet-only',
      allowSameUserCommunication: false,
      rules: [],
      updatedBy: 'system',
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
    ipv4DelegationPrefix?: string;
    ipv4DelegationMaxSizePrefix?: number;
    ipv6Enabled?: boolean;
    ipv6Cidr?: string;
    ipv6DelegationPrefix?: string;
    ipv6DelegationMaxSizePrefix?: number;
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
  firewall?: {
    defaultPolicy?: StoredFirewallDefaultPolicy;
    allowSameUserCommunication?: boolean;
  };
  legal?: {
    imprintMode?: ImprintMode;
    imprintUrl?: string;
    imprintText?: string;
    privacyMode?: ImprintMode;
    privacyUrl?: string;
    privacyText?: string;
    termsMode?: ImprintMode;
    termsUrl?: string;
    termsText?: string;
    termsVersion?: number;
  };
}

let cachedDb: WireGateDatabase | null = null;
let runtimeDbConfig: DatabaseRuntimeConfig | null = null;
let databaseMigrationInProgress = false;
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
      ipv4DelegationPrefix: db.serverSettings.ipv4DelegationPrefix,
      ipv4DelegationMaxSizePrefix: db.serverSettings.ipv4DelegationMaxSizePrefix,
      ipv6Enabled: db.serverSettings.ipv6Enabled,
      ipv6Cidr: db.serverSettings.ipv6Cidr,
      ipv6DelegationPrefix: db.serverSettings.ipv6DelegationPrefix,
      ipv6DelegationMaxSizePrefix: db.serverSettings.ipv6DelegationMaxSizePrefix,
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
    firewall: {
      defaultPolicy: db.firewall?.defaultPolicy || 'internet-only',
      allowSameUserCommunication: Boolean(db.firewall?.allowSameUserCommunication),
    },
    legal: {
      imprintMode: db.authConfig.imprintMode || 'none',
      imprintUrl: db.authConfig.imprintUrl || '',
      imprintText: db.authConfig.imprintText || '',
      privacyMode: db.authConfig.privacyMode || 'none',
      privacyUrl: db.authConfig.privacyUrl || '',
      privacyText: db.authConfig.privacyText || '',
      termsMode: db.authConfig.termsMode || 'none',
      termsUrl: db.authConfig.termsUrl || '',
      termsText: db.authConfig.termsText || '',
      termsVersion: getCurrentTermsVersion(db.authConfig),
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

function ensureRuntimeDbConfig(): DatabaseRuntimeConfig {
  if (!runtimeDbConfig) {
    runtimeDbConfig = loadDatabaseRuntimeConfig(DATA_DIR);
  }
  return runtimeDbConfig;
}

function persistDatabase(db: WireGateDatabase): void {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  const cfg = ensureRuntimeDbConfig();
  cachedDb = db;
  if (cfg.engine === 'mariadb' && getActiveMariaDbPool()) {
    enqueueMariaDbWrite(db);
    return;
  }
  writeWireGateToSqlite(cfg.sqlitePath, db);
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
      firewall: {
        defaultPolicy: db.firewall.defaultPolicy,
        allowSameUserCommunication: db.firewall.allowSameUserCommunication,
      },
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
      if (typeof s.ipv4DelegationPrefix === 'string') {
        const poolCheck = validateIpv4DelegationPoolCidr(s.ipv4DelegationPrefix);
        if (poolCheck.valid && poolCheck.canonical) {
          db.serverSettings.ipv4DelegationPrefix = poolCheck.canonical;
        }
      }
      if (
        typeof s.ipv4DelegationMaxSizePrefix === 'number' &&
        Number.isFinite(s.ipv4DelegationMaxSizePrefix)
      ) {
        const poolRange = parseIpv4CidrRange(db.serverSettings.ipv4DelegationPrefix);
        const minAllowed = Math.max(16, poolRange?.prefix ?? 16);
        db.serverSettings.ipv4DelegationMaxSizePrefix = Math.max(
          minAllowed,
          Math.min(30, Math.round(s.ipv4DelegationMaxSizePrefix))
        );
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
      if (
        typeof s.ipv6DelegationMaxSizePrefix === 'number' &&
        Number.isFinite(s.ipv6DelegationMaxSizePrefix)
      ) {
        db.serverSettings.ipv6DelegationMaxSizePrefix = Math.max(
          56,
          Math.min(64, Math.round(s.ipv6DelegationMaxSizePrefix))
        );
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

    if (parsed.firewall) {
      const f = parsed.firewall;
      if (f.defaultPolicy === 'internet-only' || f.defaultPolicy === 'allow-all-vpn') {
        db.firewall.defaultPolicy = f.defaultPolicy;
      }
      if (typeof f.allowSameUserCommunication === 'boolean') {
        db.firewall.allowSameUserCommunication = f.allowSameUserCommunication;
      }
      db.firewall.updatedBy = 'yaml-console';
      db.firewall.updatedAt = now;
    }

    if (parsed.legal && typeof parsed.legal === 'object') {
      const l = parsed.legal;
      const nextMode: ImprintMode =
        l.imprintMode === 'url' || l.imprintMode === 'text' || l.imprintMode === 'none'
          ? l.imprintMode
          : db.authConfig.imprintMode || 'none';
      const nextUrl =
        typeof l.imprintUrl === 'string'
          ? sanitizeImprintUrl(l.imprintUrl) ?? db.authConfig.imprintUrl
          : db.authConfig.imprintUrl;
      const nextText =
        typeof l.imprintText === 'string'
          ? l.imprintText.trim().slice(0, 10000)
          : db.authConfig.imprintText;
      if (nextMode === 'url' && nextUrl) {
        db.authConfig.imprintMode = 'url';
        db.authConfig.imprintUrl = nextUrl;
        db.authConfig.imprintText = '';
      } else if (nextMode === 'text' && nextText) {
        db.authConfig.imprintMode = 'text';
        db.authConfig.imprintText = nextText;
        db.authConfig.imprintUrl = '';
      } else if (l.imprintMode === 'none') {
        db.authConfig.imprintMode = 'none';
        db.authConfig.imprintUrl = '';
        db.authConfig.imprintText = '';
      }

      const nextPrivacyMode: ImprintMode =
        l.privacyMode === 'url' || l.privacyMode === 'text' || l.privacyMode === 'none'
          ? l.privacyMode
          : db.authConfig.privacyMode || 'none';
      const nextPrivacyUrl =
        typeof l.privacyUrl === 'string'
          ? sanitizeImprintUrl(l.privacyUrl) ?? db.authConfig.privacyUrl
          : db.authConfig.privacyUrl;
      const nextPrivacyText =
        typeof l.privacyText === 'string'
          ? l.privacyText.trim().slice(0, 25000)
          : db.authConfig.privacyText;
      if (nextPrivacyMode === 'url' && nextPrivacyUrl) {
        db.authConfig.privacyMode = 'url';
        db.authConfig.privacyUrl = nextPrivacyUrl;
        db.authConfig.privacyText = '';
      } else if (nextPrivacyMode === 'text' && nextPrivacyText) {
        db.authConfig.privacyMode = 'text';
        db.authConfig.privacyText = nextPrivacyText;
        db.authConfig.privacyUrl = '';
      } else if (l.privacyMode === 'none') {
        db.authConfig.privacyMode = 'none';
        db.authConfig.privacyUrl = '';
        db.authConfig.privacyText = '';
      }

      const nextTermsMode: ImprintMode =
        l.termsMode === 'url' || l.termsMode === 'text' || l.termsMode === 'none'
          ? l.termsMode
          : db.authConfig.termsMode || 'none';
      const nextTermsUrl =
        typeof l.termsUrl === 'string'
          ? sanitizeImprintUrl(l.termsUrl) ?? db.authConfig.termsUrl
          : db.authConfig.termsUrl;
      const nextTermsText =
        typeof l.termsText === 'string'
          ? l.termsText.trim().slice(0, 25000)
          : db.authConfig.termsText;
      if (nextTermsMode === 'url' && nextTermsUrl) {
        db.authConfig.termsMode = 'url';
        db.authConfig.termsUrl = nextTermsUrl;
        db.authConfig.termsText = '';
      } else if (nextTermsMode === 'text' && nextTermsText) {
        db.authConfig.termsMode = 'text';
        db.authConfig.termsText = nextTermsText;
        db.authConfig.termsUrl = '';
      } else if (l.termsMode === 'none') {
        db.authConfig.termsMode = 'none';
        db.authConfig.termsUrl = '';
        db.authConfig.termsText = '';
      }

      if (
        typeof l.termsVersion === 'number' &&
        Number.isFinite(l.termsVersion) &&
        l.termsVersion >= 1
      ) {
        const nextVer = Math.min(1000000, Math.floor(l.termsVersion));
        if (nextVer !== getCurrentTermsVersion(db.authConfig)) {
          db.authConfig.termsVersion = nextVer;
          db.authConfig.termsUpdatedAt = now;
        }
      }

      db.authConfig.updatedBy = 'yaml-console';
      db.authConfig.updatedAt = now;
    }

    const afterSnapshot = JSON.stringify({
      auth: db.authConfig,
      server: db.serverSettings,
      secrets: db.serverSecrets,
      firewall: {
        defaultPolicy: db.firewall.defaultPolicy,
        allowSameUserCommunication: db.firewall.allowSameUserCommunication,
      },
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
      persistDatabase(db);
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

function normalizeAndUpgradeDatabase(parsed: WireGateDatabase): boolean {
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

  if (
    typeof parsed.serverSettings.ipv4DelegationPrefix !== 'string' ||
    !parsed.serverSettings.ipv4DelegationPrefix.trim()
  ) {
    parsed.serverSettings.ipv4DelegationPrefix = '10.100.0.0/16';
    mutated = true;
  }
  if (
    typeof parsed.serverSettings.ipv4DelegationMaxSizePrefix !== 'number' ||
    !Number.isFinite(parsed.serverSettings.ipv4DelegationMaxSizePrefix)
  ) {
    parsed.serverSettings.ipv4DelegationMaxSizePrefix = 24;
    mutated = true;
  }
  if (
    typeof parsed.serverSettings.ipv6DelegationMaxSizePrefix !== 'number' ||
    !Number.isFinite(parsed.serverSettings.ipv6DelegationMaxSizePrefix)
  ) {
    parsed.serverSettings.ipv6DelegationMaxSizePrefix = 64;
    mutated = true;
  }

  if (Array.isArray(parsed.clients)) {
    for (const client of parsed.clients) {
      if (!client.ipv6Address && parsed.serverSettings.ipv6Enabled) {
        client.ipv6Address = computeClientIpv6(parsed.serverSettings.ipv6Cidr, client.hostOffset);
        mutated = true;
      }
      if (typeof client.ipv6RoutedSubnets !== 'string') {
        client.ipv6RoutedSubnets = '';
        mutated = true;
      }
      if (typeof client.ipv4RoutedSubnets !== 'string') {
        client.ipv4RoutedSubnets = '';
        mutated = true;
      }
    }
  }

  if (!parsed.firewall) {
    parsed.firewall = {
      defaultPolicy: 'internet-only',
      allowSameUserCommunication: false,
      rules: [],
      updatedBy: 'system',
      updatedAt: new Date().toISOString(),
    };
    mutated = true;
  }

  if (!Array.isArray(parsed.internetGateways)) {
    parsed.internetGateways = [];
    mutated = true;
  }

  if (!Array.isArray(parsed.apiTokens)) {
    parsed.apiTokens = [];
    mutated = true;
  }

  if ('apiEnabledForUsers' in parsed.serverSettings) {
    delete (parsed.serverSettings as Record<string, unknown>).apiEnabledForUsers;
    mutated = true;
  }

  if (
    parsed.authConfig.imprintMode !== 'none' &&
    parsed.authConfig.imprintMode !== 'text' &&
    parsed.authConfig.imprintMode !== 'url'
  ) {
    parsed.authConfig.imprintMode = 'none';
    mutated = true;
  }
  if (typeof parsed.authConfig.imprintUrl !== 'string') {
    parsed.authConfig.imprintUrl = '';
    mutated = true;
  }
  if (typeof parsed.authConfig.imprintText !== 'string') {
    parsed.authConfig.imprintText = '';
    mutated = true;
  }
  if (
    parsed.authConfig.privacyMode !== 'none' &&
    parsed.authConfig.privacyMode !== 'text' &&
    parsed.authConfig.privacyMode !== 'url'
  ) {
    parsed.authConfig.privacyMode = 'none';
    mutated = true;
  }
  if (typeof parsed.authConfig.privacyUrl !== 'string') {
    parsed.authConfig.privacyUrl = '';
    mutated = true;
  }
  if (typeof parsed.authConfig.privacyText !== 'string') {
    parsed.authConfig.privacyText = '';
    mutated = true;
  }
  if (
    parsed.authConfig.termsMode !== 'none' &&
    parsed.authConfig.termsMode !== 'text' &&
    parsed.authConfig.termsMode !== 'url'
  ) {
    parsed.authConfig.termsMode = 'none';
    mutated = true;
  }
  if (typeof parsed.authConfig.termsUrl !== 'string') {
    parsed.authConfig.termsUrl = '';
    mutated = true;
  }
  if (typeof parsed.authConfig.termsText !== 'string') {
    parsed.authConfig.termsText = '';
    mutated = true;
  }
  if (
    typeof parsed.authConfig.termsVersion !== 'number' ||
    !Number.isFinite(parsed.authConfig.termsVersion) ||
    parsed.authConfig.termsVersion < 1
  ) {
    parsed.authConfig.termsVersion = 1;
    mutated = true;
  }
  if (
    parsed.authConfig.termsUpdatedAt !== null &&
    typeof parsed.authConfig.termsUpdatedAt !== 'string'
  ) {
    parsed.authConfig.termsUpdatedAt = null;
    mutated = true;
  }

  if (ensureSystemGroups(parsed)) {
    mutated = true;
  }

  return mutated;
}

function tryReadLegacyJsonDatabase(): WireGateDatabase | null {
  if (!fs.existsSync(LEGACY_JSON_FILE)) {
    return null;
  }
  try {
    const raw = fs.readFileSync(LEGACY_JSON_FILE, 'utf-8');
    const parsed = JSON.parse(raw) as WireGateDatabase;
    if (parsed && Array.isArray(parsed.users) && parsed.serverSettings && parsed.authConfig) {
      return parsed;
    }
  } catch {
    // Ignore malformed legacy file
  }
  return null;
}

function archiveLegacyJsonFile(): void {
  if (!fs.existsSync(LEGACY_JSON_FILE)) return;
  try {
    const target = fs.existsSync(LEGACY_JSON_BACKUP)
      ? `${LEGACY_JSON_FILE}.${Date.now()}.migrated.bak`
      : LEGACY_JSON_BACKUP;
    fs.renameSync(LEGACY_JSON_FILE, target);
  } catch (err) {
    console.warn('Warnung: Legacy wiregate.json konnte nicht archiviert werden:', err);
  }
}

function initializeSqliteSync(cfg: DatabaseRuntimeConfig): WireGateDatabase {
  const existing = readWireGateFromSqlite(cfg.sqlitePath);
  if (existing) {
    const mutated = normalizeAndUpgradeDatabase(existing);
    cachedDb = existing;
    if (mutated) {
      writeWireGateToSqlite(cfg.sqlitePath, existing);
    }
    if (!fs.existsSync(getDatabaseConfigPath(DATA_DIR))) {
      saveDatabaseRuntimeConfig(DATA_DIR, cfg);
    }
    syncFromYamlIfChanged(cachedDb);
    return cachedDb;
  }

  // Seamless one-time upgrade from legacy wiregate.json -> SQLite
  const legacy = tryReadLegacyJsonDatabase();
  if (legacy) {
    normalizeAndUpgradeDatabase(legacy);
    appendAuditLog(
      legacy,
      'system',
      'system@wiregate.local',
      'DATABASE_MIGRATED',
      'sqlite',
      `Automatische Migration von wiregate.json nach SQLite (${path.basename(cfg.sqlitePath)}) abgeschlossen`
    );
    cachedDb = legacy;
    writeWireGateToSqlite(cfg.sqlitePath, legacy);
    archiveLegacyJsonFile();
    saveDatabaseRuntimeConfig(DATA_DIR, cfg);
    syncFromYamlIfChanged(cachedDb);
    return cachedDb;
  }

  // Brand-new installation: initialize SQLite by default
  cachedDb = createInitialDatabase();
  writeWireGateToSqlite(cfg.sqlitePath, cachedDb);
  saveDatabaseRuntimeConfig(DATA_DIR, cfg);
  if (!fs.existsSync(YAML_FILE)) {
    writeYamlFile(cachedDb);
  } else {
    syncFromYamlIfChanged(cachedDb);
  }
  return cachedDb;
}

export async function initDatabaseStore(): Promise<WireGateDatabase> {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }

  const cfg = loadDatabaseRuntimeConfig(DATA_DIR);
  runtimeDbConfig = cfg;

  if (cfg.engine === 'mariadb') {
    if (!isMariaDbConfigured(cfg.mariadb)) {
      throw new Error(
        'MariaDB ist als aktive Datenbank konfiguriert, aber Host, Datenbankname oder Benutzer fehlen.'
      );
    }
    const pool = await connectActiveMariaDbPool(cfg.mariadb);
    let loaded = await readWireGateFromMariaDb(pool);
    if (loaded) {
      const mutated = normalizeAndUpgradeDatabase(loaded);
      cachedDb = loaded;
      if (mutated) {
        await writeWireGateToMariaDb(pool, loaded);
      }
    } else {
      loaded = createInitialDatabase();
      cachedDb = loaded;
      await writeWireGateToMariaDb(pool, loaded);
    }
    if (!fs.existsSync(getDatabaseConfigPath(DATA_DIR))) {
      saveDatabaseRuntimeConfig(DATA_DIR, cfg);
    }
    if (!fs.existsSync(YAML_FILE)) {
      writeYamlFile(cachedDb);
    } else {
      syncFromYamlIfChanged(cachedDb);
    }
    return cachedDb;
  }

  return initializeSqliteSync(cfg);
}

export function loadDb(): WireGateDatabase {
  if (cachedDb) {
    syncFromYamlIfChanged(cachedDb);
    return cachedDb;
  }

  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }

  const cfg = ensureRuntimeDbConfig();
  return initializeSqliteSync(cfg);
}

export function saveDb(db: WireGateDatabase): void {
  persistDatabase(db);
  const nextYaml = renderWireGateYaml(db);
  if (!fs.existsSync(YAML_FILE) || nextYaml !== lastWrittenYamlContent) {
    writeYamlFile(db);
  }
}

export function getDatabaseSummaryForStatus(): {
  engine: DatabaseEngine;
  sqlitePath: string;
  mariadbHost: string;
  mariadbPort: number;
  mariadbDatabase: string;
  mariadbConnected: boolean;
} {
  const cfg = ensureRuntimeDbConfig();
  const mState = getActiveMariaDbState();
  return {
    engine: cfg.engine,
    sqlitePath: cfg.sqlitePath,
    mariadbHost: cfg.mariadb.host,
    mariadbPort: cfg.mariadb.port,
    mariadbDatabase: cfg.mariadb.database,
    mariadbConnected: cfg.engine === 'mariadb' ? mState.connected : false,
  };
}

export async function getDatabaseStatus(): Promise<DatabaseStatusInfo> {
  const db = loadDb();
  const cfg = ensureRuntimeDbConfig();
  const sqliteStats = inspectSqliteFile(cfg.sqlitePath);
  const mState = getActiveMariaDbState();

  return {
    engine: cfg.engine,
    sqlite: sqliteStats,
    mariadb: {
      ...toPublicMariaDbConfig(cfg.mariadb),
      configured: isMariaDbConfigured(cfg.mariadb),
      connected: cfg.engine === 'mariadb' ? mState.connected : false,
      serverVersion: cfg.engine === 'mariadb' ? mState.serverVersion : null,
      lastWriteError: cfg.engine === 'mariadb' ? mState.lastWriteError : null,
      pendingWrites: cfg.engine === 'mariadb' ? mState.pendingWrites : 0,
    },
    activeCounts: countDatabaseRecords(db),
    lastMigration: cfg.lastMigration,
    legacyJsonBackupPresent: fs.existsSync(LEGACY_JSON_BACKUP),
    envOverridesActive: hasEnvDatabaseOverrides(),
    updatedAt: cfg.updatedAt,
    updatedBy: cfg.updatedBy,
  };
}

export async function testMariaDbSettings(
  input: ValidateMariaDbInput
): Promise<MariaDbTestResult> {
  const cfg = ensureRuntimeDbConfig();
  const validation = validateMariaDbConfig(input, cfg.mariadb);
  if (!validation.valid) {
    return {
      ok: false,
      serverVersion: null,
      latencyMs: 0,
      hasExistingData: false,
      existingCounts: null,
      error: validation.error,
    };
  }
  return testMariaDbConnection(validation.config);
}

export async function saveMariaDbSettings(
  input: ValidateMariaDbInput,
  actor: { uid: string; email: string }
): Promise<DatabaseStatusInfo> {
  const cfg = ensureRuntimeDbConfig();
  const validation = validateMariaDbConfig(input, cfg.mariadb);
  if (!validation.valid) {
    throw new Error(validation.error);
  }

  const now = new Date().toISOString();
  // If MariaDB is currently active, verify the new credentials before reconnecting
  if (cfg.engine === 'mariadb') {
    const test = await testMariaDbConnection(validation.config);
    if (!test.ok) {
      throw new Error(
        `Verbindung mit den neuen MariaDB-Zugangsdaten fehlgeschlagen: ${test.error || 'Unbekannter Fehler'}`
      );
    }
    await flushMariaDbWrites();
    await connectActiveMariaDbPool(validation.config);
  }

  cfg.mariadb = validation.config;
  cfg.updatedAt = now;
  cfg.updatedBy = actor.email;
  saveDatabaseRuntimeConfig(DATA_DIR, cfg);

  const db = loadDb();
  appendAuditLog(
    db,
    actor.uid,
    actor.email,
    'DATABASE_CONFIG_UPDATED',
    'mariadb',
    `MariaDB-Zugangsdaten gespeichert (${validation.config.user}@${validation.config.host}:${validation.config.port}/${validation.config.database}, SSL=${validation.config.ssl ? 'an' : 'aus'})`
  );
  saveDb(db);

  return getDatabaseStatus();
}

export async function migrateDatabaseBackend(params: {
  targetEngine: DatabaseEngine;
  mode?: 'copy' | 'use-existing';
  mariadb?: ValidateMariaDbInput;
  actor: { uid: string; email: string };
}): Promise<DatabaseMigrationResult> {
  if (databaseMigrationInProgress) {
    throw new Error('Eine Datenbank-Migration läuft bereits. Bitte kurz warten.');
  }

  const cfg = ensureRuntimeDbConfig();
  const fromEngine = cfg.engine;
  const toEngine = params.targetEngine;
  const mode: 'copy' | 'use-existing' =
    params.mode === 'use-existing' ? 'use-existing' : 'copy';

  if (toEngine !== 'sqlite' && toEngine !== 'mariadb') {
    throw new Error('Ungültige Ziel-Datenbank ausgewählt.');
  }
  if (fromEngine === toEngine) {
    throw new Error(
      `WireGate verwendet bereits ${toEngine === 'mariadb' ? 'MariaDB' : 'SQLite'}.`
    );
  }

  databaseMigrationInProgress = true;
  try {
    // Ensure any queued writes on the current engine finish first
    await flushMariaDbWrites();
    const currentDb = loadDb();
    const now = new Date().toISOString();

    if (fromEngine === 'sqlite' && toEngine === 'mariadb') {
      const validation = validateMariaDbConfig(params.mariadb || {}, cfg.mariadb);
      if (!validation.valid) {
        throw new Error(validation.error);
      }
      const targetMariaCfg = validation.config;

      // Test & prepare target MariaDB database in an isolated pool first
      const stagingPool = createMariaDbPool(targetMariaCfg);
      let nextDb: WireGateDatabase;
      try {
        await stagingPool.query('SELECT 1');

        if (mode === 'use-existing') {
          const existing = await readWireGateFromMariaDb(stagingPool);
          if (!existing) {
            throw new Error(
              'In der Ziel-MariaDB-Datenbank wurden keine bestehenden WireGate-Daten gefunden.'
            );
          }
          normalizeAndUpgradeDatabase(existing);
          appendAuditLog(
            existing,
            params.actor.uid,
            params.actor.email,
            'DATABASE_MIGRATED',
            'sqlite->mariadb',
            `Auf bestehende MariaDB-Datenbank umgeschaltet (${targetMariaCfg.host}:${targetMariaCfg.port}/${targetMariaCfg.database})`
          );
          await writeWireGateToMariaDb(stagingPool, existing);
          nextDb = existing;
        } else {
          const cloned = structuredClone(currentDb);
          const preCounts = countDatabaseRecords(cloned);
          appendAuditLog(
            cloned,
            params.actor.uid,
            params.actor.email,
            'DATABASE_MIGRATED',
            'sqlite->mariadb',
            `Datenbank von SQLite nach MariaDB (${targetMariaCfg.host}:${targetMariaCfg.port}/${targetMariaCfg.database}) migriert (${preCounts.users} Benutzer, ${preCounts.clients} Clients, ${preCounts.groups} Gruppen)`
          );
          await writeWireGateToMariaDb(stagingPool, cloned);
          nextDb = cloned;
        }
      } finally {
        try {
          await stagingPool.end();
        } catch {
          // Ignore staging pool cleanup error
        }
      }

      // Atomic switch: open active pool, persist config, close SQLite handle (keeping wiregate.db on disk as backup)
      await connectActiveMariaDbPool(targetMariaCfg);
      closeSqliteConnection();

      const finalCounts = countDatabaseRecords(nextDb);
      const summary: DatabaseMigrationSummary = {
        from: 'sqlite',
        to: 'mariadb',
        mode,
        migratedAt: now,
        actorEmail: params.actor.email,
        counts: finalCounts,
      };
      cfg.engine = 'mariadb';
      cfg.mariadb = targetMariaCfg;
      cfg.lastMigration = summary;
      cfg.updatedAt = now;
      cfg.updatedBy = params.actor.email;
      saveDatabaseRuntimeConfig(DATA_DIR, cfg);

      cachedDb = nextDb;
      writeYamlFile(nextDb);

      const status = await getDatabaseStatus();
      return {
        ok: true,
        from: 'sqlite',
        to: 'mariadb',
        mode,
        counts: finalCounts,
        status,
      };
    }

    // Direction: mariadb -> sqlite
    const safeSqlitePath = resolveSafeSqlitePath(DATA_DIR, cfg.sqlitePath);
    let nextDb: WireGateDatabase;

    if (mode === 'use-existing') {
      const existing = readWireGateFromSqlite(safeSqlitePath);
      if (!existing) {
        closeSqliteConnection();
        throw new Error(
          'In der lokalen SQLite-Datei wurden keine bestehenden WireGate-Daten gefunden.'
        );
      }
      normalizeAndUpgradeDatabase(existing);
      appendAuditLog(
        existing,
        params.actor.uid,
        params.actor.email,
        'DATABASE_MIGRATED',
        'mariadb->sqlite',
        `Auf bestehende lokale SQLite-Datenbank umgeschaltet (${path.basename(safeSqlitePath)})`
      );
      writeWireGateToSqlite(safeSqlitePath, existing);
      nextDb = existing;
    } else {
      const cloned = structuredClone(currentDb);
      const preCounts = countDatabaseRecords(cloned);
      appendAuditLog(
        cloned,
        params.actor.uid,
        params.actor.email,
        'DATABASE_MIGRATED',
        'mariadb->sqlite',
        `Datenbank von MariaDB zurück nach SQLite (${path.basename(safeSqlitePath)}) migriert (${preCounts.users} Benutzer, ${preCounts.clients} Clients, ${preCounts.groups} Gruppen)`
      );
      writeWireGateToSqlite(safeSqlitePath, cloned);
      nextDb = cloned;
    }

    // Close MariaDB pool after SQLite commit succeeded
    await closeActiveMariaDbPool();

    const finalCounts = countDatabaseRecords(nextDb);
    const summary: DatabaseMigrationSummary = {
      from: 'mariadb',
      to: 'sqlite',
      mode,
      migratedAt: now,
      actorEmail: params.actor.email,
      counts: finalCounts,
    };
    cfg.engine = 'sqlite';
    cfg.sqlitePath = safeSqlitePath;
    cfg.lastMigration = summary;
    cfg.updatedAt = now;
    cfg.updatedBy = params.actor.email;
    saveDatabaseRuntimeConfig(DATA_DIR, cfg);

    cachedDb = nextDb;
    writeYamlFile(nextDb);

    const status = await getDatabaseStatus();
    return {
      ok: true,
      from: 'mariadb',
      to: 'sqlite',
      mode,
      counts: finalCounts,
      status,
    };
  } finally {
    databaseMigrationInProgress = false;
  }
}

export async function flushDatabaseWrites(): Promise<void> {
  await flushMariaDbWrites();
}

export async function closeDatabaseConnections(): Promise<void> {
  await closeAllDatabaseDrivers();
}

export type {
  DatabaseEngine,
  DatabaseMigrationResult,
  DatabaseMigrationSummary,
  DatabaseStatusInfo,
  MariaDbTestResult,
  ValidateMariaDbInput,
};

export function toPublicUser(db: WireGateDatabase, u: StoredUser): PublicUserProfile {
  const connectionCount = db.clients.filter((c) => c.ownerId === u.uid).length;
  const group = resolveUserGroup(db, u);
  const permissions = getUserPermissions(db, u);
  const isGroupAdmin = group.id === DEFAULT_ADMIN_GROUP_ID;
  const canRequestSubnets =
    isGroupAdmin ||
    permissions.includes('clients.manage_all') ||
    permissions.includes('subnets.request_own');

  const resolvedMaxConnections =
    isGroupAdmin || group.maxConnections === null
      ? null
      : typeof group.maxConnections === 'number' && Number.isFinite(group.maxConnections)
        ? group.maxConnections
        : db.serverSettings.defaultConnectionLimit;

  return {
    uid: u.uid,
    username: u.username,
    email: u.email,
    displayName: u.displayName,
    photoURL: u.photoURL,
    role: isGroupAdmin ? 'admin' : 'user',
    groupId: group.id,
    groupName: group.name,
    permissions,
    status: u.status,
    maxConnections: resolvedMaxConnections,
    canRequestIpv4Subnets: canRequestSubnets,
    maxIpv4SubnetPrefix:
      isGroupAdmin
        ? null
        : typeof group.maxIpv4SubnetPrefix === 'number' && Number.isFinite(group.maxIpv4SubnetPrefix)
          ? group.maxIpv4SubnetPrefix
          : null,
    maxIpv6SubnetPrefix:
      isGroupAdmin
        ? null
        : typeof group.maxIpv6SubnetPrefix === 'number' && Number.isFinite(group.maxIpv6SubnetPrefix)
          ? group.maxIpv6SubnetPrefix
          : null,
    internetGatewayId: u.internetGatewayId || null,
    allowedInternetGatewayIds: isGroupAdmin
      ? (db.internetGateways || []).map((gw) => gw.id)
      : permissions.includes('gateways.select_own')
        ? sanitizeAllowedGatewayIds(db, group.allowedInternetGatewayIds)
        : [],
    connectionCount,
    ssoProvider: u.ssoProvider,
    mustChangePassword: u.mustChangePassword,
    termsAcceptedAt: u.termsAcceptedAt || null,
    termsAcceptedVersion:
      typeof u.termsAcceptedVersion === 'number' && Number.isFinite(u.termsAcceptedVersion)
        ? Math.floor(u.termsAcceptedVersion)
        : u.termsAcceptedAt
          ? 1
          : null,
    requiresTermsAcceptance: isTermsAcceptanceRequired(db, u),
    lastLoginAt: u.lastLoginAt,
    createdAt: u.createdAt,
    updatedAt: u.updatedAt,
  };
}

export function sanitizeGatewayInterfaceName(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!/^[a-zA-Z][a-zA-Z0-9_-]{1,14}$/.test(trimmed)) {
    return null;
  }
  return trimmed;
}

export function sanitizeWanInterfaceName(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!/^[a-zA-Z0-9_.:-]{1,15}$/.test(trimmed)) {
    return null;
  }
  return trimmed;
}

export function allocateInternetGatewaySlot(
  db: WireGateDatabase,
  preferredPort?: number | null
): {
  slot: number;
  interfaceName: string;
  routingTable: number;
  listenPort: number;
  tunnelServerIpv4: string;
  tunnelClientIpv4: string;
  tunnelServerIpv6: string;
  tunnelClientIpv6: string;
} | null {
  const gateways = Array.isArray(db.internetGateways) ? db.internetGateways : [];
  const usedSlots = new Set(gateways.map((g) => g.slot));
  const usedTables = new Set(gateways.map((g) => g.routingTable));
  const usedIfaces = new Set<string>([
    (db.serverSettings.interfaceName || 'wg0').toLowerCase(),
    ...gateways.map((g) => g.interfaceName.toLowerCase()),
  ]);
  const usedPorts = new Set<number>([
    db.serverSettings.listenPort,
    ...gateways.map((g) => g.listenPort),
  ]);

  let slot = -1;
  for (let candidate = 1; candidate <= 50; candidate += 1) {
    const candidateTable = 200 + candidate;
    const candidateIface = `wg-gw${candidate}`;
    if (
      !usedSlots.has(candidate) &&
      !usedTables.has(candidateTable) &&
      !usedIfaces.has(candidateIface.toLowerCase())
    ) {
      slot = candidate;
      break;
    }
  }
  if (slot === -1) return null;

  let listenPort = -1;
  if (
    typeof preferredPort === 'number' &&
    Number.isInteger(preferredPort) &&
    preferredPort >= 1024 &&
    preferredPort <= 65535 &&
    !usedPorts.has(preferredPort)
  ) {
    listenPort = preferredPort;
  } else {
    const basePort = Math.max(1024, Math.min(65400, (db.serverSettings.listenPort || 51820) + 1));
    for (let p = basePort; p <= 65535; p += 1) {
      if (!usedPorts.has(p)) {
        listenPort = p;
        break;
      }
    }
    if (listenPort === -1) {
      for (let p = 51821; p >= 1024; p -= 1) {
        if (!usedPorts.has(p)) {
          listenPort = p;
          break;
        }
      }
    }
  }
  if (listenPort === -1) return null;

  const hexSlot = slot.toString(16).padStart(2, '0');
  return {
    slot,
    interfaceName: `wg-gw${slot}`,
    routingTable: 200 + slot,
    listenPort,
    tunnelServerIpv4: `10.250.${slot}.1`,
    tunnelClientIpv4: `10.250.${slot}.2`,
    tunnelServerIpv6: `fd00:8:f0${hexSlot}::1`,
    tunnelClientIpv6: `fd00:8:f0${hexSlot}::2`,
  };
}

export function validateGatewayAssignment(
  db: WireGateDatabase,
  raw: unknown,
  options: { allowDirectOverride: boolean }
): { valid: true; value: string | null } | { valid: false; error: string } {
  if (raw === null || raw === undefined || raw === '') {
    return { valid: true, value: null };
  }
  if (typeof raw !== 'string') {
    return { valid: false, error: 'Ungültige Internet-Gateway-Auswahl.' };
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    return { valid: true, value: null };
  }
  if (trimmed === GATEWAY_DIRECT_OVERRIDE) {
    if (!options.allowDirectOverride) {
      return { valid: false, error: 'Direkt-Überschreibung ist auf Gruppenebene nicht erforderlich.' };
    }
    return { valid: true, value: GATEWAY_DIRECT_OVERRIDE };
  }
  const exists = (db.internetGateways || []).some((g) => g.id === trimmed);
  if (!exists) {
    return { valid: false, error: 'Das ausgewählte Internet-Gateway existiert nicht.' };
  }
  return { valid: true, value: trimmed };
}

export function sanitizeAllowedGatewayIds(
  db: WireGateDatabase,
  raw: unknown
): string[] {
  if (!Array.isArray(raw)) return [];
  const validGatewayIds = new Set((db.internetGateways || []).map((g) => g.id));
  const seen = new Set<string>();
  const clean: string[] = [];
  for (const item of raw) {
    if (typeof item !== 'string') continue;
    const trimmed = item.trim();
    if (!trimmed || trimmed === GATEWAY_DIRECT_OVERRIDE) continue;
    if (!validGatewayIds.has(trimmed) || seen.has(trimmed)) continue;
    seen.add(trimmed);
    clean.push(trimmed);
  }
  return clean;
}

export function resolveEffectiveInternetGateway(
  db: WireGateDatabase,
  client: Pick<StoredClient, 'ownerId' | 'internetGatewayId'>
): EffectiveGatewayResolution {
  const gateways = Array.isArray(db.internetGateways) ? db.internetGateways : [];
  const findEnabled = (id: string | null | undefined): StoredInternetGateway | null => {
    if (!id || id === GATEWAY_DIRECT_OVERRIDE) return null;
    const gw = gateways.find((g) => g.id === id);
    return gw && gw.enabled ? gw : null;
  };

  // 1. Explicit client-level setting takes highest precedence
  if (client.internetGatewayId === GATEWAY_DIRECT_OVERRIDE) {
    return { gateway: null, gatewayId: null, gatewayName: null, source: 'client' };
  }
  if (client.internetGatewayId) {
    const gw = findEnabled(client.internetGatewayId);
    if (gw) {
      return { gateway: gw, gatewayId: gw.id, gatewayName: gw.name, source: 'client' };
    }
  }

  // 2. User-level setting
  const owner = db.users.find((u) => u.uid === client.ownerId);
  if (owner) {
    if (owner.internetGatewayId === GATEWAY_DIRECT_OVERRIDE) {
      return { gateway: null, gatewayId: null, gatewayName: null, source: 'user' };
    }
    if (owner.internetGatewayId) {
      const gw = findEnabled(owner.internetGatewayId);
      if (gw) {
        return { gateway: gw, gatewayId: gw.id, gatewayName: gw.name, source: 'user' };
      }
    }

    // 3. Group-level setting
    const group = resolveUserGroup(db, owner);
    if (group?.internetGatewayId) {
      const gw = findEnabled(group.internetGatewayId);
      if (gw) {
        return { gateway: gw, gatewayId: gw.id, gatewayName: gw.name, source: 'group' };
      }
    }
  }

  // 4. Default: direct Server WAN
  return { gateway: null, gatewayId: null, gatewayName: null, source: 'default' };
}

export function clearGatewayReferences(db: WireGateDatabase, gatewayId: string): void {
  for (const group of db.groups) {
    if (group.internetGatewayId === gatewayId) {
      group.internetGatewayId = null;
    }
    if (Array.isArray(group.allowedInternetGatewayIds)) {
      group.allowedInternetGatewayIds = group.allowedInternetGatewayIds.filter(
        (id) => id !== gatewayId
      );
    }
  }
  for (const user of db.users) {
    if (user.internetGatewayId === gatewayId) {
      user.internetGatewayId = null;
    }
  }
  for (const client of db.clients) {
    if (client.internetGatewayId === gatewayId) {
      client.internetGatewayId = null;
    }
  }
}

export function renderGatewayClientWireGuardConfig(
  gw: StoredInternetGateway,
  server: StoredServerSettings
): string {
  const wan = sanitizeWanInterfaceName(gw.gatewayWanInterface) || 'eth0';
  const addresses = [`${gw.tunnelClientIpv4}/30`];
  const allowedIps = [`${gw.tunnelServerIpv4}/32`];
  if (server.ipv6Enabled && gw.tunnelClientIpv6 && gw.tunnelServerIpv6) {
    addresses.push(`${gw.tunnelClientIpv6}/64`);
    allowedIps.push(`${gw.tunnelServerIpv6}/128`);
  }

  const lines: string[] = [
    `# WireGate Internet-Gateway (Exit Node): ${gw.name}`,
    `# Server-Interface: ${gw.interfaceName} | Routing-Tabelle: ${gw.routingTable}`,
    '# Auf dem entfernten Gateway-Host installieren (z.B. /etc/wireguard/wg-exit.conf)',
    '[Interface]',
    `PrivateKey = ${gw.clientPrivateKey}`,
    `Address = ${addresses.join(', ')}`,
  ];

  if (gw.mtu > 0) {
    lines.push(`MTU = ${gw.mtu}`);
  }

  if (gw.includeMasqueradeHook) {
    const upParts = [
      'sysctl -w net.ipv4.ip_forward=1',
      `iptables -A FORWARD -i %i -o ${wan} -j ACCEPT`,
      `iptables -A FORWARD -i ${wan} -o %i -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT`,
      `iptables -t nat -A POSTROUTING -o ${wan} -j MASQUERADE`,
    ];
    const downParts = [
      `iptables -D FORWARD -i %i -o ${wan} -j ACCEPT || true`,
      `iptables -D FORWARD -i ${wan} -o %i -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT || true`,
      `iptables -t nat -D POSTROUTING -o ${wan} -j MASQUERADE || true`,
    ];
    if (server.ipv6Enabled) {
      upParts.push(
        'sysctl -w net.ipv6.conf.all.forwarding=1',
        `ip6tables -A FORWARD -i %i -o ${wan} -j ACCEPT`,
        `ip6tables -A FORWARD -i ${wan} -o %i -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT`,
        `ip6tables -t nat -A POSTROUTING -o ${wan} -j MASQUERADE`
      );
      downParts.push(
        `ip6tables -D FORWARD -i %i -o ${wan} -j ACCEPT || true`,
        `ip6tables -D FORWARD -i ${wan} -o %i -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT || true`,
        `ip6tables -t nat -D POSTROUTING -o ${wan} -j MASQUERADE || true`
      );
    }
    lines.push(`PostUp = ${upParts.join('; ')}`);
    lines.push(`PostDown = ${downParts.join('; ')}`);
  }

  lines.push('');
  lines.push('[Peer]');
  lines.push(`PublicKey = ${gw.serverPublicKey}`);
  if (gw.presharedKey) {
    lines.push(`PresharedKey = ${gw.presharedKey}`);
  }
  lines.push(`AllowedIPs = ${allowedIps.join(', ')}`);
  lines.push(`Endpoint = ${server.endpoint.trim()}:${gw.listenPort}`);
  if (gw.persistentKeepalive > 0) {
    lines.push(`PersistentKeepalive = ${gw.persistentKeepalive}`);
  }

  return `${lines.join('\n')}\n`;
}

export function toPublicInternetGatewaySummary(
  gw: StoredInternetGateway
): PublicInternetGatewaySummary {
  return {
    id: gw.id,
    name: gw.name,
    description: gw.description,
    enabled: gw.enabled,
    interfaceName: gw.interfaceName,
    listenPort: gw.listenPort,
    routingTable: gw.routingTable,
  };
}

export function toPublicInternetGateway(
  db: WireGateDatabase,
  gw: StoredInternetGateway
): PublicInternetGateway {
  const assignedGroupCount = db.groups.filter((g) => g.internetGatewayId === gw.id).length;
  const assignedUserCount = db.users.filter((u) => u.internetGatewayId === gw.id).length;
  const assignedClientCount = db.clients.filter((c) => c.internetGatewayId === gw.id).length;
  const effectiveClientCount = db.clients.filter(
    (c) => resolveEffectiveInternetGateway(db, c).gatewayId === gw.id
  ).length;

  return {
    id: gw.id,
    name: gw.name,
    description: gw.description,
    enabled: gw.enabled,
    slot: gw.slot,
    interfaceName: gw.interfaceName,
    listenPort: gw.listenPort,
    routingTable: gw.routingTable,
    tunnelServerIpv4: gw.tunnelServerIpv4,
    tunnelClientIpv4: gw.tunnelClientIpv4,
    tunnelServerIpv6: gw.tunnelServerIpv6,
    tunnelClientIpv6: gw.tunnelClientIpv6,
    serverPublicKey: gw.serverPublicKey,
    clientPublicKey: gw.clientPublicKey,
    clientPrivateKey: gw.clientPrivateKey,
    presharedKey: gw.presharedKey,
    gatewayWanInterface: gw.gatewayWanInterface,
    includeMasqueradeHook: gw.includeMasqueradeHook,
    mtu: gw.mtu,
    persistentKeepalive: gw.persistentKeepalive,
    assignedGroupCount,
    assignedUserCount,
    assignedClientCount,
    effectiveClientCount,
    configText: renderGatewayClientWireGuardConfig(gw, db.serverSettings),
    createdAt: gw.createdAt,
    updatedAt: gw.updatedAt,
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

export function hashApiToken(rawToken: string): string {
  return crypto.createHash('sha256').update(rawToken).digest('hex');
}

export function generateApiToken(): {
  rawToken: string;
  tokenPrefix: string;
  tokenHash: string;
} {
  const rawToken = `wgk_${crypto.randomBytes(32).toString('base64url')}`;
  return {
    rawToken,
    tokenPrefix: rawToken.slice(0, 12),
    tokenHash: hashApiToken(rawToken),
  };
}

export function verifyApiTokenHash(rawToken: string, storedHash: string): boolean {
  const computed = hashApiToken(rawToken);
  const a = Buffer.from(computed, 'hex');
  const b = Buffer.from(storedHash, 'hex');
  if (a.length !== b.length || a.length === 0) return false;
  return crypto.timingSafeEqual(a, b);
}

export function canUserUseApi(
  db: WireGateDatabase,
  u: Pick<StoredUser, 'role' | 'groupId' | 'status'>
): boolean {
  if (u.status !== 'active') return false;
  return isAdminUser(u) || userHasPermission(db, u, 'api.use');
}

export function toPublicApiToken(db: WireGateDatabase, t: StoredApiToken): PublicApiToken {
  const owner = db.users.find((u) => u.uid === t.userId);
  const group = owner ? resolveUserGroup(db, owner) : null;
  return {
    id: t.id,
    userId: t.userId,
    userEmail: owner?.email || 'unknown',
    userDisplayName: owner?.displayName || 'Unbekannt',
    userGroupName: group?.name || 'User',
    name: t.name,
    tokenPrefix: t.tokenPrefix,
    expiresAt: t.expiresAt,
    lastUsedAt: t.lastUsedAt,
    createdAt: t.createdAt,
  };
}

export function renderClientWireGuardConfig(
  client: StoredClient,
  server: StoredServerSettings,
  options?: { profile?: 'standard' | 'fritzbox' }
): string {
  const isFritzBox = options?.profile === 'fritzbox';
  const addresses = [`${client.ipv4Address}/32`];
  if (server.ipv6Enabled && client.ipv6Address) {
    addresses.push(`${client.ipv6Address}/128`);
  }

  const routedIpv4 = parseIpv4SubnetList(client.ipv4RoutedSubnets || '');
  const routedIpv6 = server.ipv6Enabled
    ? parseIpv6SubnetList(client.ipv6RoutedSubnets || '')
    : [];

  const lines: string[] = [
    `# WireGate Client: ${client.name}`,
    `# Owner: ${client.ownerEmail}`,
  ];
  if (isFritzBox) {
    lines.push('# Profile: FRITZ!Box (without Address and DNS)');
  }
  if (routedIpv4.length > 0) {
    lines.push(`# Delegierte IPv4-Subnetze (Server-seitig geroutet): ${routedIpv4.join(', ')}`);
  }
  if (routedIpv6.length > 0) {
    lines.push(
      `# Delegierte IPv6-Subnetze (Server-seitig geroutet + NAT66): ${routedIpv6.join(', ')}`
    );
  }

  lines.push('[Interface]');
  lines.push(`PrivateKey = ${client.privateKey || '<CLIENT_PRIVATE_KEY_NOT_IMPORTED>'}`);
  if (!isFritzBox) {
    lines.push(`Address = ${addresses.join(', ')}`);
    if (client.dns.trim()) {
      lines.push(`DNS = ${client.dns.trim()}`);
    }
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
