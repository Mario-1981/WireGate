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

export const GATEWAY_DIRECT_OVERRIDE = '__direct__';
export type GatewayAssignmentSource = 'client' | 'user' | 'group' | 'default';

export interface GatewayRuntimeStatus {
  gatewayId: string;
  interfaceName: string;
  runtimeEnabled: boolean;
  interfaceUp: boolean;
  configFileExists: boolean;
  connected: boolean;
  endpoint: string;
  latestHandshake: number;
  transferRx: number;
  transferTx: number;
}

export interface InternetGatewaySummary {
  id: string;
  name: string;
  description: string;
  enabled: boolean;
  interfaceName: string;
  listenPort: number;
  routingTable: number;
}

export interface InternetGateway extends InternetGatewaySummary {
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
  runtime?: GatewayRuntimeStatus | null;
  createdAt: string;
  updatedAt: string;
}

export interface AdminGatewaysResponse {
  gateways: InternetGateway[];
  routingScript: string;
  runtimeEnabled: boolean;
  directOverrideToken: string;
}

export interface UserGroup {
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
  memberCount: number;
  inviteCount: number;
  createdAt: string;
  updatedAt: string;
}

export interface UserProfile {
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
  canRequestIpv4Subnets?: boolean;
  maxIpv4SubnetPrefix?: number | null;
  maxIpv6SubnetPrefix?: number | null;
  internetGatewayId?: string | null;
  allowedInternetGatewayIds?: string[];
  connectionCount: number;
  ssoProvider: string;
  mustChangePassword?: boolean;
  termsAcceptedAt?: string | null;
  termsAcceptedVersion?: number | null;
  requiresTermsAcceptance?: boolean;
  lastLoginAt: string;
  createdAt: string;
  updatedAt: string;
}

export function hasPermission(
  user: Pick<UserProfile, 'role' | 'groupId' | 'permissions'> | null | undefined,
  permission: PermissionKey
): boolean {
  if (!user) return false;
  if (user.role === 'admin' || user.groupId === 'admin') return true;
  return Array.isArray(user.permissions) && user.permissions.includes(permission);
}

export interface UserInvite {
  id: string;
  email: string;
  role: UserRole;
  groupId?: string;
  claimed: boolean;
  createdBy: string;
  createdAt: string;
  updatedAt: string;
}

export interface ServerSettings {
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

export interface ApiToken {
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

export interface ServerSecrets {
  serverPrivateKey: string;
  postUp: string;
  postDown: string;
  ssoClientSecret: string;
  updatedBy: string;
  updatedAt: string;
}

export interface WireGuardClient {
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
  effectiveInternetGatewayId?: string | null;
  effectiveInternetGatewayName?: string | null;
  effectiveInternetGatewaySource?: GatewayAssignmentSource;
  transferRx: number;
  transferTx: number;
  createdAt: string;
  updatedAt: string;
}

export interface AuditLog {
  id: string;
  actorUid: string;
  actorEmail: string;
  action: string;
  target: string;
  detail: string;
  createdAt: string;
}

export type ImprintMode = 'none' | 'text' | 'url';

export interface AuthPublicConfig {
  ssoEnabled: boolean;
  oidcEnabled: boolean;
  ssoProviderName: string;
  ssoIssuerUrl: string;
  ssoClientId: string;
  localAuthEnabled: boolean;
  localSelfRegisterEnabled: boolean;
  localMinPasswordLength: number;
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
  termsUpdatedAt?: string | null;
  needsSetup?: boolean;
  showDefaultHint?: boolean;
  updatedBy: string;
  updatedAt: string;
}

export interface WireGuardPeerRuntimeStatus {
  clientId: string;
  publicKey: string;
  endpoint: string;
  allowedIps: string;
  latestHandshake: number;
  connected: boolean;
  transferRx: number;
  transferTx: number;
}

export type WireGuardDesiredState = 'running' | 'stopped';
export type WireGuardControlAction = 'start' | 'stop' | 'restart';

export interface WireGuardServiceSnapshot {
  runtimeConfigured: boolean;
  runtimeAvailable: boolean;
  desiredState: WireGuardDesiredState;
  watchdogActive: boolean;
  watchdogIntervalSeconds: number;
  autoRecoveryCount: number;
  lastAutoRecoveryAt: string | null;
  lastStateChangeAt: string;
  lastStateChangeBy: string;
  lastError: string | null;
}

export interface WireGuardServiceControlResponse {
  ok: boolean;
  action: WireGuardControlAction;
  applied: boolean;
  runtimeEnabled: boolean;
  interfaceUp: boolean;
  service: WireGuardServiceSnapshot;
  error?: string;
}

export interface AdminSystemStatus {
  checkedAt: string;
  wireguard: {
    runtimeEnabled: boolean;
    runtimeConfigured?: boolean;
    interfaceUp: boolean;
    desiredState: WireGuardDesiredState;
    watchdogActive: boolean;
    watchdogIntervalSeconds: number;
    autoRecoveryCount: number;
    lastAutoRecoveryAt: string | null;
    lastStateChangeAt: string;
    lastStateChangeBy: string;
    lastError: string | null;
    interfaceName: string;
    listenPort: number;
    endpoint: string;
    mtu: number;
    ipv4Cidr: string;
    ipv4DelegationPrefix?: string;
    ipv4DelegationMaxSizePrefix?: number;
    ipv6Enabled: boolean;
    ipv6Cidr: string;
    ipv6DelegationPrefix: string;
    ipv6Nat66Enabled: boolean;
    wanInterface: string;
    configFilePath: string;
    configFileExists: boolean;
    peers: WireGuardPeerRuntimeStatus[];
  };
  summary: {
    totalUsers: number;
    activeUsers: number;
    suspendedUsers: number;
    adminUsers: number;
    totalClients: number;
    enabledClients: number;
    disabledClients: number;
    connectedPeers: number;
    totalTransferRx: number;
    totalTransferTx: number;
    delegatedIpv4Subnets?: number;
    delegatedIpv6Subnets: number;
  };
  auth: {
    localAuthEnabled: boolean;
    localSelfRegisterEnabled: boolean;
    ssoEnabled: boolean;
    oidcConfigured: boolean;
    ssoProviderName: string;
  };
  system: {
    hostname: string;
    platform: string;
    nodeVersion: string;
    processUptimeSeconds: number;
    hostUptimeSeconds: number;
    loadAvg: number[];
    memoryTotalBytes: number;
    memoryFreeBytes: number;
    processRssBytes: number;
    dataDir: string;
    yamlPath: string;
    database?: {
      engine: DatabaseEngine;
      sqlitePath: string;
      mariadbHost: string;
      mariadbPort: number;
      mariadbDatabase: string;
      mariadbConnected: boolean;
    };
  };
}

export type FirewallDefaultPolicy = 'internet-only' | 'allow-all-vpn';
export type FirewallAction = 'allow' | 'deny';
export type FirewallProtocol = 'all' | 'tcp' | 'udp' | 'icmp';
export type FirewallSourceType = 'all-vpn' | 'user' | 'client';
export type FirewallTargetType = 'client' | 'user' | 'all-vpn' | 'subnet' | 'internet';

export interface FirewallRule {
  id: string;
  enabled: boolean;
  name: string;
  action: FirewallAction;
  sourceType: FirewallSourceType;
  sourceId: string;
  targetType: FirewallTargetType;
  targetId: string;
  bidirectional: boolean;
  protocol: FirewallProtocol;
  ports: string;
  createdAt: string;
  updatedAt: string;
}

export interface FirewallConfig {
  defaultPolicy: FirewallDefaultPolicy;
  allowSameUserCommunication: boolean;
  rules: FirewallRule[];
  updatedBy: string;
  updatedAt: string;
}

export interface KnownRoutedSubnet {
  cidr: string;
  clientId: string;
  clientName: string;
  ownerName: string;
}

export interface AdminFirewallResponse {
  firewall: FirewallConfig;
  script: string;
  runtimeEnabled: boolean;
  applied?: boolean;
  runtimeError?: string;
  knownSubnets?: KnownRoutedSubnet[];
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

export type DatabaseEngine = 'sqlite' | 'mariadb';

export interface DatabaseRecordCounts {
  groups: number;
  users: number;
  invites: number;
  clients: number;
  internetGateways?: number;
  apiTokens: number;
  auditLogs: number;
  firewallRules: number;
}

export interface DatabaseMigrationSummary {
  from: DatabaseEngine;
  to: DatabaseEngine;
  mode: 'copy' | 'use-existing';
  migratedAt: string;
  actorEmail: string;
  counts: DatabaseRecordCounts;
}

export interface DatabaseStatusInfo {
  engine: DatabaseEngine;
  sqlite: {
    path: string;
    exists: boolean;
    sizeBytes: number;
    hasExistingData: boolean;
    existingCounts: DatabaseRecordCounts | null;
  };
  mariadb: {
    host: string;
    port: number;
    database: string;
    user: string;
    hasPassword: boolean;
    ssl: boolean;
    configured: boolean;
    connected: boolean;
    serverVersion: string | null;
    lastWriteError: string | null;
    pendingWrites: number;
  };
  activeCounts: DatabaseRecordCounts;
  lastMigration: DatabaseMigrationSummary | null;
  legacyJsonBackupPresent: boolean;
  envOverridesActive: boolean;
  updatedAt: string;
  updatedBy: string;
}

export interface MariaDbTestResult {
  ok: boolean;
  serverVersion: string | null;
  latencyMs: number;
  hasExistingData: boolean;
  existingCounts: DatabaseRecordCounts | null;
  error?: string;
}

export interface DatabaseMigrationResult {
  ok: boolean;
  from: DatabaseEngine;
  to: DatabaseEngine;
  mode: 'copy' | 'use-existing';
  counts: DatabaseRecordCounts;
  status: DatabaseStatusInfo;
  token?: string;
}

export type ActiveView =
  | 'my-clients'
  | 'status'
  | 'all-clients'
  | 'gateways'
  | 'firewall'
  | 'users'
  | 'server'
  | 'api'
  | 'sso-audit';

