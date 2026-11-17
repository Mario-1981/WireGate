export type UserRole = 'admin' | 'user';
export type UserStatus = 'active' | 'suspended';

export interface UserProfile {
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

export interface UserInvite {
  id: string;
  email: string;
  role: UserRole;
  maxConnections: number;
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

export interface AuditLog {
  id: string;
  actorUid: string;
  actorEmail: string;
  action: string;
  target: string;
  detail: string;
  createdAt: string;
}

export interface AuthPublicConfig {
  ssoEnabled: boolean;
  googleSsoEnabled: boolean;
  oidcEnabled: boolean;
  ssoProviderName: string;
  ssoIssuerUrl: string;
  ssoClientId: string;
  localAuthEnabled: boolean;
  localSelfRegisterEnabled: boolean;
  localMinPasswordLength: number;
  needsSetup?: boolean;
  showDefaultHint?: boolean;
  updatedBy: string;
  updatedAt: string;
}

export type ActiveView =
  | 'my-clients'
  | 'all-clients'
  | 'users'
  | 'server'
  | 'sso-audit';
