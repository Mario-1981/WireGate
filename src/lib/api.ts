import type {
  AdminFirewallResponse,
  AdminGatewaysResponse,
  AdminSystemStatus,
  ApiToken,
  AuditLog,
  AuthPublicConfig,
  DatabaseEngine,
  DatabaseMigrationResult,
  DatabaseStatusInfo,
  FirewallDefaultPolicy,
  FirewallRule,
  InternetGateway,
  InternetGatewaySummary,
  MariaDbTestResult,
  PermissionKey,
  ServerSecrets,
  ServerSettings,
  UserGroup,
  UserInvite,
  UserProfile,
  UserRole,
  UserStatus,
  WireGuardClient,
  WireGuardControlAction,
  WireGuardServiceControlResponse,
  WgImportPreview,
} from '../types/wireguard';
import { translateStatic } from './i18n';

const TOKEN_STORAGE_KEY = 'wiregate_session_token';

export function getStoredToken(): string | null {
  try {
    return sessionStorage.getItem(TOKEN_STORAGE_KEY);
  } catch {
    return null;
  }
}

export function setStoredToken(token: string | null): void {
  try {
    if (token) {
      sessionStorage.setItem(TOKEN_STORAGE_KEY, token);
    } else {
      sessionStorage.removeItem(TOKEN_STORAGE_KEY);
    }
  } catch {
    // Ignore storage errors
  }
}

async function apiRequest<T>(path: string, options: RequestInit = {}): Promise<T> {
  const token = getStoredToken();
  const headers = new Headers(options.headers);
  if (options.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  if (token) {
    headers.set('Authorization', `Bearer ${token}`);
  }

  const res = await fetch(path, {
    ...options,
    headers,
    credentials: 'include',
  });

  const text = await res.text();
  let parsed: Record<string, unknown> = {};
  if (text) {
    try {
      parsed = JSON.parse(text) as Record<string, unknown>;
    } catch {
      parsed = {};
    }
  }

  if (!res.ok) {
    if (res.status === 403 && parsed.code === 'TERMS_REQUIRED' && typeof window !== 'undefined') {
      window.dispatchEvent(new CustomEvent('wiregate:terms-required'));
    }
    const errMsg =
      typeof parsed.error === 'string' && parsed.error
        ? parsed.error
        : translateStatic('errors.requestFailed', { status: res.status });
    throw new Error(errMsg);
  }

  return parsed as T;
}

export async function fetchAuthConfig(): Promise<AuthPublicConfig> {
  return apiRequest<AuthPublicConfig>('/api/auth/config');
}

export async function parseSetupWgConf(payload: {
  wgConf: string;
  filename?: string;
  wanInterface?: string;
  interfaceName?: string;
}): Promise<{ preview: WgImportPreview }> {
  return apiRequest<{ preview: WgImportPreview }>('/api/auth/setup/parse-wg-conf', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function completeInitialSetup(payload: {
  username: string;
  displayName?: string;
  email?: string;
  password: string;
  endpoint?: string;
  listenPort?: number;
  wgConf?: string;
  wgFilename?: string;
  wanInterface?: string;
  interfaceName?: string;
}): Promise<{
  token: string;
  user: UserProfile;
  serverSettings: ServerSettings;
  importedPeersCount?: number;
}> {
  const res = await apiRequest<{
    token: string;
    user: UserProfile;
    serverSettings: ServerSettings;
    importedPeersCount?: number;
  }>('/api/auth/setup', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
  setStoredToken(res.token);
  return res;
}

export async function fetchSession(): Promise<{
  user: UserProfile;
  serverSettings: ServerSettings;
}> {
  return apiRequest<{ user: UserProfile; serverSettings: ServerSettings }>('/api/auth/me');
}

export async function localLogin(
  identifier: string,
  password: string
): Promise<{
  token: string;
  user: UserProfile;
  serverSettings: ServerSettings;
}> {
  const res = await apiRequest<{
    token: string;
    user: UserProfile;
    serverSettings: ServerSettings;
  }>('/api/auth/local/login', {
    method: 'POST',
    body: JSON.stringify({ identifier, password }),
  });
  setStoredToken(res.token);
  return res;
}

export async function localRegister(
  displayName: string,
  email: string,
  password: string,
  acceptedTerms?: boolean
): Promise<{
  token: string;
  user: UserProfile;
  serverSettings: ServerSettings;
}> {
  const res = await apiRequest<{
    token: string;
    user: UserProfile;
    serverSettings: ServerSettings;
  }>('/api/auth/local/register', {
    method: 'POST',
    body: JSON.stringify({ displayName, email, password, acceptedTerms }),
  });
  setStoredToken(res.token);
  return res;
}

export async function acceptTerms(): Promise<{ user: UserProfile }> {
  return apiRequest<{ user: UserProfile }>('/api/auth/accept-terms', {
    method: 'POST',
    body: JSON.stringify({ accepted: true }),
  });
}

export async function changeOwnPassword(
  currentPassword: string,
  newPassword: string
): Promise<{ ok: boolean; user: UserProfile }> {
  return apiRequest<{ ok: boolean; user: UserProfile }>('/api/auth/local/change-password', {
    method: 'POST',
    body: JSON.stringify({ currentPassword, newPassword }),
  });
}

export async function exchangeOidcCode(
  code: string,
  state: string
): Promise<{
  token: string;
  user: UserProfile;
  serverSettings: ServerSettings;
}> {
  const res = await apiRequest<{
    token: string;
    user: UserProfile;
    serverSettings: ServerSettings;
  }>('/api/auth/sso/oidc/exchange', {
    method: 'POST',
    body: JSON.stringify({ code, state }),
  });
  setStoredToken(res.token);
  return res;
}

export async function logoutSession(): Promise<void> {
  try {
    await apiRequest('/api/auth/logout', { method: 'POST' });
  } finally {
    setStoredToken(null);
  }
}

export async function fetchClients(scope: 'mine' | 'all'): Promise<WireGuardClient[]> {
  const data = await apiRequest<{ clients: WireGuardClient[] }>(`/api/clients?scope=${scope}`);
  return data.clients;
}

export async function createClient(payload: {
  name: string;
  targetUid?: string;
  allowedIPs: string;
  dns: string;
  persistentKeepalive: number;
  usePresharedKey: boolean;
  notes: string;
  internetGatewayId?: string | null;
  ipv4RoutedSubnets?: string;
  assignIpv4Subnet?: boolean;
  ipv4SubnetPrefixLength?: number;
  ipv6RoutedSubnets?: string;
  assignIpv6Subnet?: boolean;
  ipv6SubnetPrefixLength?: number;
}): Promise<WireGuardClient> {
  const data = await apiRequest<{ client: WireGuardClient }>('/api/clients', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
  return data.client;
}

export async function updateClient(
  id: string,
  payload: {
    name?: string;
    enabled?: boolean;
    ownerId?: string;
    allowedIPs?: string;
    dns?: string;
    persistentKeepalive?: number;
    notes?: string;
    internetGatewayId?: string | null;
    regenerateKeys?: boolean;
    ipv4RoutedSubnets?: string;
    assignIpv4Subnet?: boolean;
    ipv4SubnetPrefixLength?: number;
    clearIpv4Subnets?: boolean;
    ipv6RoutedSubnets?: string;
    assignIpv6Subnet?: boolean;
    ipv6SubnetPrefixLength?: number;
    clearIpv6Subnets?: boolean;
  }
): Promise<WireGuardClient> {
  const data = await apiRequest<{ client: WireGuardClient }>(`/api/clients/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    body: JSON.stringify(payload),
  });
  return data.client;
}

export async function deleteClient(id: string): Promise<void> {
  await apiRequest(`/api/clients/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

export async function adminFetchUsers(): Promise<{
  users: UserProfile[];
  invites: UserInvite[];
}> {
  return apiRequest<{ users: UserProfile[]; invites: UserInvite[] }>('/api/admin/users');
}

export async function adminFetchGroups(): Promise<UserGroup[]> {
  const data = await apiRequest<{ groups: UserGroup[] }>('/api/admin/groups');
  return data.groups;
}

export async function adminCreateGroup(payload: {
  name: string;
  description?: string;
  permissions: PermissionKey[];
  maxConnections?: number | null;
  maxIpv4SubnetPrefix?: number | null;
  maxIpv6SubnetPrefix?: number | null;
  internetGatewayId?: string | null;
  allowedInternetGatewayIds?: string[];
}): Promise<UserGroup> {
  const data = await apiRequest<{ group: UserGroup }>('/api/admin/groups', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
  return data.group;
}

export async function adminUpdateGroup(
  id: string,
  payload: {
    name?: string;
    description?: string;
    permissions?: PermissionKey[];
    maxConnections?: number | null;
    maxIpv4SubnetPrefix?: number | null;
    maxIpv6SubnetPrefix?: number | null;
    internetGatewayId?: string | null;
    allowedInternetGatewayIds?: string[];
  }
): Promise<UserGroup> {
  const data = await apiRequest<{ group: UserGroup }>(
    `/api/admin/groups/${encodeURIComponent(id)}`,
    {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }
  );
  return data.group;
}

export async function adminDeleteGroup(id: string): Promise<{ ok: boolean; reassignedUsers: number }> {
  return apiRequest<{ ok: boolean; reassignedUsers: number }>(
    `/api/admin/groups/${encodeURIComponent(id)}`,
    { method: 'DELETE' }
  );
}

export async function adminCreateLocalUser(payload: {
  displayName: string;
  email: string;
  password: string;
  role?: UserRole;
  groupId?: string;
  internetGatewayId?: string | null;
}): Promise<UserProfile> {
  const data = await apiRequest<{ user: UserProfile }>('/api/admin/users/local', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
  return data.user;
}

export async function adminUpdateUser(
  uid: string,
  payload: {
    role?: UserRole;
    groupId?: string;
    status?: UserStatus;
    newPassword?: string;
    internetGatewayId?: string | null;
  }
): Promise<UserProfile> {
  const data = await apiRequest<{ user: UserProfile }>(
    `/api/admin/users/${encodeURIComponent(uid)}`,
    {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }
  );
  return data.user;
}

export async function adminDeleteUser(uid: string): Promise<void> {
  await apiRequest(`/api/admin/users/${encodeURIComponent(uid)}`, { method: 'DELETE' });
}

export async function adminCreateInvite(payload: {
  email: string;
  role?: UserRole;
  groupId?: string;
}): Promise<UserInvite> {
  const data = await apiRequest<{ invite: UserInvite }>('/api/admin/invites', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
  return data.invite;
}

export async function adminDeleteInvite(id: string): Promise<void> {
  await apiRequest(`/api/admin/invites/${encodeURIComponent(id)}`, { method: 'DELETE' });
}

export async function adminFetchServer(): Promise<{
  serverSettings: ServerSettings;
  serverSecrets: ServerSecrets;
}> {
  return apiRequest<{ serverSettings: ServerSettings; serverSecrets: ServerSecrets }>(
    '/api/admin/server'
  );
}

export async function adminUpdateServer(
  settings: Partial<ServerSettings>,
  secrets: Partial<ServerSecrets>
): Promise<{
  serverSettings: ServerSettings;
  serverSecrets: ServerSecrets;
}> {
  return apiRequest<{ serverSettings: ServerSettings; serverSecrets: ServerSecrets }>(
    '/api/admin/server',
    {
      method: 'PUT',
      body: JSON.stringify({ settings, secrets }),
    }
  );
}

export async function adminApplyDefaultLimit(limit: number): Promise<void> {
  await apiRequest('/api/admin/server/apply-limit', {
    method: 'POST',
    body: JSON.stringify({ limit }),
  });
}

export async function adminUpdateAuthConfig(payload: {
  authConfig: Partial<AuthPublicConfig>;
  ssoAllowedDomains?: string;
  ssoAutoProvision?: boolean;
  ssoClientSecret?: string;
}): Promise<{
  authConfig: AuthPublicConfig;
  serverSettings: ServerSettings;
  serverSecrets: ServerSecrets;
}> {
  return apiRequest<{
    authConfig: AuthPublicConfig;
    serverSettings: ServerSettings;
    serverSecrets: ServerSecrets;
  }>('/api/admin/auth-config', {
    method: 'PUT',
    body: JSON.stringify(payload),
  });
}

export async function adminUpdateLegal(payload: {
  imprintMode?: 'none' | 'text' | 'url';
  imprintUrl?: string;
  imprintText?: string;
  privacyMode?: 'none' | 'text' | 'url';
  privacyUrl?: string;
  privacyText?: string;
  termsMode?: 'none' | 'text' | 'url';
  termsUrl?: string;
  termsText?: string;
  requireTermsReacceptance?: boolean;
}): Promise<{ authConfig: AuthPublicConfig; affectedUsersCount?: number }> {
  return apiRequest<{ authConfig: AuthPublicConfig; affectedUsersCount?: number }>(
    '/api/admin/legal',
    {
      method: 'PUT',
      body: JSON.stringify(payload),
    }
  );
}

export async function adminRequireTermsReacceptance(): Promise<{
  authConfig: AuthPublicConfig;
  termsVersion: number;
  affectedUsersCount: number;
}> {
  return apiRequest<{
    authConfig: AuthPublicConfig;
    termsVersion: number;
    affectedUsersCount: number;
  }>('/api/admin/legal/require-terms-reacceptance', {
    method: 'POST',
  });
}

export async function adminFetchAuditLogs(): Promise<AuditLog[]> {
  const data = await apiRequest<{ auditLogs: AuditLog[] }>('/api/admin/audit-logs');
  return data.auditLogs;
}

export async function adminFetchConfigYaml(): Promise<{ path: string; yaml: string }> {
  return apiRequest<{ path: string; yaml: string }>('/api/admin/config-yaml');
}

export async function adminReloadConfigYaml(): Promise<{
  path: string;
  yaml: string;
  authConfig: AuthPublicConfig;
  serverSettings: ServerSettings;
  serverSecrets: ServerSecrets;
}> {
  return apiRequest<{
    path: string;
    yaml: string;
    authConfig: AuthPublicConfig;
    serverSettings: ServerSettings;
    serverSecrets: ServerSecrets;
  }>('/api/admin/config-yaml/reload', { method: 'POST' });
}

export async function adminFetchStatus(): Promise<AdminSystemStatus> {
  return apiRequest<AdminSystemStatus>('/api/admin/wireguard-status');
}

export async function adminSyncWireGuard(): Promise<{ ok: boolean }> {
  return apiRequest<{ ok: boolean }>('/api/admin/wireguard-sync', { method: 'POST' });
}

export async function adminControlWireGuard(
  action: WireGuardControlAction
): Promise<WireGuardServiceControlResponse> {
  return apiRequest<WireGuardServiceControlResponse>('/api/admin/wireguard-control', {
    method: 'POST',
    body: JSON.stringify({ action }),
  });
}

export async function adminFetchFirewall(): Promise<AdminFirewallResponse> {
  return apiRequest<AdminFirewallResponse>('/api/admin/firewall');
}

export async function adminSaveFirewall(payload: {
  defaultPolicy: FirewallDefaultPolicy;
  allowSameUserCommunication: boolean;
  rules: Array<Partial<FirewallRule>>;
}): Promise<AdminFirewallResponse> {
  return apiRequest<AdminFirewallResponse>('/api/admin/firewall', {
    method: 'PUT',
    body: JSON.stringify(payload),
  });
}

export async function adminApplyFirewall(): Promise<{
  ok: boolean;
  applied: boolean;
  script: string;
  runtimeError?: string;
  runtimeEnabled: boolean;
}> {
  return apiRequest('/api/admin/firewall/apply', { method: 'POST' });
}

export async function fetchApiTokens(scope: 'mine' | 'all' = 'mine'): Promise<{
  tokens: ApiToken[];
  canUseApi: boolean;
}> {
  return apiRequest<{
    tokens: ApiToken[];
    canUseApi: boolean;
  }>(`/api/tokens?scope=${scope}`);
}

export async function createApiToken(payload: {
  name: string;
  expiresInDays?: number | null;
}): Promise<{ token: ApiToken; rawToken: string }> {
  return apiRequest<{ token: ApiToken; rawToken: string }>('/api/tokens', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function deleteApiToken(id: string): Promise<{ ok: boolean }> {
  return apiRequest<{ ok: boolean }>(`/api/tokens/${encodeURIComponent(id)}`, {
    method: 'DELETE',
  });
}

export interface MariaDbConfigInput {
  host: string;
  port: number;
  database: string;
  user: string;
  password?: string;
  clearPassword?: boolean;
  ssl: boolean;
}

export async function adminFetchDatabase(): Promise<DatabaseStatusInfo> {
  const data = await apiRequest<{ database: DatabaseStatusInfo }>('/api/admin/database');
  return data.database;
}

export async function adminTestMariaDb(
  payload: MariaDbConfigInput
): Promise<MariaDbTestResult> {
  return apiRequest<MariaDbTestResult>('/api/admin/database/test-mariadb', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function adminSaveMariaDbConfig(
  payload: MariaDbConfigInput
): Promise<DatabaseStatusInfo> {
  const data = await apiRequest<{ database: DatabaseStatusInfo }>(
    '/api/admin/database/mariadb-config',
    {
      method: 'PUT',
      body: JSON.stringify(payload),
    }
  );
  return data.database;
}

export async function adminMigrateDatabase(payload: {
  targetEngine: DatabaseEngine;
  mode?: 'copy' | 'use-existing';
  mariadb?: MariaDbConfigInput;
}): Promise<DatabaseMigrationResult> {
  const data = await apiRequest<DatabaseMigrationResult>('/api/admin/database/migrate', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
  if (data.token) {
    setStoredToken(data.token);
  }
  return data;
}

export async function fetchGatewaySummaries(): Promise<InternetGatewaySummary[]> {
  const data = await apiRequest<{ gateways: InternetGatewaySummary[] }>('/api/gateways');
  return data.gateways;
}

export async function adminFetchGateways(): Promise<AdminGatewaysResponse> {
  return apiRequest<AdminGatewaysResponse>('/api/admin/gateways');
}

export async function adminCreateGateway(payload: {
  name: string;
  description?: string;
  listenPort?: number | null;
  gatewayWanInterface?: string;
  includeMasqueradeHook?: boolean;
  mtu?: number;
  persistentKeepalive?: number;
}): Promise<{ gateway: InternetGateway; routingScript: string }> {
  return apiRequest<{ gateway: InternetGateway; routingScript: string }>('/api/admin/gateways', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
}

export async function adminUpdateGateway(
  id: string,
  payload: {
    name?: string;
    description?: string;
    enabled?: boolean;
    listenPort?: number;
    gatewayWanInterface?: string;
    includeMasqueradeHook?: boolean;
    mtu?: number;
    persistentKeepalive?: number;
  }
): Promise<{ gateway: InternetGateway; routingScript: string }> {
  return apiRequest<{ gateway: InternetGateway; routingScript: string }>(
    `/api/admin/gateways/${encodeURIComponent(id)}`,
    {
      method: 'PATCH',
      body: JSON.stringify(payload),
    }
  );
}

export async function adminRotateGatewayKeys(
  id: string
): Promise<{ gateway: InternetGateway; routingScript: string }> {
  return apiRequest<{ gateway: InternetGateway; routingScript: string }>(
    `/api/admin/gateways/${encodeURIComponent(id)}/rotate-keys`,
    { method: 'POST' }
  );
}

export async function adminDeleteGateway(
  id: string
): Promise<{ ok: boolean; routingScript: string }> {
  return apiRequest<{ ok: boolean; routingScript: string }>(
    `/api/admin/gateways/${encodeURIComponent(id)}`,
    { method: 'DELETE' }
  );
}

export async function adminApplyGateways(): Promise<{
  ok: boolean;
  applied: boolean;
  routingScript: string;
  runtimeError?: string;
  runtimeEnabled: boolean;
}> {
  return apiRequest('/api/admin/gateways/apply', { method: 'POST' });
}


