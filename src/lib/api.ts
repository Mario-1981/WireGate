import type {
  AuditLog,
  AuthPublicConfig,
  ServerSecrets,
  ServerSettings,
  UserInvite,
  UserProfile,
  UserRole,
  UserStatus,
  WireGuardClient,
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

export async function completeInitialSetup(payload: {
  username: string;
  displayName?: string;
  email?: string;
  password: string;
  endpoint?: string;
  listenPort?: number;
}): Promise<{
  token: string;
  user: UserProfile;
  serverSettings: ServerSettings;
}> {
  const res = await apiRequest<{
    token: string;
    user: UserProfile;
    serverSettings: ServerSettings;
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
  }>('/api/auth/local/register', {
    method: 'POST',
    body: JSON.stringify({ displayName, email, password }),
  });
  setStoredToken(res.token);
  return res;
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
    allowedIPs?: string;
    dns?: string;
    persistentKeepalive?: number;
    notes?: string;
    regenerateKeys?: boolean;
    ipv6RoutedSubnets?: string;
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

export async function adminCreateLocalUser(payload: {
  displayName: string;
  email: string;
  password: string;
  role: UserRole;
  maxConnections: number;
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
    status?: UserStatus;
    maxConnections?: number;
    newPassword?: string;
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
  role: UserRole;
  maxConnections: number;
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
