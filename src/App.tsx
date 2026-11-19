import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  KeyRound,
  Lock,
  LogOut,
  Menu,
  Network,
  Plus,
  Server,
  Shield,
  Users,
  X,
} from 'lucide-react';
import {
  adminApplyDefaultLimit,
  adminCreateInvite,
  adminCreateLocalUser,
  adminDeleteInvite,
  adminDeleteUser,
  adminFetchAuditLogs,
  adminFetchConfigYaml,
  adminFetchServer,
  adminFetchUsers,
  adminReloadConfigYaml,
  adminUpdateAuthConfig,
  adminUpdateServer,
  adminUpdateUser,
  changeOwnPassword,
  completeInitialSetup,
  createClient,
  deleteClient,
  exchangeOidcCode,
  fetchAuthConfig,
  fetchClients,
  fetchSession,
  getStoredToken,
  localLogin,
  localRegister,
  logoutSession,
  setStoredToken,
  updateClient,
} from './lib/api';
import { LoginScreen } from './components/LoginScreen';
import { SetupWizard } from './components/SetupWizard';
import { ClientsView } from './components/ClientsView';
import {
  ClientConfigModal,
  CreateClientModal,
  EditClientModal,
} from './components/ClientModals';
import { ChangePasswordModal } from './components/ChangePasswordModal';
import { UsersView } from './components/UsersView';
import { ServerSettingsView } from './components/ServerSettingsView';
import { SsoAuditView } from './components/SsoAuditView';
import { LanguageSwitcher } from './components/LanguageSwitcher';
import { useI18n } from './lib/i18n';
import type {
  ActiveView,
  AuditLog,
  AuthPublicConfig,
  ServerSecrets,
  ServerSettings,
  UserInvite,
  UserProfile,
  WireGuardClient,
} from './types/wireguard';

const FALLBACK_SERVER: ServerSettings = {
  interfaceName: 'wg0',
  endpoint: 'vpn.example.com',
  listenPort: 51820,
  serverPublicKey: '',
  ipv4Cidr: '10.8.0.0/24',
  ipv6Cidr: 'fd00:8::/64',
  ipv6Enabled: true,
  ipv6DelegationPrefix: 'fd00:8:1::/48',
  ipv6Nat66Enabled: true,
  wanInterface: 'eth0',
  dns: '1.1.1.1, 2606:4700:4700::1111',
  mtu: 1420,
  persistentKeepalive: 25,
  defaultAllowedIPs: '0.0.0.0/0, ::/0',
  defaultConnectionLimit: 4,
  ssoAllowedDomains: '',
  ssoAutoProvision: true,
  updatedBy: 'system',
  updatedAt: '',
};

const FALLBACK_AUTH_CONFIG: AuthPublicConfig = {
  ssoEnabled: false,
  oidcEnabled: true,
  ssoProviderName: 'OpenID Connect (OIDC)',
  ssoIssuerUrl: '',
  ssoClientId: '',
  localAuthEnabled: true,
  localSelfRegisterEnabled: false,
  localMinPasswordLength: 8,
  needsSetup: false,
  showDefaultHint: false,
  updatedBy: 'system',
  updatedAt: '',
};

export default function App() {
  const { t } = useI18n();
  const [authReady, setAuthReady] = useState(false);
  const [authLoading, setAuthLoading] = useState(false);
  const [authError, setAuthError] = useState<string | null>(null);
  const [currentUser, setCurrentUser] = useState<UserProfile | null>(null);

  const [authConfig, setAuthConfig] = useState<AuthPublicConfig>(FALLBACK_AUTH_CONFIG);
  const [activeView, setActiveView] = useState<ActiveView>('my-clients');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [pwBannerDismissed, setPwBannerDismissed] = useState(false);

  const [serverSettings, setServerSettings] = useState<ServerSettings>(FALLBACK_SERVER);
  const [serverSecrets, setServerSecrets] = useState<ServerSecrets | null>(null);
  const [myClients, setMyClients] = useState<WireGuardClient[]>([]);
  const [allClients, setAllClients] = useState<WireGuardClient[]>([]);
  const [allUsers, setAllUsers] = useState<UserProfile[]>([]);
  const [invites, setInvites] = useState<UserInvite[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLog[]>([]);
  const [configYaml, setConfigYaml] = useState<{ path: string; yaml: string } | null>(null);
  const [clientsLoading, setClientsLoading] = useState(false);

  const [createModalOpen, setCreateModalOpen] = useState(false);
  const [changePwModalOpen, setChangePwModalOpen] = useState(false);
  const [qrClient, setQrClient] = useState<WireGuardClient | null>(null);
  const [editClient, setEditClient] = useState<WireGuardClient | null>(null);

  const loadWorkspaceData = useCallback(async (user: UserProfile) => {
    setClientsLoading(true);
    try {
      const [mine, sessionRes] = await Promise.all([
        fetchClients('mine'),
        fetchSession(),
      ]);
      setMyClients(mine);
      setCurrentUser(sessionRes.user);
      setServerSettings(sessionRes.serverSettings);

      if (sessionRes.user.role === 'admin') {
        const [allCl, userData, serverData, logs, yamlState] = await Promise.all([
          fetchClients('all'),
          adminFetchUsers(),
          adminFetchServer(),
          adminFetchAuditLogs(),
          adminFetchConfigYaml(),
        ]);
        setAllClients(allCl);
        setAllUsers(userData.users);
        setInvites(userData.invites);
        setServerSettings(serverData.serverSettings);
        setServerSecrets(serverData.serverSecrets);
        setAuditLogs(logs);
        setConfigYaml(yamlState);
      } else {
        setAllClients([]);
        setAllUsers([]);
        setInvites([]);
        setAuditLogs([]);
        setConfigYaml(null);
        setServerSecrets(null);
      }
    } finally {
      setClientsLoading(false);
    }
  }, []);

  const completeOidcLogin = useCallback(
    async (code: string, state: string) => {
      setAuthError(null);
      setAuthLoading(true);
      try {
        const res = await exchangeOidcCode(code, state);
        setCurrentUser(res.user);
        setServerSettings(res.serverSettings);
        await loadWorkspaceData(res.user);
      } catch (err) {
        setAuthError(
          err instanceof Error
            ? err.message
            : t('login.errOidcFailed', { error: t('login.unknownError') })
        );
      } finally {
        setAuthLoading(false);
      }
    },
    [loadWorkspaceData, t]
  );

  // Bootstrap public auth configuration, handle OIDC redirect fallback, and restore existing session
  useEffect(() => {
    let active = true;
    async function init() {
      try {
        const cfg = await fetchAuthConfig();
        if (active) setAuthConfig(cfg);
      } catch {
        // Keep fallback if network temporarily fails
      }

      const params = new URLSearchParams(window.location.search);
      const oidcCode = params.get('oidc_code');
      const oidcState = params.get('oidc_state');
      const oidcError = params.get('oidc_error');

      if (oidcError) {
        window.history.replaceState({}, document.title, window.location.pathname);
        if (active) {
          setAuthError(t('login.errOidcFailed', { error: oidcError }));
          setAuthReady(true);
        }
        return;
      }

      if (oidcCode && oidcState) {
        window.history.replaceState({}, document.title, window.location.pathname);
        if (active) {
          await completeOidcLogin(oidcCode, oidcState);
          setAuthReady(true);
        }
        return;
      }

      if (getStoredToken()) {
        try {
          const session = await fetchSession();
          if (active) {
            setCurrentUser(session.user);
            setServerSettings(session.serverSettings);
            await loadWorkspaceData(session.user);
          }
        } catch {
          setStoredToken(null);
          if (active) setCurrentUser(null);
        }
      }

      if (active) setAuthReady(true);
    }

    void init();
    return () => {
      active = false;
    };
  }, [completeOidcLogin, loadWorkspaceData, t]);

  // Listen for OIDC popup postMessage results
  useEffect(() => {
    const handleMessage = (event: MessageEvent) => {
      if (event.origin !== window.location.origin) {
        return;
      }
      if (event.data?.type === 'OIDC_AUTH_SUCCESS') {
        const code = typeof event.data.code === 'string' ? event.data.code : '';
        const state = typeof event.data.state === 'string' ? event.data.state : '';
        if (code && state) {
          void completeOidcLogin(code, state);
        } else {
          setAuthError(t('login.errOidcIncomplete'));
        }
      } else if (event.data?.type === 'OIDC_AUTH_ERROR') {
        setAuthError(
          t('login.errOidcFailed', {
            error: event.data.error || t('login.unknownError'),
          })
        );
      }
    };
    window.addEventListener('message', handleMessage);
    return () => window.removeEventListener('message', handleMessage);
  }, [completeOidcLogin, t]);

  useEffect(() => {
    if (currentUser && currentUser.role !== 'admin' && activeView !== 'my-clients') {
      setActiveView('my-clients');
    }
  }, [currentUser, activeView]);

  const handleInitialSetup = async (payload: {
    username: string;
    displayName?: string;
    email?: string;
    password: string;
    endpoint?: string;
    listenPort?: number;
  }) => {
    setAuthError(null);
    const res = await completeInitialSetup(payload);
    setAuthConfig((prev) => ({ ...prev, needsSetup: false, showDefaultHint: false }));
    setCurrentUser(res.user);
    setServerSettings(res.serverSettings);
    await loadWorkspaceData(res.user);
  };

  const handleLocalLogin = async (identifier: string, password: string) => {
    setAuthError(null);
    const res = await localLogin(identifier, password);
    setCurrentUser(res.user);
    setServerSettings(res.serverSettings);
    await loadWorkspaceData(res.user);
  };

  const handleLocalRegister = async (
    displayName: string,
    email: string,
    password: string
  ) => {
    setAuthError(null);
    const res = await localRegister(displayName, email, password);
    setCurrentUser(res.user);
    setServerSettings(res.serverSettings);
    await loadWorkspaceData(res.user);
  };

  const handleOidcLogin = async () => {
    setAuthError(null);
    try {
      const redirectUri = `${window.location.origin}/auth/oidc/callback`;
      const response = await fetch('/api/oidc/auth-url', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          issuerUrl: authConfig.ssoIssuerUrl,
          clientId: authConfig.ssoClientId,
          redirectUri,
        }),
      });
      const data = (await response.json()) as { url?: string; error?: string };
      if (!response.ok || !data.url) {
        throw new Error(data.error || t('login.errOidcUrl'));
      }
      const popup = window.open(data.url, 'oidc_sso_popup', 'width=600,height=700');
      if (!popup) {
        window.location.assign(data.url);
      }
    } catch (err) {
      setAuthError(
        err instanceof Error
          ? err.message
          : t('login.errOidcFailed', { error: t('login.unknownError') })
      );
    }
  };

  const handleChangeOwnPassword = async (
    currentPassword: string,
    newPassword: string
  ) => {
    const res = await changeOwnPassword(currentPassword, newPassword);
    setCurrentUser(res.user);
    const cfg = await fetchAuthConfig().catch(() => authConfig);
    setAuthConfig(cfg);
    if (res.user.role === 'admin') {
      const logs = await adminFetchAuditLogs().catch(() => auditLogs);
      setAuditLogs(logs);
    }
  };

  const handleSignOut = async () => {
    await logoutSession();
    setCurrentUser(null);
    setMyClients([]);
    setAllClients([]);
    setAllUsers([]);
    setInvites([]);
    setAuditLogs([]);
    setConfigYaml(null);
    setServerSecrets(null);
    setPwBannerDismissed(false);
    const cfg = await fetchAuthConfig().catch(() => authConfig);
    setAuthConfig(cfg);
  };

  const isAdmin = currentUser?.role === 'admin';
  const myQuotaReached =
    Boolean(currentUser) &&
    currentUser!.role !== 'admin' &&
    myClients.length >= currentUser!.maxConnections;

  const viewTitleMap: Record<ActiveView, string> = {
    'my-clients': t('nav.titleMyClients'),
    'all-clients': t('nav.titleAllClients'),
    users: t('nav.titleUsers'),
    server: t('nav.titleServer'),
    'sso-audit': t('nav.titleSettingsAudit'),
  };

  const navItems = useMemo(() => {
    const items: Array<{ id: ActiveView; label: string; icon: React.ReactNode }> = [
      {
        id: 'my-clients',
        label: t('nav.myClients'),
        icon: <KeyRound className="w-4 h-4 shrink-0" />,
      },
    ];
    if (isAdmin) {
      items.push(
        {
          id: 'all-clients',
          label: t('nav.allClients'),
          icon: <Network className="w-4 h-4 shrink-0" />,
        },
        {
          id: 'users',
          label: t('nav.users'),
          icon: <Users className="w-4 h-4 shrink-0" />,
        },
        {
          id: 'server',
          label: t('nav.server'),
          icon: <Server className="w-4 h-4 shrink-0" />,
        },
        {
          id: 'sso-audit',
          label: t('nav.settingsAudit'),
          icon: <Shield className="w-4 h-4 shrink-0" />,
        }
      );
    }
    return items;
  }, [isAdmin, t]);

  if (!authReady) {
    return (
      <div className="min-h-screen bg-slate-50 flex items-center justify-center p-6">
        <div className="bg-white border border-slate-200 rounded-xl px-8 py-6 text-center space-y-2">
          <div className="font-display text-base font-semibold text-slate-900">{t('app.name')}</div>
          <p className="text-sm text-slate-500">{t('app.checkingSession')}</p>
        </div>
      </div>
    );
  }

  if (!currentUser) {
    if (authConfig.needsSetup) {
      return (
        <SetupWizard
          authConfig={authConfig}
          server={serverSettings}
          onComplete={handleInitialSetup}
        />
      );
    }
    return (
      <LoginScreen
        authConfig={authConfig}
        onLocalLogin={handleLocalLogin}
        onLocalRegister={handleLocalRegister}
        onOidcLogin={handleOidcLogin}
        loading={authLoading}
        error={authError}
      />
    );
  }

  if (currentUser.status === 'suspended') {
    return (
      <div className="min-h-screen bg-slate-50 flex items-center justify-center p-6">
        <div className="max-w-md w-full bg-white border border-slate-200 rounded-xl p-8 space-y-4">
          <h1 className="font-display text-lg font-semibold text-slate-900">
            {t('app.accountSuspendedTitle')}
          </h1>
          <p className="text-sm text-slate-600 leading-relaxed">
            {t('app.accountSuspendedText', { email: currentUser.email })}
          </p>
          <button
            type="button"
            onClick={handleSignOut}
            className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-slate-900 rounded-lg hover:bg-slate-800 cursor-pointer"
          >
            <LogOut className="w-4 h-4" />
            <span>{t('app.signOut')}</span>
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-slate-50 flex">
      {/* Mobile Sidebar Backdrop */}
      {mobileMenuOpen && (
        <div
          className="fixed inset-0 z-40 bg-slate-900/40 lg:hidden"
          onClick={() => setMobileMenuOpen(false)}
        />
      )}

      {/* Sidebar */}
      <aside
        className={`fixed lg:static inset-y-0 left-0 z-50 w-64 bg-white border-r border-slate-200 flex flex-col justify-between transition-transform duration-200 lg:translate-x-0 ${
          mobileMenuOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div>
          <div className="h-16 px-5 border-b border-slate-200 flex items-center justify-between">
            <div className="flex items-center gap-2.5 whitespace-nowrap shrink-0">
              <svg
                width="24"
                height="24"
                viewBox="0 0 28 28"
                fill="none"
                aria-hidden="true"
                className="text-emerald-700 shrink-0"
              >
                <rect x="2" y="2" width="24" height="24" rx="6" stroke="currentColor" strokeWidth="2" />
                <path
                  d="M9 18L14 8L19 18M11 15H17"
                  stroke="currentColor"
                  strokeWidth="2"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
              </svg>
              <span className="font-display text-base font-bold tracking-tight text-slate-900">
                WireGate
              </span>
            </div>
            <button
              type="button"
              onClick={() => setMobileMenuOpen(false)}
              aria-label={t('app.closeMenu')}
              className="lg:hidden p-1.5 text-slate-500 hover:text-slate-900 rounded"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          <nav className="p-3 space-y-1" aria-label={t('app.mainNavigation')}>
            {navItems.map((item) => {
              const isActive = activeView === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => {
                    setActiveView(item.id);
                    setMobileMenuOpen(false);
                  }}
                  className={`w-full flex items-center gap-3 px-3 py-2 text-sm font-medium rounded-lg transition-colors cursor-pointer whitespace-nowrap ${
                    isActive
                      ? 'bg-slate-900 text-white'
                      : 'text-slate-600 hover:text-slate-900 hover:bg-slate-100'
                  }`}
                >
                  {item.icon}
                  <span>{item.label}</span>
                </button>
              );
            })}
          </nav>
        </div>

        {/* User Profile & Actions Footer */}
        <div className="p-4 border-t border-slate-200 space-y-3">
          <div className="flex items-center gap-3 min-w-0">
            {currentUser.photoURL ? (
              <img
                src={currentUser.photoURL}
                alt={currentUser.displayName}
                referrerPolicy="no-referrer"
                className="w-9 h-9 rounded-full object-cover border border-slate-200 shrink-0"
              />
            ) : (
              <div className="w-9 h-9 rounded-full bg-slate-900 text-white text-xs font-semibold flex items-center justify-center shrink-0">
                {currentUser.displayName.slice(0, 2).toUpperCase()}
              </div>
            )}
            <div className="min-w-0">
              <div className="text-sm font-semibold text-slate-900 truncate">
                {currentUser.displayName}
              </div>
              <div className="text-xs text-slate-500 truncate">
                {currentUser.role === 'admin' ? t('app.adminGroup') : t('app.userGroup')}
                <span aria-hidden="true"> · </span>
                <span className="font-mono tabular-nums">
                  {myClients.length}/{currentUser.maxConnections}
                </span>
              </div>
            </div>
          </div>

          <LanguageSwitcher className="w-full" />

          <div className="space-y-1.5">
            {currentUser.ssoProvider === 'local' && (
              <button
                type="button"
                onClick={() => setChangePwModalOpen(true)}
                className="w-full inline-flex items-center justify-center gap-2 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-lg hover:bg-slate-50 transition-colors cursor-pointer whitespace-nowrap"
              >
                <Lock className="w-3.5 h-3.5" />
                <span>{t('app.changePassword')}</span>
              </button>
            )}

            <button
              type="button"
              onClick={handleSignOut}
              className="w-full inline-flex items-center justify-center gap-2 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-lg hover:bg-slate-50 transition-colors cursor-pointer whitespace-nowrap"
            >
              <LogOut className="w-3.5 h-3.5" />
              <span>{t('app.signOut')}</span>
            </button>
          </div>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="h-16 bg-white border-b border-slate-200 px-6 flex items-center justify-between gap-8 shrink-0">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label={t('app.openMenu')}
              className="lg:hidden p-1.5 text-slate-600 hover:text-slate-900 rounded-lg hover:bg-slate-100"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0">
              <span className="text-slate-500 hidden sm:inline whitespace-nowrap">{t('app.name')}</span>
              <span className="text-slate-300 hidden sm:inline" aria-hidden="true">/</span>
              <h1 className="font-display font-semibold text-slate-900 truncate">
                {viewTitleMap[activeView]}
              </h1>
            </div>
          </div>

          {(activeView === 'my-clients' || activeView === 'all-clients') && (
            <button
              type="button"
              onClick={() => setCreateModalOpen(true)}
              disabled={activeView === 'my-clients' && myQuotaReached}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-emerald-700 rounded-lg hover:bg-emerald-800 disabled:opacity-45 disabled:cursor-not-allowed transition-colors cursor-pointer whitespace-nowrap shrink-0"
            >
              <Plus className="w-4 h-4" />
              <span>{t('app.newConnection')}</span>
            </button>
          )}
        </header>

        <main className="flex-1 p-6 max-w-7xl w-full mx-auto space-y-6">
          {currentUser.mustChangePassword && !pwBannerDismissed && (
            <div className="bg-amber-50 border border-amber-200 rounded-xl px-5 py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <p className="text-xs sm:text-sm text-amber-900">
                {t('app.defaultPasswordBanner', { username: currentUser.username })}
              </p>
              <div className="flex items-center gap-2 shrink-0">
                <button
                  type="button"
                  onClick={() => setChangePwModalOpen(true)}
                  className="px-3 py-1.5 text-xs font-semibold text-white bg-amber-800 rounded-lg hover:bg-amber-900 cursor-pointer whitespace-nowrap"
                >
                  {t('app.changePassword')}
                </button>
                <button
                  type="button"
                  onClick={() => setPwBannerDismissed(true)}
                  className="px-2.5 py-1.5 text-xs font-medium text-amber-900 hover:bg-amber-100 rounded-lg cursor-pointer whitespace-nowrap"
                >
                  {t('app.later')}
                </button>
              </div>
            </div>
          )}

          {activeView === 'my-clients' && (
            <ClientsView
              mode="mine"
              clients={myClients}
              currentUser={currentUser}
              allUsers={allUsers}
              server={serverSettings}
              loading={clientsLoading}
              onOpenCreate={() => setCreateModalOpen(true)}
              onOpenQr={(c) => setQrClient(c)}
              onOpenEdit={(c) => setEditClient(c)}
              onToggleEnabled={async (c, next) => {
                await updateClient(c.id, { enabled: next });
                await loadWorkspaceData(currentUser);
              }}
              onDelete={async (c) => {
                await deleteClient(c.id);
                await loadWorkspaceData(currentUser);
              }}
            />
          )}

          {activeView === 'all-clients' && isAdmin && (
            <ClientsView
              mode="all"
              clients={allClients}
              currentUser={currentUser}
              allUsers={allUsers}
              server={serverSettings}
              loading={clientsLoading}
              onOpenCreate={() => setCreateModalOpen(true)}
              onOpenQr={(c) => setQrClient(c)}
              onOpenEdit={(c) => setEditClient(c)}
              onToggleEnabled={async (c, next) => {
                await updateClient(c.id, { enabled: next });
                await loadWorkspaceData(currentUser);
              }}
              onDelete={async (c) => {
                await deleteClient(c.id);
                await loadWorkspaceData(currentUser);
              }}
            />
          )}

          {activeView === 'users' && isAdmin && (
            <UsersView
              users={allUsers}
              invites={invites}
              currentUser={currentUser}
              defaultLimit={serverSettings.defaultConnectionLimit}
              minPasswordLength={authConfig.localMinPasswordLength}
              localAuthEnabled={authConfig.localAuthEnabled}
              ssoEnabled={authConfig.ssoEnabled}
              onUpdateUser={async (u, updates) => {
                await adminUpdateUser(u.uid, updates);
                await loadWorkspaceData(currentUser);
              }}
              onCreateLocalUser={async (input) => {
                await adminCreateLocalUser(input);
                await loadWorkspaceData(currentUser);
              }}
              onDeleteUser={async (u) => {
                await adminDeleteUser(u.uid);
                await loadWorkspaceData(currentUser);
              }}
              onCreateInvite={async (email, role, maxConnections) => {
                await adminCreateInvite({ email, role, maxConnections });
                await loadWorkspaceData(currentUser);
              }}
              onDeleteInvite={async (inv) => {
                await adminDeleteInvite(inv.id);
                await loadWorkspaceData(currentUser);
              }}
            />
          )}

          {activeView === 'server' && isAdmin && (
            <ServerSettingsView
              server={serverSettings}
              secrets={serverSecrets}
              clients={allClients}
              users={allUsers}
              onSave={async (settings, secrets) => {
                const updated = await adminUpdateServer(settings, secrets);
                setServerSettings(updated.serverSettings);
                setServerSecrets(updated.serverSecrets);
                await loadWorkspaceData(currentUser);
              }}
              onApplyDefaultLimitToAll={async (newLimit) => {
                await adminApplyDefaultLimit(newLimit);
                await loadWorkspaceData(currentUser);
              }}
            />
          )}

          {activeView === 'sso-audit' && isAdmin && (
            <SsoAuditView
              authConfig={authConfig}
              server={serverSettings}
              secrets={serverSecrets}
              auditLogs={auditLogs}
              configYaml={configYaml}
              onReloadConfigYaml={async () => {
                const reloaded = await adminReloadConfigYaml();
                setConfigYaml({ path: reloaded.path, yaml: reloaded.yaml });
                setAuthConfig(reloaded.authConfig);
                setServerSettings(reloaded.serverSettings);
                setServerSecrets(reloaded.serverSecrets);
                await loadWorkspaceData(currentUser);
              }}
              onSaveAuthSettings={async (payload) => {
                const updated = await adminUpdateAuthConfig(payload);
                setAuthConfig(updated.authConfig);
                setServerSettings(updated.serverSettings);
                setServerSecrets(updated.serverSecrets);
                await loadWorkspaceData(currentUser);
              }}
            />
          )}
        </main>
      </div>

      {/* Modals */}
      <CreateClientModal
        isOpen={createModalOpen}
        onClose={() => setCreateModalOpen(false)}
        currentUser={currentUser}
        allUsers={isAdmin ? allUsers : [currentUser]}
        clients={isAdmin ? allClients : myClients}
        server={serverSettings}
        allowTargetUserSelect={isAdmin && activeView === 'all-clients'}
        onCreate={async (payload) => {
          const created = await createClient({
            name: payload.name,
            targetUid: payload.targetUser.uid,
            allowedIPs: payload.allowedIPs,
            dns: payload.dns,
            persistentKeepalive: payload.persistentKeepalive,
            usePresharedKey: payload.usePresharedKey,
            notes: payload.notes,
            ipv6RoutedSubnets: payload.ipv6RoutedSubnets,
            assignIpv6Subnet: payload.assignIpv6Subnet,
            ipv6SubnetPrefixLength: payload.ipv6SubnetPrefixLength,
          });
          setQrClient(created);
          await loadWorkspaceData(currentUser);
        }}
      />

      <ClientConfigModal
        client={qrClient}
        server={serverSettings}
        onClose={() => setQrClient(null)}
      />

      <EditClientModal
        client={editClient}
        isAdmin={isAdmin}
        server={serverSettings}
        clients={isAdmin ? allClients : myClients}
        onClose={() => setEditClient(null)}
        onSave={async (client, updates) => {
          await updateClient(client.id, updates);
          await loadWorkspaceData(currentUser);
        }}
      />

      <ChangePasswordModal
        isOpen={changePwModalOpen}
        minLength={authConfig.localMinPasswordLength}
        onClose={() => setChangePwModalOpen(false)}
        onChangePassword={handleChangeOwnPassword}
      />
    </div>
  );
}
