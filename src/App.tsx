import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  ArrowLeftRight,
  Code2,
  Globe,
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
  acceptTerms,
  adminApplyDefaultLimit,
  adminCreateGroup,
  adminCreateInvite,
  adminCreateLocalUser,
  adminDeleteGroup,
  adminDeleteInvite,
  adminDeleteUser,
  adminFetchAuditLogs,
  adminFetchConfigYaml,
  adminFetchDatabase,
  adminFetchGroups,
  adminFetchServer,
  adminFetchUsers,
  adminReloadConfigYaml,
  adminRequireTermsReacceptance,
  adminUpdateAuthConfig,
  adminUpdateGroup,
  adminUpdateLegal,
  adminUpdateServer,
  adminUpdateUser,
  changeOwnPassword,
  completeInitialSetup,
  createClient,
  deleteClient,
  exchangeOidcCode,
  fetchAuthConfig,
  fetchClients,
  fetchGatewaySummaries,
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
import { StatusView } from './components/StatusView';
import { FirewallView } from './components/FirewallView';
import { GatewaysView } from './components/GatewaysView';
import { ApiView } from './components/ApiView';
import { ImprintFooter } from './components/ImprintFooter';
import { TermsConsentScreen } from './components/TermsConsentScreen';
import { LanguageSwitcher } from './components/LanguageSwitcher';
import { ThemeSwitcher } from './components/ThemeSwitcher';
import { PWAInstallButton } from './components/PWAInstallButton';
import { useI18n } from './lib/i18n';
import {
  hasPermission,
  type ActiveView,
  type AuditLog,
  type AuthPublicConfig,
  type DatabaseStatusInfo,
  type InternetGatewaySummary,
  type ServerSecrets,
  type ServerSettings,
  type UserGroup,
  type UserInvite,
  type UserProfile,
  type WireGuardClient,
} from './types/wireguard';

const FALLBACK_SERVER: ServerSettings = {
  interfaceName: 'wg0',
  endpoint: 'vpn.example.com',
  listenPort: 51820,
  serverPublicKey: '',
  ipv4Cidr: '10.8.0.0/24',
  ipv4DelegationPrefix: '10.100.0.0/16',
  ipv4DelegationMaxSizePrefix: 24,
  ipv6Cidr: 'fd00:8::/64',
  ipv6Enabled: true,
  ipv6DelegationPrefix: 'fd00:8:1::/48',
  ipv6DelegationMaxSizePrefix: 64,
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
  const [groups, setGroups] = useState<UserGroup[]>([]);
  const [gatewaySummaries, setGatewaySummaries] = useState<InternetGatewaySummary[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLog[]>([]);
  const [configYaml, setConfigYaml] = useState<{ path: string; yaml: string } | null>(null);
  const [databaseStatus, setDatabaseStatus] = useState<DatabaseStatusInfo | null>(null);
  const [clientsLoading, setClientsLoading] = useState(false);

  const [createModalOpen, setCreateModalOpen] = useState(false);
  const [changePwModalOpen, setChangePwModalOpen] = useState(false);
  const [qrClient, setQrClient] = useState<WireGuardClient | null>(null);
  const [editClient, setEditClient] = useState<WireGuardClient | null>(null);

  const loadWorkspaceData = useCallback(async (_user?: UserProfile) => {
    setClientsLoading(true);
    try {
      const sessionRes = await fetchSession();
      const freshUser = sessionRes.user;
      setCurrentUser(freshUser);
      setServerSettings(sessionRes.serverSettings);

      if (freshUser.requiresTermsAcceptance) {
        setMyClients([]);
        setAllClients([]);
        setAllUsers([]);
        setInvites([]);
        setGroups([]);
        setGatewaySummaries([]);
        setAuditLogs([]);
        setConfigYaml(null);
        setDatabaseStatus(null);
        setServerSecrets(null);
        return;
      }

      const mine = await fetchClients('mine');
      setMyClients(mine);

      const needAllClients =
        hasPermission(freshUser, 'clients.manage_all') ||
        hasPermission(freshUser, 'status.view') ||
        hasPermission(freshUser, 'firewall.manage') ||
        hasPermission(freshUser, 'server.manage');
      const needUsers =
        hasPermission(freshUser, 'users.manage') ||
        hasPermission(freshUser, 'groups.manage') ||
        hasPermission(freshUser, 'clients.manage_all') ||
        hasPermission(freshUser, 'firewall.manage') ||
        hasPermission(freshUser, 'server.manage');
      const needGroups =
        hasPermission(freshUser, 'users.manage') ||
        hasPermission(freshUser, 'groups.manage') ||
        hasPermission(freshUser, 'firewall.manage');
      const needServer = hasPermission(freshUser, 'server.manage');
      const needSettings = hasPermission(freshUser, 'settings.manage');

      const [allCl, userData, groupData, gwData, serverData, logs, yamlState, dbStatus] = await Promise.all([
        needAllClients ? fetchClients('all') : Promise.resolve<WireGuardClient[]>([]),
        needUsers
          ? adminFetchUsers()
          : Promise.resolve<{ users: UserProfile[]; invites: UserInvite[] }>({
              users: [],
              invites: [],
            }),
        needGroups
          ? adminFetchGroups()
          : Promise.resolve<UserGroup[]>([]),
        fetchGatewaySummaries().catch(() => [] as InternetGatewaySummary[]),
        needServer ? adminFetchServer() : Promise.resolve(null),
        needSettings ? adminFetchAuditLogs() : Promise.resolve<AuditLog[]>([]),
        needSettings ? adminFetchConfigYaml() : Promise.resolve(null),
        needSettings ? adminFetchDatabase().catch(() => null) : Promise.resolve(null),
      ]);

      setAllClients(allCl);
      setAllUsers(userData.users);
      setInvites(userData.invites);
      setGroups(groupData);
      setGatewaySummaries(gwData);
      if (serverData) {
        setServerSettings(serverData.serverSettings);
        setServerSecrets(serverData.serverSecrets);
      } else {
        setServerSecrets(null);
      }
      setAuditLogs(logs);
      setConfigYaml(yamlState);
      setDatabaseStatus(dbStatus);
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
        if (!res.user.requiresTermsAcceptance) {
          await loadWorkspaceData(res.user);
        }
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
            if (!session.user.requiresTermsAcceptance) {
              await loadWorkspaceData(session.user);
            }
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

  // Immediately refresh authConfig & session if backend reports updated AGB require re-acceptance
  useEffect(() => {
    const onTermsRequired = () => {
      void Promise.all([
        fetchAuthConfig().catch(() => null),
        fetchSession().catch(() => null),
      ]).then(([cfg, session]) => {
        if (cfg) setAuthConfig(cfg);
        if (session) {
          setCurrentUser(session.user);
          setServerSettings(session.serverSettings);
        }
      });
    };
    window.addEventListener('wiregate:terms-required', onTermsRequired);
    return () => window.removeEventListener('wiregate:terms-required', onTermsRequired);
  }, []);

  const canManageOwnClients =
    hasPermission(currentUser, 'clients.manage_own') ||
    hasPermission(currentUser, 'clients.manage_all');
  const canManageAllClients = hasPermission(currentUser, 'clients.manage_all');
  const canRequestSubnets =
    canManageAllClients || hasPermission(currentUser, 'subnets.request_own');
  const canViewStatus = hasPermission(currentUser, 'status.view');
  const canManageFirewall = hasPermission(currentUser, 'firewall.manage');
  const canManageUsers = hasPermission(currentUser, 'users.manage');
  const canManageGroups = hasPermission(currentUser, 'groups.manage');
  const canViewUsersSection = canManageUsers || canManageGroups;
  const canManageServer = hasPermission(currentUser, 'server.manage');
  const canControlServer = hasPermission(currentUser, 'server.control');
  const canManageSettings = hasPermission(currentUser, 'settings.manage');
  const canManageGateways = canManageServer || canManageFirewall;
  const canAssignGateway = canManageAllClients || canManageFirewall || canManageServer;
  const canSelectOwnGateway = hasPermission(currentUser, 'gateways.select_own');
  const memberSelectableGateways = useMemo(() => {
    if (!currentUser) return [] as InternetGatewaySummary[];
    if (canAssignGateway) return gatewaySummaries;
    if (!canSelectOwnGateway) return [] as InternetGatewaySummary[];
    const allowedSet = new Set(currentUser.allowedInternetGatewayIds || []);
    return gatewaySummaries.filter((gw) => gw.enabled && allowedSet.has(gw.id));
  }, [canAssignGateway, canSelectOwnGateway, currentUser, gatewaySummaries]);
  const canUserPickOwnGateway =
    canAssignGateway || (canSelectOwnGateway && memberSelectableGateways.length > 0);
  const canUseApi = hasPermission(currentUser, 'api.use');
  const canAccessApiView = Boolean(currentUser) && (canUseApi || canManageSettings);

  useEffect(() => {
    if (!currentUser) return;
    const allowedViews: Record<ActiveView, boolean> = {
      'my-clients': true,
      status: canViewStatus,
      'all-clients': canManageAllClients,
      gateways: canManageGateways,
      firewall: canManageFirewall,
      users: canViewUsersSection,
      server: canManageServer,
      api: canAccessApiView,
      'sso-audit': canManageSettings,
    };
    if (!allowedViews[activeView]) {
      setActiveView('my-clients');
    }
  }, [
    activeView,
    canAccessApiView,
    canManageAllClients,
    canManageFirewall,
    canManageGateways,
    canManageServer,
    canManageSettings,
    canViewStatus,
    canViewUsersSection,
    currentUser,
  ]);

  const handleInitialSetup = async (payload: {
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
    if (!res.user.requiresTermsAcceptance) {
      await loadWorkspaceData(res.user);
    }
  };

  const handleLocalRegister = async (
    displayName: string,
    email: string,
    password: string,
    acceptedTerms?: boolean
  ) => {
    setAuthError(null);
    const res = await localRegister(displayName, email, password, acceptedTerms);
    setCurrentUser(res.user);
    setServerSettings(res.serverSettings);
    if (!res.user.requiresTermsAcceptance) {
      await loadWorkspaceData(res.user);
    }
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
      const isStandalonePwa =
        window.matchMedia('(display-mode: standalone)').matches ||
        (window.navigator as unknown as { standalone?: boolean }).standalone === true;
      if (isStandalonePwa) {
        window.location.assign(data.url);
        return;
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
    if (hasPermission(res.user, 'settings.manage')) {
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
    setGroups([]);
    setGatewaySummaries([]);
    setAuditLogs([]);
    setConfigYaml(null);
    setServerSecrets(null);
    setPwBannerDismissed(false);
    const cfg = await fetchAuthConfig().catch(() => authConfig);
    setAuthConfig(cfg);
  };

  const myQuotaReached =
    Boolean(currentUser) &&
    !canManageAllClients &&
    currentUser!.maxConnections !== null &&
    myClients.length >= currentUser!.maxConnections;

  const viewTitleMap: Record<ActiveView, string> = {
    'my-clients': t('nav.titleMyClients'),
    status: t('nav.titleStatus'),
    'all-clients': t('nav.titleAllClients'),
    gateways: t('nav.titleGateways'),
    firewall: t('nav.titleFirewall'),
    users: t('nav.titleUsers'),
    server: t('nav.titleServer'),
    api: t('nav.titleApi'),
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
    if (canViewStatus) {
      items.push({
        id: 'status',
        label: t('nav.status'),
        icon: <Activity className="w-4 h-4 shrink-0" />,
      });
    }
    if (canManageAllClients) {
      items.push({
        id: 'all-clients',
        label: t('nav.allClients'),
        icon: <Network className="w-4 h-4 shrink-0" />,
      });
    }
    if (canManageGateways) {
      items.push({
        id: 'gateways',
        label: t('nav.gateways'),
        icon: <Globe className="w-4 h-4 shrink-0" />,
      });
    }
    if (canManageFirewall) {
      items.push({
        id: 'firewall',
        label: t('nav.firewall'),
        icon: <ArrowLeftRight className="w-4 h-4 shrink-0" />,
      });
    }
    if (canViewUsersSection) {
      items.push({
        id: 'users',
        label: t('nav.users'),
        icon: <Users className="w-4 h-4 shrink-0" />,
      });
    }
    if (canManageServer) {
      items.push({
        id: 'server',
        label: t('nav.server'),
        icon: <Server className="w-4 h-4 shrink-0" />,
      });
    }
    if (canAccessApiView) {
      items.push({
        id: 'api',
        label: t('nav.api'),
        icon: <Code2 className="w-4 h-4 shrink-0" />,
      });
    }
    if (canManageSettings) {
      items.push({
        id: 'sso-audit',
        label: t('nav.settingsAudit'),
        icon: <Shield className="w-4 h-4 shrink-0" />,
      });
    }
    return items;
  }, [
    canAccessApiView,
    canManageAllClients,
    canManageFirewall,
    canManageGateways,
    canManageServer,
    canManageSettings,
    canViewStatus,
    canViewUsersSection,
    t,
  ]);

  if (!authReady) {
    return (
      <div className="min-h-dvh bg-slate-50 dark:bg-slate-950 flex items-center justify-center p-6 pt-safe pb-safe">
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl px-8 py-6 text-center space-y-2">
          <div className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">{t('app.name')}</div>
          <p className="text-sm text-slate-500 dark:text-slate-400">{t('app.checkingSession')}</p>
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
      <div className="min-h-dvh bg-slate-50 dark:bg-slate-950 flex flex-col pt-safe pb-safe">
        <div className="flex-1 flex items-center justify-center p-6">
          <div className="max-w-md w-full bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-8 space-y-4">
            <h1 className="font-display text-lg font-semibold text-slate-900 dark:text-slate-100">
              {t('app.accountSuspendedTitle')}
            </h1>
            <p className="text-sm text-slate-600 dark:text-slate-400 leading-relaxed">
              {t('app.accountSuspendedText', { email: currentUser.email })}
            </p>
            <button
              type="button"
              onClick={handleSignOut}
              className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-slate-900 dark:bg-slate-100 dark:text-slate-900 rounded-lg hover:bg-slate-800 dark:hover:bg-white cursor-pointer"
            >
              <LogOut className="w-4 h-4" />
              <span>{t('app.signOut')}</span>
            </button>
          </div>
        </div>
        <ImprintFooter authConfig={authConfig} variant="centered" />
      </div>
    );
  }

  if (currentUser.requiresTermsAcceptance) {
    return (
      <TermsConsentScreen
        user={currentUser}
        authConfig={authConfig}
        onAccept={async () => {
          const res = await acceptTerms();
          setCurrentUser(res.user);
          await loadWorkspaceData(res.user);
        }}
        onDecline={handleSignOut}
      />
    );
  }

  return (
    <div className="min-h-dvh bg-slate-50 dark:bg-slate-950 flex">
      {/* Mobile Sidebar Backdrop */}
      {mobileMenuOpen && (
        <div
          className="fixed inset-0 z-40 bg-slate-900/40 dark:bg-black/60 lg:hidden"
          onClick={() => setMobileMenuOpen(false)}
        />
      )}

      {/* Sidebar */}
      <aside
        className={`fixed lg:sticky top-0 left-0 z-50 w-64 h-dvh shrink-0 bg-white dark:bg-slate-900 border-r border-slate-200 dark:border-slate-800 flex flex-col overflow-hidden pt-safe pb-safe transition-transform duration-200 lg:translate-x-0 ${
          mobileMenuOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="h-16 px-5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between shrink-0">
          <div className="flex items-center gap-2.5 whitespace-nowrap shrink-0">
            <svg
              width="24"
              height="24"
              viewBox="0 0 28 28"
              fill="none"
              aria-hidden="true"
              className="text-emerald-700 dark:text-emerald-400 shrink-0"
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
            <span className="font-display text-base font-bold tracking-tight text-slate-900 dark:text-slate-100">
              WireGate
            </span>
          </div>
          <button
            type="button"
            onClick={() => setMobileMenuOpen(false)}
            aria-label={t('app.closeMenu')}
            className="lg:hidden p-1.5 text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 rounded"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <nav className="flex-1 min-h-0 overflow-y-auto p-3 space-y-1" aria-label={t('app.mainNavigation')}>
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
                    ? 'bg-slate-900 text-white dark:bg-slate-800 dark:text-white'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800/70'
                }`}
              >
                {item.icon}
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        {/* User Profile & Actions Footer (always pinned bottom-left) */}
        <div className="shrink-0 p-3.5 sm:p-4 border-t border-slate-200 dark:border-slate-800 space-y-2.5 bg-white dark:bg-slate-900">
          <div className="flex items-center gap-3 min-w-0">
            {currentUser.photoURL ? (
              <img
                src={currentUser.photoURL}
                alt={currentUser.displayName}
                referrerPolicy="no-referrer"
                className="w-9 h-9 rounded-full object-cover border border-slate-200 dark:border-slate-700 shrink-0"
              />
            ) : (
              <div className="w-9 h-9 rounded-full bg-slate-900 dark:bg-slate-700 text-white text-xs font-semibold flex items-center justify-center shrink-0">
                {currentUser.displayName.slice(0, 2).toUpperCase()}
              </div>
            )}
            <div className="min-w-0">
              <div className="text-sm font-semibold text-slate-900 dark:text-slate-100 truncate">
                {currentUser.displayName}
              </div>
              <div className="text-xs text-slate-500 dark:text-slate-400 truncate">
                {currentUser.groupName ||
                  (currentUser.role === 'admin' ? t('app.adminGroup') : t('app.userGroup'))}
                <span aria-hidden="true"> · </span>
                <span className="font-mono tabular-nums">
                  {myClients.length}/
                  {canManageAllClients || currentUser.maxConnections === null
                    ? '∞'
                    : currentUser.maxConnections}
                </span>
              </div>
            </div>
          </div>

          <PWAInstallButton className="w-full" />
          <ThemeSwitcher className="w-full" />
          <LanguageSwitcher className="w-full" />

          <div className="space-y-1.5">
            {currentUser.ssoProvider === 'local' && (
              <button
                type="button"
                onClick={() => setChangePwModalOpen(true)}
                className="w-full inline-flex items-center justify-center gap-2 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-lg hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors cursor-pointer whitespace-nowrap"
              >
                <Lock className="w-3.5 h-3.5" />
                <span>{t('app.changePassword')}</span>
              </button>
            )}

            <button
              type="button"
              onClick={handleSignOut}
              className="w-full inline-flex items-center justify-center gap-2 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-lg hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors cursor-pointer whitespace-nowrap"
            >
              <LogOut className="w-3.5 h-3.5" />
              <span>{t('app.signOut')}</span>
            </button>
          </div>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 min-w-0 flex flex-col pb-safe">
        <header className="sticky top-0 z-30 min-h-16 pt-safe bg-white/95 dark:bg-slate-900/95 backdrop-blur-sm border-b border-slate-200 dark:border-slate-800 px-4 sm:px-6 flex items-center justify-between gap-3 sm:gap-6 shrink-0">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label={t('app.openMenu')}
              className="lg:hidden p-2 -ml-1 text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0">
              <span className="text-slate-500 dark:text-slate-400 hidden sm:inline whitespace-nowrap">{t('app.name')}</span>
              <span className="text-slate-300 dark:text-slate-700 hidden sm:inline" aria-hidden="true">/</span>
              <h1 className="font-display font-semibold text-slate-900 dark:text-slate-100 truncate">
                {viewTitleMap[activeView]}
              </h1>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <PWAInstallButton compact className="hidden sm:inline-flex" />
            {((activeView === 'my-clients' && canManageOwnClients) ||
              (activeView === 'all-clients' && canManageAllClients)) && (
              <button
                type="button"
                onClick={() => setCreateModalOpen(true)}
                disabled={activeView === 'my-clients' && myQuotaReached}
                className="inline-flex items-center gap-1.5 sm:gap-2 px-3 sm:px-4 py-2 text-xs font-semibold text-white bg-emerald-700 dark:bg-emerald-600 rounded-lg hover:bg-emerald-800 dark:hover:bg-emerald-500 disabled:opacity-45 disabled:cursor-not-allowed transition-colors cursor-pointer whitespace-nowrap shrink-0"
              >
                <Plus className="w-4 h-4" />
                <span>{t('app.newConnection')}</span>
              </button>
            )}
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-6 max-w-7xl w-full mx-auto space-y-6">
          {currentUser.mustChangePassword && !pwBannerDismissed && (
            <div className="bg-amber-50 dark:bg-amber-950/40 border border-amber-200 dark:border-amber-800/70 rounded-xl px-5 py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <p className="text-xs sm:text-sm text-amber-900 dark:text-amber-200">
                {t('app.defaultPasswordBanner', { username: currentUser.username })}
              </p>
              <div className="flex items-center gap-2 shrink-0">
                <button
                  type="button"
                  onClick={() => setChangePwModalOpen(true)}
                  className="px-3 py-1.5 text-xs font-semibold text-white bg-amber-800 dark:bg-amber-600 rounded-lg hover:bg-amber-900 dark:hover:bg-amber-500 cursor-pointer whitespace-nowrap"
                >
                  {t('app.changePassword')}
                </button>
                <button
                  type="button"
                  onClick={() => setPwBannerDismissed(true)}
                  className="px-2.5 py-1.5 text-xs font-medium text-amber-900 dark:text-amber-200 hover:bg-amber-100 dark:hover:bg-amber-900/50 rounded-lg cursor-pointer whitespace-nowrap"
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
              canManage={canManageOwnClients}
              selectableGateways={memberSelectableGateways}
              canSelectGateway={canUserPickOwnGateway}
              allowDirectGatewayOverride={canAssignGateway}
              onChangeGateway={async (c, gatewayId) => {
                await updateClient(c.id, { internetGatewayId: gatewayId });
                await loadWorkspaceData(currentUser);
              }}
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

          {activeView === 'status' && canViewStatus && (
            <StatusView clients={allClients} canControlServer={canControlServer} />
          )}

          {activeView === 'all-clients' && canManageAllClients && (
            <ClientsView
              mode="all"
              clients={allClients}
              currentUser={currentUser}
              allUsers={allUsers}
              server={serverSettings}
              loading={clientsLoading}
              canManage={canManageAllClients}
              selectableGateways={gatewaySummaries}
              canSelectGateway={canAssignGateway}
              allowDirectGatewayOverride={canAssignGateway}
              onChangeGateway={async (c, gatewayId) => {
                await updateClient(c.id, { internetGatewayId: gatewayId });
                await loadWorkspaceData(currentUser);
              }}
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
              onReassignOwner={async (c, targetUserId) => {
                await updateClient(c.id, { ownerId: targetUserId });
                await loadWorkspaceData(currentUser);
              }}
            />
          )}

          {activeView === 'gateways' && canManageGateways && (
            <GatewaysView
              server={serverSettings}
              onGatewaysChanged={() => loadWorkspaceData(currentUser)}
            />
          )}

          {activeView === 'firewall' && canManageFirewall && (
            <FirewallView
              clients={allClients}
              users={allUsers}
              interfaceName={serverSettings.interfaceName}
            />
          )}

          {activeView === 'users' && canViewUsersSection && (
            <UsersView
              users={allUsers}
              invites={invites}
              groups={groups}
              gateways={gatewaySummaries}
              currentUser={currentUser}
              server={serverSettings}
              defaultLimit={serverSettings.defaultConnectionLimit}
              minPasswordLength={authConfig.localMinPasswordLength}
              localAuthEnabled={authConfig.localAuthEnabled}
              ssoEnabled={authConfig.ssoEnabled}
              canManageUsers={canManageUsers}
              canManageGroups={canManageGroups}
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
              onCreateInvite={async (input) => {
                await adminCreateInvite(input);
                await loadWorkspaceData(currentUser);
              }}
              onDeleteInvite={async (inv) => {
                await adminDeleteInvite(inv.id);
                await loadWorkspaceData(currentUser);
              }}
              onCreateGroup={async (input) => {
                await adminCreateGroup(input);
                await loadWorkspaceData(currentUser);
              }}
              onUpdateGroup={async (id, updates) => {
                await adminUpdateGroup(id, updates);
                await loadWorkspaceData(currentUser);
              }}
              onDeleteGroup={async (id) => {
                await adminDeleteGroup(id);
                await loadWorkspaceData(currentUser);
              }}
            />
          )}

          {activeView === 'server' && canManageServer && (
            <ServerSettingsView
              server={serverSettings}
              secrets={serverSecrets}
              clients={allClients}
              users={allUsers}
              canControlServer={canControlServer}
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

          {activeView === 'api' && canAccessApiView && (
            <ApiView
              currentUser={currentUser}
              canManageAllTokens={canManageSettings}
            />
          )}

          {activeView === 'sso-audit' && canManageSettings && (
            <SsoAuditView
              authConfig={authConfig}
              server={serverSettings}
              secrets={serverSecrets}
              auditLogs={auditLogs}
              configYaml={configYaml}
              databaseStatus={databaseStatus}
              onDatabaseUpdated={async (nextStatus, refreshWorkspace) => {
                setDatabaseStatus(nextStatus);
                if (refreshWorkspace) {
                  try {
                    const freshAuth = await fetchAuthConfig();
                    setAuthConfig(freshAuth);
                  } catch {
                    // Ignore transient authConfig refresh error
                  }
                  await loadWorkspaceData(currentUser);
                } else {
                  const logs = await adminFetchAuditLogs().catch(() => null);
                  if (logs) setAuditLogs(logs);
                }
              }}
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
              onSaveLegal={async (payload) => {
                const updated = await adminUpdateLegal(payload);
                setAuthConfig((prev) => ({ ...prev, ...updated.authConfig }));
                await loadWorkspaceData(currentUser);
                return { affectedUsersCount: updated.affectedUsersCount };
              }}
              onRequireTermsReacceptance={async () => {
                const updated = await adminRequireTermsReacceptance();
                setAuthConfig((prev) => ({ ...prev, ...updated.authConfig }));
                await loadWorkspaceData(currentUser);
                return {
                  termsVersion: updated.termsVersion,
                  affectedUsersCount: updated.affectedUsersCount,
                };
              }}
            />
          )}
        </main>
        <ImprintFooter authConfig={authConfig} variant="workspace" />
      </div>

      {/* Modals */}
      <CreateClientModal
        isOpen={createModalOpen}
        onClose={() => setCreateModalOpen(false)}
        currentUser={currentUser}
        allUsers={canManageAllClients ? allUsers : [currentUser]}
        clients={canManageAllClients ? allClients : myClients}
        gateways={canAssignGateway ? gatewaySummaries : memberSelectableGateways}
        canAssignGateway={canUserPickOwnGateway}
        allowDirectGatewayOverride={canAssignGateway}
        server={serverSettings}
        allowTargetUserSelect={canManageAllClients}
        onCreate={async (payload) => {
          const created = await createClient({
            name: payload.name,
            targetUid: payload.targetUser.uid,
            allowedIPs: payload.allowedIPs,
            dns: payload.dns,
            persistentKeepalive: payload.persistentKeepalive,
            usePresharedKey: payload.usePresharedKey,
            notes: payload.notes,
            ipv4RoutedSubnets: payload.ipv4RoutedSubnets,
            assignIpv4Subnet: payload.assignIpv4Subnet,
            ipv4SubnetPrefixLength: payload.ipv4SubnetPrefixLength,
            ipv6RoutedSubnets: payload.ipv6RoutedSubnets,
            assignIpv6Subnet: payload.assignIpv6Subnet,
            ipv6SubnetPrefixLength: payload.ipv6SubnetPrefixLength,
            internetGatewayId: payload.internetGatewayId,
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
        isAdmin={canManageAllClients}
        allUsers={canManageAllClients ? allUsers : [currentUser]}
        gateways={canAssignGateway ? gatewaySummaries : memberSelectableGateways}
        canAssignGateway={
          canAssignGateway ||
          (Boolean(editClient) &&
            editClient!.ownerId === currentUser.uid &&
            canSelectOwnGateway &&
            memberSelectableGateways.length > 0)
        }
        allowDirectGatewayOverride={canAssignGateway}
        canRequestIpv4Subnets={canRequestSubnets}
        maxIpv4SubnetPrefix={currentUser.maxIpv4SubnetPrefix ?? null}
        maxIpv6SubnetPrefix={currentUser.maxIpv6SubnetPrefix ?? null}
        server={serverSettings}
        clients={canManageAllClients ? allClients : myClients}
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
