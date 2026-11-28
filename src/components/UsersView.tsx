import React, { useEffect, useMemo, useState } from 'react';
import {
  Check,
  Eye,
  EyeOff,
  Globe,
  KeyRound,
  ShieldCheck,
  Trash2,
  UserPlus,
  Users,
  X,
} from 'lucide-react';
import { useI18n } from '../lib/i18n';
import {
  GATEWAY_DIRECT_OVERRIDE,
  type InternetGatewaySummary,
  type PermissionKey,
  type ServerSettings,
  type UserGroup,
  type UserInvite,
  type UserProfile,
  type UserRole,
  type UserStatus,
} from '../types/wireguard';
import { GroupsManager } from './GroupsManager';

interface UsersViewProps {
  users: UserProfile[];
  invites: UserInvite[];
  groups: UserGroup[];
  gateways?: InternetGatewaySummary[];
  currentUser: UserProfile;
  server: ServerSettings;
  defaultLimit: number;
  minPasswordLength: number;
  localAuthEnabled: boolean;
  ssoEnabled: boolean;
  canManageUsers: boolean;
  canManageGroups: boolean;
  onUpdateUser: (
    user: UserProfile,
    updates: {
      role?: UserRole;
      groupId?: string;
      status?: UserStatus;
      newPassword?: string;
      internetGatewayId?: string | null;
    }
  ) => Promise<void>;
  onCreateLocalUser: (input: {
    displayName: string;
    email: string;
    password: string;
    role?: UserRole;
    groupId?: string;
    internetGatewayId?: string | null;
  }) => Promise<void>;
  onDeleteUser: (user: UserProfile) => Promise<void>;
  onCreateInvite: (input: {
    email: string;
    role?: UserRole;
    groupId?: string;
  }) => Promise<void>;
  onDeleteInvite: (invite: UserInvite) => Promise<void>;
  onCreateGroup: (input: {
    name: string;
    description?: string;
    permissions: PermissionKey[];
    maxConnections?: number | null;
    maxIpv4SubnetPrefix?: number | null;
    maxIpv6SubnetPrefix?: number | null;
    internetGatewayId?: string | null;
    allowedInternetGatewayIds?: string[];
  }) => Promise<void>;
  onUpdateGroup: (
    id: string,
    updates: {
      name?: string;
      description?: string;
      permissions?: PermissionKey[];
      maxConnections?: number | null;
      maxIpv4SubnetPrefix?: number | null;
      maxIpv6SubnetPrefix?: number | null;
      internetGatewayId?: string | null;
      allowedInternetGatewayIds?: string[];
    }
  ) => Promise<void>;
  onDeleteGroup: (id: string) => Promise<void>;
}

export const UsersView: React.FC<UsersViewProps> = ({
  users,
  invites,
  groups,
  gateways = [],
  currentUser,
  server,
  defaultLimit,
  minPasswordLength,
  localAuthEnabled,
  ssoEnabled,
  canManageUsers,
  canManageGroups,
  onUpdateUser,
  onCreateLocalUser,
  onDeleteUser,
  onCreateInvite,
  onDeleteInvite,
  onCreateGroup,
  onUpdateGroup,
  onDeleteGroup,
}) => {
  const { t, formatDate } = useI18n();
  const [sectionTab, setSectionTab] = useState<'users' | 'groups'>(
    canManageUsers ? 'users' : 'groups'
  );
  const [createTab, setCreateTab] = useState<'local' | 'sso'>(
    localAuthEnabled ? 'local' : 'sso'
  );

  useEffect(() => {
    if (sectionTab === 'users' && !canManageUsers && canManageGroups) {
      setSectionTab('groups');
    } else if (sectionTab === 'groups' && !canManageGroups && canManageUsers) {
      setSectionTab('users');
    }
  }, [canManageGroups, canManageUsers, sectionTab]);

  const isActorAdmin = currentUser.groupId === 'admin' || currentUser.role === 'admin';
  const actorPermSet = useMemo(
    () => new Set<PermissionKey>(currentUser.permissions || []),
    [currentUser.permissions]
  );

  const orderedGroups = useMemo(() => {
    const rank = (g: UserGroup) => (g.id === 'admin' ? 0 : g.id === 'user' ? 1 : 2);
    return [...groups].sort((a, b) => {
      const diff = rank(a) - rank(b);
      if (diff !== 0) return diff;
      return a.name.localeCompare(b.name);
    });
  }, [groups]);

  const assignableGroups = useMemo(
    () =>
      orderedGroups.filter((g) => {
        if (isActorAdmin) return true;
        if (g.id === 'admin') return false;
        return g.permissions.every((p) => actorPermSet.has(p));
      }),
    [actorPermSet, isActorAdmin, orderedGroups]
  );

  const groupMap = useMemo(() => new Map(groups.map((g) => [g.id, g])), [groups]);

  const defaultGroupId = useMemo(
    () =>
      assignableGroups.find((g) => g.id === 'user')?.id ||
      assignableGroups[0]?.id ||
      'user',
    [assignableGroups]
  );

  // Local user creation form
  const [localName, setLocalName] = useState('');
  const [localEmail, setLocalEmail] = useState('');
  const [localPassword, setLocalPassword] = useState('');
  const [showLocalPassword, setShowLocalPassword] = useState(false);
  const [localGroupId, setLocalGroupId] = useState<string>(defaultGroupId);
  const [localGatewayId, setLocalGatewayId] = useState<string>('');
  const [creatingLocal, setCreatingLocal] = useState(false);
  const [localError, setLocalError] = useState<string | null>(null);
  const [localSuccess, setLocalSuccess] = useState<string | null>(null);

  const gatewayMap = useMemo(
    () => new Map(gateways.map((g) => [g.id, g])),
    [gateways]
  );

  // SSO invite form
  const [inviteEmail, setInviteEmail] = useState('');
  const [inviteGroupId, setInviteGroupId] = useState<string>(defaultGroupId);
  const [inviting, setInviting] = useState(false);
  const [inviteError, setInviteError] = useState<string | null>(null);

  // Keep selected group valid if groups list updates (e.g., group deleted)
  useEffect(() => {
    if (assignableGroups.length > 0) {
      if (!assignableGroups.some((g) => g.id === localGroupId)) {
        setLocalGroupId(defaultGroupId);
      }
      if (!assignableGroups.some((g) => g.id === inviteGroupId)) {
        setInviteGroupId(defaultGroupId);
      }
    }
  }, [assignableGroups, defaultGroupId, inviteGroupId, localGroupId]);

  // User table actions
  const [resetPwUid, setResetPwUid] = useState<string | null>(null);
  const [draftPassword, setDraftPassword] = useState('');
  const [confirmDeleteUid, setConfirmDeleteUid] = useState<string | null>(null);
  const [busyUid, setBusyUid] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionNotice, setActionNotice] = useState<string | null>(null);

  const globalIpv4MaxPrefix = server.ipv4DelegationMaxSizePrefix || 24;
  const globalIpv6MaxPrefix = server.ipv6DelegationMaxSizePrefix || 64;

  const adminCount = users.filter((u) => u.groupId === 'admin' || u.role === 'admin').length;
  const localUsersCount = users.filter((u) => u.ssoProvider === 'local').length;
  const ssoUsersCount = users.length - localUsersCount;

  const describeGroupPolicy = (group: UserGroup | undefined): string => {
    if (!group) return '';
    const isUnlimited =
      group.id === 'admin' ||
      group.maxConnections === null ||
      group.permissions.includes('clients.manage_all');
    const limitPart =
      isUnlimited || group.maxConnections === null
        ? t('groups.quotaClientsUnlimited')
        : t('groups.quotaClientsMax', { limit: group.maxConnections });

    let subnetPart = t('groups.quotaSubnetsOff');
    if (group.id === 'admin' || group.permissions.includes('clients.manage_all')) {
      subnetPart = t('groups.quotaSubnetsUnlimited');
    } else if (group.permissions.includes('subnets.request_own')) {
      const v4 = group.maxIpv4SubnetPrefix ?? globalIpv4MaxPrefix;
      const v6 = group.maxIpv6SubnetPrefix ?? globalIpv6MaxPrefix;
      subnetPart = server.ipv6Enabled
        ? t('groups.quotaSubnetsV4V6', { v4, v6 })
        : t('groups.quotaSubnetsV4', { v4 });
    }
    return `${limitPart} · ${subnetPart}`;
  };

  const handleLocalCreateSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setLocalError(null);
    setLocalSuccess(null);

    if (localPassword.length < minPasswordLength) {
      setLocalError(t('users.errPasswordLength', { min: minPasswordLength }));
      return;
    }

    const isSelectedAdmin = localGroupId === 'admin';
    setCreatingLocal(true);
    try {
      await onCreateLocalUser({
        displayName: localName.trim(),
        email: localEmail.trim(),
        password: localPassword,
        groupId: localGroupId,
        role: isSelectedAdmin ? 'admin' : 'user',
        internetGatewayId: localGatewayId || null,
      });
      setLocalSuccess(t('users.successLocalCreated', { name: localName.trim() }));
      setLocalName('');
      setLocalEmail('');
      setLocalPassword('');
      setLocalGroupId(defaultGroupId);
      setLocalGatewayId('');
    } catch (err) {
      setLocalError(err instanceof Error ? err.message : t('users.errLocalCreate'));
    } finally {
      setCreatingLocal(false);
    }
  };

  const handleInviteSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setInviting(true);
    setInviteError(null);
    const isSelectedAdmin = inviteGroupId === 'admin';
    try {
      await onCreateInvite({
        email: inviteEmail,
        groupId: inviteGroupId,
        role: isSelectedAdmin ? 'admin' : 'user',
      });
      setInviteEmail('');
      setInviteGroupId(defaultGroupId);
    } catch (err) {
      setInviteError(err instanceof Error ? err.message : t('users.errInvite'));
    } finally {
      setInviting(false);
    }
  };

  const handleGroupChange = async (user: UserProfile, nextGroupId: string) => {
    if (user.uid === currentUser.uid && isActorAdmin && nextGroupId !== 'admin') {
      setActionError(t('users.errSelfDemote'));
      return;
    }
    setBusyUid(user.uid);
    setActionError(null);
    try {
      await onUpdateUser(user, {
        groupId: nextGroupId,
        role: nextGroupId === 'admin' ? 'admin' : 'user',
        status: user.status,
      });
    } catch (err) {
      setActionError(err instanceof Error ? err.message : t('users.errUpdate'));
    } finally {
      setBusyUid(null);
    }
  };

  const handleUserGatewayChange = async (user: UserProfile, nextGatewayId: string) => {
    setBusyUid(user.uid);
    setActionError(null);
    try {
      await onUpdateUser(user, {
        internetGatewayId: nextGatewayId || null,
      });
    } catch (err) {
      setActionError(err instanceof Error ? err.message : t('users.errUpdate'));
    } finally {
      setBusyUid(null);
    }
  };

  const handleStatusToggle = async (user: UserProfile) => {
    if (user.uid === currentUser.uid) {
      setActionError(t('users.errSelfSuspend'));
      return;
    }
    setBusyUid(user.uid);
    setActionError(null);
    try {
      await onUpdateUser(user, {
        groupId: user.groupId,
        status: user.status === 'active' ? 'suspended' : 'active',
      });
    } catch (err) {
      setActionError(err instanceof Error ? err.message : t('users.errStatus'));
    } finally {
      setBusyUid(null);
    }
  };

  const handleSaveResetPassword = async (user: UserProfile) => {
    if (draftPassword.length < minPasswordLength) {
      setActionError(t('users.errPasswordLength', { min: minPasswordLength }));
      return;
    }
    setBusyUid(user.uid);
    setActionError(null);
    setActionNotice(null);
    try {
      await onUpdateUser(user, { newPassword: draftPassword });
      setResetPwUid(null);
      setDraftPassword('');
      setActionNotice(t('users.successPwReset', { name: user.displayName }));
    } catch (err) {
      setActionError(err instanceof Error ? err.message : t('users.errPwReset'));
    } finally {
      setBusyUid(null);
    }
  };

  const handleDeleteUser = async (user: UserProfile) => {
    setBusyUid(user.uid);
    setActionError(null);
    setActionNotice(null);
    try {
      await onDeleteUser(user);
      setConfirmDeleteUid(null);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : t('users.errDeleteUser'));
    } finally {
      setBusyUid(null);
    }
  };

  return (
    <div className="space-y-6">
      {/* Top Section Tabs: Users vs Custom Groups & Permissions */}
      {(canManageUsers || canManageGroups) && (
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="inline-flex items-center gap-1 p-1 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl">
            {canManageUsers && (
              <button
                type="button"
                onClick={() => setSectionTab('users')}
                className={`inline-flex items-center gap-2 px-3.5 py-2 text-xs font-semibold rounded-lg transition-colors cursor-pointer whitespace-nowrap ${
                  sectionTab === 'users'
                    ? 'bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-50 dark:hover:bg-slate-800'
                }`}
              >
                <Users className="w-3.5 h-3.5" />
                <span>{t('users.sectionTabUsers', { count: users.length })}</span>
              </button>
            )}
            {canManageGroups && (
              <button
                type="button"
                onClick={() => setSectionTab('groups')}
                className={`inline-flex items-center gap-2 px-3.5 py-2 text-xs font-semibold rounded-lg transition-colors cursor-pointer whitespace-nowrap ${
                  sectionTab === 'groups'
                    ? 'bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-50 dark:hover:bg-slate-800'
                }`}
              >
                <ShieldCheck className="w-3.5 h-3.5" />
                <span>{t('users.sectionTabGroups', { count: groups.length })}</span>
              </button>
            )}
          </div>
        </div>
      )}

      {sectionTab === 'groups' && canManageGroups ? (
        <GroupsManager
          groups={groups}
          gateways={gateways}
          currentUser={currentUser}
          server={server}
          defaultLimit={defaultLimit}
          onCreateGroup={onCreateGroup}
          onUpdateGroup={onUpdateGroup}
          onDeleteGroup={onDeleteGroup}
        />
      ) : (
        <>
          {/* 4-column summary strip */}
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x divide-slate-200 dark:divide-slate-800">
            <div className="p-5">
              <div className="text-xs font-medium text-slate-500 dark:text-slate-400 mb-1">
                {t('users.totalUsers')}
              </div>
              <div className="font-display text-2xl font-bold text-slate-900 dark:text-slate-100 tabular-nums">
                {users.length}
              </div>
            </div>
            <div className="p-5">
              <div className="text-xs font-medium text-slate-500 dark:text-slate-400 mb-1">
                {t('users.adminGroup')}
              </div>
              <div className="font-display text-2xl font-bold text-slate-900 dark:text-slate-100 tabular-nums">
                {adminCount}
              </div>
            </div>
            <div className="p-5">
              <div className="text-xs font-medium text-slate-500 dark:text-slate-400 mb-1">
                {t('users.localAccounts')}
              </div>
              <div className="font-display text-2xl font-bold text-slate-900 dark:text-slate-100 tabular-nums">
                {localUsersCount}
              </div>
            </div>
            <div className="p-5">
              <div className="text-xs font-medium text-slate-500 dark:text-slate-400 mb-1">
                {t('users.ssoAccounts')}
              </div>
              <div className="font-display text-2xl font-bold text-slate-900 dark:text-slate-100 tabular-nums">
                {ssoUsersCount}
              </div>
            </div>
          </div>

          {/* Create Local User OR Pre-provision SSO User */}
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-200 dark:border-slate-800">
              <div>
                <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                  {t('users.createSectionTitle')}
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                  {t('users.createSectionDesc')}
                </p>
              </div>

              <div className="inline-flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg shrink-0">
                <button
                  type="button"
                  onClick={() => setCreateTab('local')}
                  className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
                    createTab === 'local'
                      ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-sm'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                  }`}
                >
                  {t('users.tabLocal')}
                </button>
                <button
                  type="button"
                  onClick={() => setCreateTab('sso')}
                  className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
                    createTab === 'sso'
                      ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-sm'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                  }`}
                >
                  {t('users.tabSso')}
                </button>
              </div>
            </div>

            {createTab === 'local' ? (
              <form onSubmit={handleLocalCreateSubmit} className="space-y-3">
                {!localAuthEnabled && (
                  <div className="bg-amber-50 dark:bg-amber-950/40 border border-amber-200 dark:border-amber-800/70 rounded-lg p-3 text-xs text-amber-900 dark:text-amber-200">
                    {t('users.localDisabledNotice')}
                  </div>
                )}
                {localError && (
                  <div className="bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900/70 rounded-lg p-3 text-sm text-red-800 dark:text-red-200">
                    {localError}
                  </div>
                )}
                {localSuccess && (
                  <div className="bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-800/70 rounded-lg p-3 text-sm text-emerald-900 dark:text-emerald-200">
                    {localSuccess}
                  </div>
                )}

                <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
                  <div className="md:col-span-3">
                    <label
                      htmlFor="local-name"
                      className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1"
                    >
                      {t('users.displayNameLabel')}
                    </label>
                    <input
                      id="local-name"
                      type="text"
                      required
                      maxLength={100}
                      value={localName}
                      onChange={(e) => setLocalName(e.target.value)}
                      placeholder={t('users.displayNamePlaceholder')}
                      className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                    />
                  </div>

                  <div className="md:col-span-3">
                    <label
                      htmlFor="local-email"
                      className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1"
                    >
                      {t('users.usernameOrEmailLabel')}
                    </label>
                    <input
                      id="local-email"
                      type="text"
                      required
                      value={localEmail}
                      onChange={(e) => setLocalEmail(e.target.value)}
                      placeholder={t('users.usernameOrEmailPlaceholder')}
                      className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                    />
                  </div>

                  <div className="md:col-span-2">
                    <label
                      htmlFor="local-pw"
                      className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1"
                    >
                      {t('users.passwordLabel', { min: minPasswordLength })}
                    </label>
                    <div className="relative">
                      <input
                        id="local-pw"
                        type={showLocalPassword ? 'text' : 'password'}
                        required
                        minLength={minPasswordLength}
                        value={localPassword}
                        onChange={(e) => setLocalPassword(e.target.value)}
                        placeholder="••••••••"
                        className="w-full pl-3 pr-8 py-2 text-sm bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                      />
                      <button
                        type="button"
                        onClick={() => setShowLocalPassword((v) => !v)}
                        aria-label={
                          showLocalPassword
                            ? t('users.hidePassword')
                            : t('users.showPassword')
                        }
                        className="absolute right-2 top-1/2 -translate-y-1/2 text-slate-400 dark:text-slate-500 hover:text-slate-700 dark:hover:text-slate-200 cursor-pointer"
                      >
                        {showLocalPassword ? (
                          <EyeOff className="w-3.5 h-3.5" />
                        ) : (
                          <Eye className="w-3.5 h-3.5" />
                        )}
                      </button>
                    </div>
                  </div>

                  <div className="md:col-span-2">
                    <label
                      htmlFor="local-group"
                      className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1"
                    >
                      {t('users.groupLabel')}
                    </label>
                    <select
                      id="local-group"
                      value={localGroupId}
                      onChange={(e) => setLocalGroupId(e.target.value)}
                      className="w-full px-3 py-2 text-sm border border-slate-300 dark:border-slate-700 rounded-lg bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                    >
                      {assignableGroups.map((g) => (
                        <option key={g.id} value={g.id}>
                          {g.name}
                        </option>
                      ))}
                    </select>
                  </div>

                  <div className="md:col-span-2">
                    <button
                      type="submit"
                      disabled={creatingLocal}
                      className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 text-sm font-semibold text-white bg-slate-900 dark:bg-slate-100 dark:text-slate-900 rounded-lg hover:bg-slate-800 dark:hover:bg-white disabled:opacity-50 transition-colors cursor-pointer whitespace-nowrap"
                    >
                      <KeyRound className="w-4 h-4 shrink-0" />
                      <span>{creatingLocal ? '...' : t('users.createButton')}</span>
                    </button>
                  </div>
                </div>

                {gateways.length > 0 && (
                  <div className="flex flex-col sm:flex-row sm:items-center gap-2 pt-1">
                    <label
                      htmlFor="local-gateway"
                      className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-700 dark:text-slate-300 shrink-0"
                    >
                      <Globe className="w-3.5 h-3.5 text-emerald-700 dark:text-emerald-400" />
                      <span>{t('users.gatewayLabel')}</span>
                    </label>
                    <select
                      id="local-gateway"
                      value={localGatewayId}
                      onChange={(e) => setLocalGatewayId(e.target.value)}
                      className="sm:max-w-xs w-full px-3 py-1.5 text-xs border border-slate-300 dark:border-slate-700 rounded-lg bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                    >
                      <option value="">{t('users.gatewayInheritGroup')}</option>
                      <option value={GATEWAY_DIRECT_OVERRIDE}>{t('users.gatewayDirectServer')}</option>
                      {gateways.map((gw) => (
                        <option key={gw.id} value={gw.id}>
                          {gw.name} ({gw.interfaceName})
                          {!gw.enabled ? ` — ${t('gateways.statusDisabled')}` : ''}
                        </option>
                      ))}
                    </select>
                  </div>
                )}

                {groupMap.get(localGroupId) && (
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    {t('users.groupPolicyPreview', {
                      group: groupMap.get(localGroupId)!.name,
                      summary: describeGroupPolicy(groupMap.get(localGroupId)),
                    })}
                  </p>
                )}
              </form>
            ) : (
              <div className="space-y-4">
                {!ssoEnabled && (
                  <div className="bg-amber-50 dark:bg-amber-950/40 border border-amber-200 dark:border-amber-800/70 rounded-lg p-3 text-xs text-amber-900 dark:text-amber-200">
                    {t('users.ssoDisabledNotice')}
                  </div>
                )}
                {inviteError && (
                  <div className="bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900/70 rounded-lg p-3 text-sm text-red-800 dark:text-red-200">
                    {inviteError}
                  </div>
                )}

                <form onSubmit={handleInviteSubmit} className="space-y-3">
                  <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
                    <div className="md:col-span-6">
                      <label
                        htmlFor="invite-email"
                        className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1"
                      >
                        {t('users.ssoEmailLabel')}
                      </label>
                      <input
                        id="invite-email"
                        type="email"
                        required
                        value={inviteEmail}
                        onChange={(e) => setInviteEmail(e.target.value)}
                        placeholder={t('users.ssoEmailPlaceholder')}
                        className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                      />
                    </div>

                    <div className="md:col-span-4">
                      <label
                        htmlFor="invite-group"
                        className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1"
                      >
                        {t('users.groupLabel')}
                      </label>
                      <select
                        id="invite-group"
                        value={inviteGroupId}
                        onChange={(e) => setInviteGroupId(e.target.value)}
                        className="w-full px-3 py-2 text-sm border border-slate-300 dark:border-slate-700 rounded-lg bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                      >
                        {assignableGroups.map((g) => (
                          <option key={g.id} value={g.id}>
                            {g.name}
                          </option>
                        ))}
                      </select>
                    </div>

                    <div className="md:col-span-2">
                      <button
                        type="submit"
                        disabled={inviting}
                        className="w-full inline-flex items-center justify-center gap-2 px-4 py-2 text-sm font-semibold text-white bg-slate-900 dark:bg-slate-100 dark:text-slate-900 rounded-lg hover:bg-slate-800 dark:hover:bg-white disabled:opacity-50 transition-colors cursor-pointer whitespace-nowrap"
                      >
                        <UserPlus className="w-4 h-4" />
                        <span>{t('users.createButton')}</span>
                      </button>
                    </div>
                  </div>

                  {groupMap.get(inviteGroupId) && (
                    <p className="text-xs text-slate-500 dark:text-slate-400">
                      {t('users.groupPolicyPreview', {
                        group: groupMap.get(inviteGroupId)!.name,
                        summary: describeGroupPolicy(groupMap.get(inviteGroupId)),
                      })}
                    </p>
                  )}
                </form>

                {invites.length > 0 && (
                  <div className="pt-4 border-t border-slate-200 dark:border-slate-800">
                    <h3 className="text-xs font-semibold text-slate-700 dark:text-slate-300 mb-3">
                      {t('users.savedInvitesTitle', { count: invites.length })}
                    </h3>
                    <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg">
                      {invites.map((inv) => {
                        const invGroup =
                          (inv.groupId && groupMap.get(inv.groupId)) ||
                          groupMap.get(inv.role === 'admin' ? 'admin' : 'user');
                        const groupLabel =
                          invGroup?.name ||
                          (inv.role === 'admin'
                            ? t('users.roleAdminShort')
                            : t('users.roleUserShort'));

                        return (
                          <div
                            key={inv.id}
                            className="px-4 py-2.5 flex items-center justify-between gap-4 text-sm"
                          >
                            <div className="flex items-center gap-3 flex-wrap">
                              <span className="font-medium text-slate-900 dark:text-slate-100">{inv.email}</span>
                              <span className="text-xs text-slate-500 dark:text-slate-400">
                                {t('users.inviteMetaGroup', {
                                  role: groupLabel,
                                  status: inv.claimed
                                    ? t('users.inviteClaimed')
                                    : t('users.invitePending'),
                                })}
                                {invGroup ? ` · ${describeGroupPolicy(invGroup)}` : ''}
                              </span>
                            </div>
                            <button
                              type="button"
                              onClick={() => onDeleteInvite(inv)}
                              title={t('users.deleteInviteTitle')}
                              aria-label={t('users.deleteInviteTitle')}
                              className="p-1.5 text-slate-400 dark:text-slate-500 hover:text-red-700 dark:hover:text-red-400 rounded transition-colors cursor-pointer"
                            >
                              <Trash2 className="w-4 h-4" />
                            </button>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>

          {/* Active Users Table */}
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div>
                <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                  {t('users.tableTitle')}
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">{t('users.tableDesc')}</p>
              </div>
              {canManageGroups && (
                <button
                  type="button"
                  onClick={() => setSectionTab('groups')}
                  className="self-start sm:self-auto inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-emerald-800 dark:text-emerald-300 bg-emerald-50 dark:bg-emerald-950/50 border border-emerald-200 dark:border-emerald-800/70 rounded-lg hover:bg-emerald-100 dark:hover:bg-emerald-900/50 transition-colors cursor-pointer whitespace-nowrap"
                >
                  <ShieldCheck className="w-3.5 h-3.5" />
                  <span>{t('users.manageLimitsInGroups')}</span>
                </button>
              )}
            </div>

            {actionError && (
              <div className="m-4 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900/70 rounded-lg p-3 text-sm text-red-800 dark:text-red-200">
                {actionError}
              </div>
            )}
            {actionNotice && (
              <div className="m-4 bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-800/70 rounded-lg p-3 text-sm text-emerald-900 dark:text-emerald-200">
                {actionNotice}
              </div>
            )}

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-800/50 text-xs font-medium text-slate-500 dark:text-slate-400">
                    <th className="py-3 px-4">{t('users.colUser')}</th>
                    <th className="py-3 px-4">{t('users.colGroup')}</th>
                    <th className="py-3 px-4">{t('users.colConnections')}</th>
                    <th className="py-3 px-4">{t('users.colLastLogin')}</th>
                    <th className="py-3 px-4 text-right">{t('users.colStatusActions')}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-sm">
                  {users.map((user) => {
                    const isSelf = user.uid === currentUser.uid;
                    const isTargetAdmin = user.groupId === 'admin' || user.role === 'admin';
                    const isProtectedTarget = !isActorAdmin && isTargetAdmin;
                    const isBusy = busyUid === user.uid;
                    const isConfirmDelete = confirmDeleteUid === user.uid;
                    const authLabel =
                      user.ssoProvider === 'local'
                        ? t('users.localProviderLabel')
                        : user.ssoProvider;
                    const userGroupId =
                      user.groupId || (user.role === 'admin' ? 'admin' : 'user');
                    const userGroup = groupMap.get(userGroupId);
                    const isUnlimited =
                      isTargetAdmin ||
                      user.maxConnections === null ||
                      (user.permissions || []).includes('clients.manage_all');

                    // Include user's current group in options if not in assignableGroups (read-only display)
                    const rowGroupOptions = assignableGroups.some((g) => g.id === userGroupId)
                      ? assignableGroups
                      : [
                          ...(userGroup ? [userGroup] : []),
                          ...assignableGroups,
                        ];

                    return (
                      <tr key={user.uid} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/50 transition-colors">
                        <td className="py-3.5 px-4 align-middle">
                          <div className="font-medium text-slate-900 dark:text-slate-100">
                            {user.displayName}{' '}
                            {isSelf && (
                              <span className="text-xs text-slate-500 dark:text-slate-400">
                                {t('users.youSuffix')}
                              </span>
                            )}
                          </div>
                          <div className="text-xs text-slate-500 dark:text-slate-400">
                            {user.email}
                            <span aria-hidden="true"> · </span>
                            {authLabel}
                          </div>
                        </td>

                        <td className="py-3.5 px-4 align-middle">
                          <div className="space-y-1">
                            <select
                              value={userGroupId}
                              disabled={isBusy || isSelf || isProtectedTarget}
                              onChange={(e) => handleGroupChange(user, e.target.value)}
                              aria-label={t('users.groupAria', { name: user.displayName })}
                              className="px-2.5 py-1.5 text-xs font-medium border border-slate-200 dark:border-slate-700 rounded-lg bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 disabled:bg-slate-50 dark:disabled:bg-slate-800/70 disabled:text-slate-500 dark:disabled:text-slate-400 focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                            >
                              {rowGroupOptions.map((g) => (
                                <option key={g.id} value={g.id}>
                                  {g.name}
                                </option>
                              ))}
                            </select>
                            {userGroup && (
                              <div className="text-[11px] text-slate-500 dark:text-slate-400 font-mono">
                                {describeGroupPolicy(userGroup)}
                              </div>
                            )}
                            {gateways.length > 0 && (
                              <div className="flex items-center gap-1.5 pt-0.5">
                                <Globe className="w-3.5 h-3.5 text-sky-600 dark:text-sky-400 shrink-0" />
                                <select
                                  value={user.internetGatewayId || ''}
                                  disabled={isBusy || isProtectedTarget}
                                  onChange={(e) => void handleUserGatewayChange(user, e.target.value)}
                                  aria-label={t('users.gatewayAria', { name: user.displayName })}
                                  className="px-2 py-1 text-[11px] font-medium border border-slate-200 dark:border-slate-700 rounded-md bg-white dark:bg-slate-950 text-slate-700 dark:text-slate-200 disabled:opacity-50 focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                                >
                                  <option value="">
                                    {userGroup?.internetGatewayId &&
                                    gatewayMap.get(userGroup.internetGatewayId)
                                      ? t('users.gatewayInheritNamed', {
                                          name: gatewayMap.get(userGroup.internetGatewayId)!.name,
                                        })
                                      : t('users.gatewayInheritGroup')}
                                  </option>
                                  <option value={GATEWAY_DIRECT_OVERRIDE}>
                                    {t('users.gatewayDirectServer')}
                                  </option>
                                  {gateways.map((gw) => (
                                    <option key={gw.id} value={gw.id}>
                                      {gw.name}
                                      {!gw.enabled ? ` (${t('gateways.statusDisabled')})` : ''}
                                    </option>
                                  ))}
                                </select>
                              </div>
                            )}
                          </div>
                        </td>

                        <td className="py-3.5 px-4 align-middle font-mono text-xs tabular-nums text-slate-900 dark:text-slate-100">
                          {user.connectionCount} / {isUnlimited ? '∞' : user.maxConnections}
                        </td>

                        <td className="py-3.5 px-4 align-middle text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                          {formatDate(user.lastLoginAt)}
                        </td>

                        <td className="py-3.5 px-4 align-middle text-right whitespace-nowrap">
                          {resetPwUid === user.uid ? (
                            <div className="inline-flex items-center gap-1.5">
                              <input
                                type="password"
                                minLength={minPasswordLength}
                                value={draftPassword}
                                onChange={(e) => setDraftPassword(e.target.value)}
                                placeholder={t('users.newPwPlaceholder', {
                                  min: minPasswordLength,
                                })}
                                className="w-36 px-2 py-1 text-xs bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 border border-slate-300 dark:border-slate-700 rounded focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                              />
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() => handleSaveResetPassword(user)}
                                aria-label={t('users.savePwAria')}
                                className="p-1 text-emerald-700 dark:text-emerald-400 hover:bg-emerald-50 dark:hover:bg-emerald-950/50 rounded cursor-pointer"
                              >
                                <Check className="w-4 h-4" />
                              </button>
                              <button
                                type="button"
                                onClick={() => {
                                  setResetPwUid(null);
                                  setDraftPassword('');
                                }}
                                aria-label={t('users.cancelAria')}
                                className="p-1 text-slate-500 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800 rounded cursor-pointer"
                              >
                                <X className="w-4 h-4" />
                              </button>
                            </div>
                          ) : isConfirmDelete ? (
                            <div className="inline-flex items-center gap-2">
                              <span className="text-xs text-red-700 dark:text-red-400 font-medium">
                                {t('users.removeConfirm')}
                              </span>
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() => handleDeleteUser(user)}
                                className="px-2 py-1 text-xs font-semibold text-white bg-red-600 rounded hover:bg-red-700 cursor-pointer"
                              >
                                {t('users.yes')}
                              </button>
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() => setConfirmDeleteUid(null)}
                                className="px-2 py-1 text-xs font-medium text-slate-700 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 rounded hover:bg-slate-200 dark:hover:bg-slate-700 cursor-pointer"
                              >
                                {t('users.no')}
                              </button>
                            </div>
                          ) : (
                            <div className="inline-flex items-center gap-2">
                              {user.ssoProvider === 'local' && !isProtectedTarget && (
                                <button
                                  type="button"
                                  disabled={isBusy}
                                  onClick={() => {
                                    setResetPwUid(user.uid);
                                    setDraftPassword('');
                                    setConfirmDeleteUid(null);
                                  }}
                                  title={t('users.resetPasswordTitle')}
                                  aria-label={t('users.resetPasswordTitle')}
                                  className="p-1.5 text-slate-400 dark:text-slate-500 hover:text-slate-800 dark:hover:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-lg transition-colors cursor-pointer"
                                >
                                  <KeyRound className="w-4 h-4" />
                                </button>
                              )}
                              <button
                                type="button"
                                disabled={isBusy || isSelf || isProtectedTarget}
                                onClick={() => handleStatusToggle(user)}
                                className={`px-3 py-1.5 text-xs font-medium rounded-lg border transition-colors cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed ${
                                  user.status === 'active'
                                    ? 'text-emerald-800 dark:text-emerald-300 border-emerald-200 dark:border-emerald-800/70 bg-emerald-50 dark:bg-emerald-950/40 hover:bg-emerald-100 dark:hover:bg-emerald-900/50'
                                    : 'text-red-800 dark:text-red-300 border-red-200 dark:border-red-900/70 bg-red-50 dark:bg-red-950/40 hover:bg-red-100 dark:hover:bg-red-900/50'
                                }`}
                              >
                                {user.status === 'active'
                                  ? t('users.statusActive')
                                  : t('users.statusSuspended')}
                              </button>
                              {!isSelf && !isProtectedTarget && (
                                <button
                                  type="button"
                                  disabled={isBusy}
                                  onClick={() => setConfirmDeleteUid(user.uid)}
                                  title={t('users.deleteUserTitle')}
                                  aria-label={t('users.deleteUserTitle')}
                                  className="p-1.5 text-slate-400 dark:text-slate-500 hover:text-red-700 dark:hover:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40 rounded-lg transition-colors cursor-pointer"
                                >
                                  <Trash2 className="w-4 h-4" />
                                </button>
                              )}
                            </div>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
};
