import React, { useState } from 'react';
import { Check, Eye, EyeOff, KeyRound, Trash2, UserPlus, X } from 'lucide-react';
import { useI18n } from '../lib/i18n';
import type { UserInvite, UserProfile, UserRole, UserStatus } from '../types/wireguard';

interface UsersViewProps {
  users: UserProfile[];
  invites: UserInvite[];
  currentUser: UserProfile;
  defaultLimit: number;
  minPasswordLength: number;
  localAuthEnabled: boolean;
  ssoEnabled: boolean;
  onUpdateUser: (
    user: UserProfile,
    updates: {
      role?: UserRole;
      status?: UserStatus;
      maxConnections?: number;
      newPassword?: string;
    }
  ) => Promise<void>;
  onCreateLocalUser: (input: {
    displayName: string;
    email: string;
    password: string;
    role: UserRole;
    maxConnections: number;
  }) => Promise<void>;
  onDeleteUser: (user: UserProfile) => Promise<void>;
  onCreateInvite: (email: string, role: UserRole, maxConnections: number) => Promise<void>;
  onDeleteInvite: (invite: UserInvite) => Promise<void>;
}

export const UsersView: React.FC<UsersViewProps> = ({
  users,
  invites,
  currentUser,
  defaultLimit,
  minPasswordLength,
  localAuthEnabled,
  ssoEnabled,
  onUpdateUser,
  onCreateLocalUser,
  onDeleteUser,
  onCreateInvite,
  onDeleteInvite,
}) => {
  const { t, formatDate } = useI18n();
  const [createTab, setCreateTab] = useState<'local' | 'sso'>(
    localAuthEnabled ? 'local' : 'sso'
  );

  // Local user creation form
  const [localName, setLocalName] = useState('');
  const [localEmail, setLocalEmail] = useState('');
  const [localPassword, setLocalPassword] = useState('');
  const [showLocalPassword, setShowLocalPassword] = useState(false);
  const [localRole, setLocalRole] = useState<UserRole>('user');
  const [localLimit, setLocalLimit] = useState<number>(defaultLimit);
  const [creatingLocal, setCreatingLocal] = useState(false);
  const [localError, setLocalError] = useState<string | null>(null);
  const [localSuccess, setLocalSuccess] = useState<string | null>(null);

  // SSO invite form
  const [inviteEmail, setInviteEmail] = useState('');
  const [inviteRole, setInviteRole] = useState<UserRole>('user');
  const [inviteLimit, setInviteLimit] = useState<number>(defaultLimit);
  const [inviting, setInviting] = useState(false);
  const [inviteError, setInviteError] = useState<string | null>(null);

  // User table actions
  const [editingLimitUid, setEditingLimitUid] = useState<string | null>(null);
  const [draftLimit, setDraftLimit] = useState<number>(4);
  const [resetPwUid, setResetPwUid] = useState<string | null>(null);
  const [draftPassword, setDraftPassword] = useState('');
  const [confirmDeleteUid, setConfirmDeleteUid] = useState<string | null>(null);
  const [busyUid, setBusyUid] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionNotice, setActionNotice] = useState<string | null>(null);

  const adminCount = users.filter((u) => u.role === 'admin').length;
  const localUsersCount = users.filter((u) => u.ssoProvider === 'local').length;
  const ssoUsersCount = users.length - localUsersCount;

  const handleLocalCreateSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setLocalError(null);
    setLocalSuccess(null);

    if (localPassword.length < minPasswordLength) {
      setLocalError(t('users.errPasswordLength', { min: minPasswordLength }));
      return;
    }

    setCreatingLocal(true);
    try {
      await onCreateLocalUser({
        displayName: localName.trim(),
        email: localEmail.trim(),
        password: localPassword,
        role: localRole,
        maxConnections: localLimit,
      });
      setLocalSuccess(t('users.successLocalCreated', { name: localName.trim() }));
      setLocalName('');
      setLocalEmail('');
      setLocalPassword('');
      setLocalRole('user');
      setLocalLimit(defaultLimit);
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
    try {
      await onCreateInvite(inviteEmail, inviteRole, inviteLimit);
      setInviteEmail('');
      setInviteRole('user');
      setInviteLimit(defaultLimit);
    } catch (err) {
      setInviteError(err instanceof Error ? err.message : t('users.errInvite'));
    } finally {
      setInviting(false);
    }
  };

  const handleRoleChange = async (user: UserProfile, nextRole: UserRole) => {
    if (user.uid === currentUser.uid && nextRole !== 'admin') {
      setActionError(t('users.errSelfDemote'));
      return;
    }
    setBusyUid(user.uid);
    setActionError(null);
    try {
      await onUpdateUser(user, {
        role: nextRole,
        status: user.status,
        maxConnections: user.maxConnections,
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
        role: user.role,
        status: user.status === 'active' ? 'suspended' : 'active',
        maxConnections: user.maxConnections,
      });
    } catch (err) {
      setActionError(err instanceof Error ? err.message : t('users.errStatus'));
    } finally {
      setBusyUid(null);
    }
  };

  const handleSaveLimit = async (user: UserProfile) => {
    setBusyUid(user.uid);
    setActionError(null);
    setActionNotice(null);
    try {
      await onUpdateUser(user, {
        role: user.role,
        status: user.status,
        maxConnections: draftLimit,
      });
      setEditingLimitUid(null);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : t('users.errSaveLimit'));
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
      {/* 4-column summary strip */}
      <div className="bg-white border border-slate-200 rounded-xl grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x divide-slate-200">
        <div className="p-5">
          <div className="text-xs font-medium text-slate-500 mb-1">{t('users.totalUsers')}</div>
          <div className="font-display text-2xl font-bold text-slate-900 tabular-nums">{users.length}</div>
        </div>
        <div className="p-5">
          <div className="text-xs font-medium text-slate-500 mb-1">{t('users.adminGroup')}</div>
          <div className="font-display text-2xl font-bold text-slate-900 tabular-nums">{adminCount}</div>
        </div>
        <div className="p-5">
          <div className="text-xs font-medium text-slate-500 mb-1">{t('users.localAccounts')}</div>
          <div className="font-display text-2xl font-bold text-slate-900 tabular-nums">{localUsersCount}</div>
        </div>
        <div className="p-5">
          <div className="text-xs font-medium text-slate-500 mb-1">{t('users.ssoAccounts')}</div>
          <div className="font-display text-2xl font-bold text-slate-900 tabular-nums">{ssoUsersCount}</div>
        </div>
      </div>

      {/* Create Local User OR Pre-provision SSO User */}
      <div className="bg-white border border-slate-200 rounded-xl p-6 space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-200">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-900">
              {t('users.createSectionTitle')}
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              {t('users.createSectionDesc')}
            </p>
          </div>

          <div className="inline-flex items-center gap-1 p-1 bg-slate-100 rounded-lg shrink-0">
            <button
              type="button"
              onClick={() => setCreateTab('local')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
                createTab === 'local'
                  ? 'bg-white text-slate-900 shadow-sm'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              {t('users.tabLocal')}
            </button>
            <button
              type="button"
              onClick={() => setCreateTab('sso')}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
                createTab === 'sso'
                  ? 'bg-white text-slate-900 shadow-sm'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              {t('users.tabSso')}
            </button>
          </div>
        </div>

        {createTab === 'local' ? (
          <form onSubmit={handleLocalCreateSubmit} className="space-y-4">
            {!localAuthEnabled && (
              <div className="bg-amber-50 border border-amber-200 rounded-lg p-3 text-xs text-amber-900">
                {t('users.localDisabledNotice')}
              </div>
            )}
            {localError && (
              <div className="bg-red-50 border border-red-200 rounded-lg p-3 text-sm text-red-800">
                {localError}
              </div>
            )}
            {localSuccess && (
              <div className="bg-emerald-50 border border-emerald-200 rounded-lg p-3 text-sm text-emerald-900">
                {localSuccess}
              </div>
            )}

            <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
              <div className="md:col-span-3">
                <label htmlFor="local-name" className="block text-xs font-medium text-slate-700 mb-1">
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
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
                />
              </div>

              <div className="md:col-span-3">
                <label htmlFor="local-email" className="block text-xs font-medium text-slate-700 mb-1">
                  {t('users.usernameOrEmailLabel')}
                </label>
                <input
                  id="local-email"
                  type="text"
                  required
                  value={localEmail}
                  onChange={(e) => setLocalEmail(e.target.value)}
                  placeholder={t('users.usernameOrEmailPlaceholder')}
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
                />
              </div>

              <div className="md:col-span-2">
                <label htmlFor="local-pw" className="block text-xs font-medium text-slate-700 mb-1">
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
                    className="w-full pl-3 pr-8 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
                  />
                  <button
                    type="button"
                    onClick={() => setShowLocalPassword((v) => !v)}
                    aria-label={showLocalPassword ? t('users.hidePassword') : t('users.showPassword')}
                    className="absolute right-2 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-700 cursor-pointer"
                  >
                    {showLocalPassword ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                  </button>
                </div>
              </div>

              <div className="md:col-span-2">
                <label htmlFor="local-role" className="block text-xs font-medium text-slate-700 mb-1">
                  {t('users.groupLabel')}
                </label>
                <select
                  id="local-role"
                  value={localRole}
                  onChange={(e) => setLocalRole(e.target.value as UserRole)}
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg bg-white focus:outline-none focus:border-emerald-700"
                >
                  <option value="user">{t('users.userGroup')}</option>
                  <option value="admin">{t('users.adminGroup')}</option>
                </select>
              </div>

              <div className="md:col-span-2 flex items-end gap-2">
                <div className="w-20 shrink-0">
                  <label htmlFor="local-limit" className="block text-xs font-medium text-slate-700 mb-1">
                    {t('users.limitLabel')}
                  </label>
                  <input
                    id="local-limit"
                    type="number"
                    min={0}
                    max={100}
                    required
                    value={localLimit}
                    onChange={(e) => setLocalLimit(Number(e.target.value))}
                    className="w-full px-2.5 py-2 text-sm font-mono tabular-nums border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
                  />
                </div>
                <button
                  type="submit"
                  disabled={creatingLocal}
                  className="flex-1 inline-flex items-center justify-center gap-1.5 px-3 py-2 text-sm font-semibold text-white bg-slate-900 rounded-lg hover:bg-slate-800 disabled:opacity-50 transition-colors cursor-pointer whitespace-nowrap"
                >
                  <KeyRound className="w-4 h-4 shrink-0" />
                  <span>{creatingLocal ? '...' : t('users.createButton')}</span>
                </button>
              </div>
            </div>
          </form>
        ) : (
          <div className="space-y-4">
            {!ssoEnabled && (
              <div className="bg-amber-50 border border-amber-200 rounded-lg p-3 text-xs text-amber-900">
                {t('users.ssoDisabledNotice')}
              </div>
            )}
            {inviteError && (
              <div className="bg-red-50 border border-red-200 rounded-lg p-3 text-sm text-red-800">
                {inviteError}
              </div>
            )}

            <form onSubmit={handleInviteSubmit} className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
              <div className="md:col-span-5">
                <label htmlFor="invite-email" className="block text-xs font-medium text-slate-700 mb-1">
                  {t('users.ssoEmailLabel')}
                </label>
                <input
                  id="invite-email"
                  type="email"
                  required
                  value={inviteEmail}
                  onChange={(e) => setInviteEmail(e.target.value)}
                  placeholder={t('users.ssoEmailPlaceholder')}
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
                />
              </div>

              <div className="md:col-span-3">
                <label htmlFor="invite-role" className="block text-xs font-medium text-slate-700 mb-1">
                  {t('users.groupLabel')}
                </label>
                <select
                  id="invite-role"
                  value={inviteRole}
                  onChange={(e) => setInviteRole(e.target.value as UserRole)}
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg bg-white focus:outline-none focus:border-emerald-700"
                >
                  <option value="user">{t('users.userGroupDesc')}</option>
                  <option value="admin">{t('users.adminGroupDesc')}</option>
                </select>
              </div>

              <div className="md:col-span-2">
                <label htmlFor="invite-limit" className="block text-xs font-medium text-slate-700 mb-1">
                  {t('users.maxConnectionsLabel')}
                </label>
                <input
                  id="invite-limit"
                  type="number"
                  min={0}
                  max={100}
                  required
                  value={inviteLimit}
                  onChange={(e) => setInviteLimit(Number(e.target.value))}
                  className="w-full px-3 py-2 text-sm font-mono tabular-nums border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
                />
              </div>

              <div className="md:col-span-2">
                <button
                  type="submit"
                  disabled={inviting}
                  className="w-full inline-flex items-center justify-center gap-2 px-4 py-2 text-sm font-semibold text-white bg-slate-900 rounded-lg hover:bg-slate-800 disabled:opacity-50 transition-colors cursor-pointer whitespace-nowrap"
                >
                  <UserPlus className="w-4 h-4" />
                  <span>{t('users.createButton')}</span>
                </button>
              </div>
            </form>

            {invites.length > 0 && (
              <div className="pt-4 border-t border-slate-200">
                <h3 className="text-xs font-semibold text-slate-700 mb-3">
                  {t('users.savedInvitesTitle', { count: invites.length })}
                </h3>
                <div className="divide-y divide-slate-200 border border-slate-200 rounded-lg">
                  {invites.map((inv) => (
                    <div
                      key={inv.id}
                      className="px-4 py-2.5 flex items-center justify-between gap-4 text-sm"
                    >
                      <div className="flex items-center gap-3 flex-wrap">
                        <span className="font-medium text-slate-900">{inv.email}</span>
                        <span className="text-xs text-slate-500">
                          {t('users.inviteMeta', {
                            role:
                              inv.role === 'admin'
                                ? t('users.roleAdminShort')
                                : t('users.roleUserShort'),
                            limit: inv.maxConnections,
                            status: inv.claimed
                              ? t('users.inviteClaimed')
                              : t('users.invitePending'),
                          })}
                        </span>
                      </div>
                      <button
                        type="button"
                        onClick={() => onDeleteInvite(inv)}
                        title={t('users.deleteInviteTitle')}
                        aria-label={t('users.deleteInviteTitle')}
                        className="p-1.5 text-slate-400 hover:text-red-700 rounded transition-colors cursor-pointer"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </div>

      {/* Active Users Table */}
      <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200">
          <h2 className="font-display text-base font-semibold text-slate-900">
            {t('users.tableTitle')}
          </h2>
          <p className="text-xs text-slate-500 mt-0.5">
            {t('users.tableDesc')}
          </p>
        </div>

        {actionError && (
          <div className="m-4 bg-red-50 border border-red-200 rounded-lg p-3 text-sm text-red-800">
            {actionError}
          </div>
        )}
        {actionNotice && (
          <div className="m-4 bg-emerald-50 border border-emerald-200 rounded-lg p-3 text-sm text-emerald-900">
            {actionNotice}
          </div>
        )}

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500">
                <th className="py-3 px-4">{t('users.colUser')}</th>
                <th className="py-3 px-4">{t('users.colGroup')}</th>
                <th className="py-3 px-4">{t('users.colConnections')}</th>
                <th className="py-3 px-4">{t('users.colLimit')}</th>
                <th className="py-3 px-4">{t('users.colLastLogin')}</th>
                <th className="py-3 px-4 text-right">{t('users.colStatusActions')}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 text-sm">
              {users.map((user) => {
                const isSelf = user.uid === currentUser.uid;
                const isBusy = busyUid === user.uid;
                const isEditingLimit = editingLimitUid === user.uid;
                const isConfirmDelete = confirmDeleteUid === user.uid;
                const authLabel =
                  user.ssoProvider === 'local' ? t('users.localProviderLabel') : user.ssoProvider;

                return (
                  <tr key={user.uid} className="hover:bg-slate-50/70 transition-colors">
                    <td className="py-3.5 px-4 align-middle">
                      <div className="font-medium text-slate-900">
                        {user.displayName}{' '}
                        {isSelf && <span className="text-xs text-slate-500">{t('users.youSuffix')}</span>}
                      </div>
                      <div className="text-xs text-slate-500">
                        {user.email}
                        <span aria-hidden="true"> · </span>
                        {authLabel}
                      </div>
                    </td>

                    <td className="py-3.5 px-4 align-middle">
                      <select
                        value={user.role}
                        disabled={isBusy || isSelf}
                        onChange={(e) => handleRoleChange(user, e.target.value as UserRole)}
                        aria-label={t('users.groupAria', { name: user.displayName })}
                        className="px-2.5 py-1.5 text-xs font-medium border border-slate-200 rounded-lg bg-white disabled:bg-slate-50 disabled:text-slate-500 focus:outline-none focus:border-emerald-700"
                      >
                        <option value="user">{t('users.userGroup')}</option>
                        <option value="admin">{t('users.adminGroup')}</option>
                      </select>
                    </td>

                    <td className="py-3.5 px-4 align-middle font-mono text-xs tabular-nums text-slate-900">
                      {user.connectionCount} / {user.maxConnections}
                    </td>

                    <td className="py-3.5 px-4 align-middle">
                      {isEditingLimit ? (
                        <div className="inline-flex items-center gap-1.5">
                          <input
                            type="number"
                            min={0}
                            max={100}
                            value={draftLimit}
                            onChange={(e) => setDraftLimit(Number(e.target.value))}
                            className="w-16 px-2 py-1 text-xs font-mono tabular-nums border border-slate-300 rounded focus:outline-none focus:border-emerald-700"
                          />
                          <button
                            type="button"
                            disabled={isBusy}
                            onClick={() => handleSaveLimit(user)}
                            aria-label={t('users.saveLimitAria')}
                            className="p-1 text-emerald-700 hover:bg-emerald-50 rounded cursor-pointer"
                          >
                            <Check className="w-4 h-4" />
                          </button>
                          <button
                            type="button"
                            onClick={() => setEditingLimitUid(null)}
                            aria-label={t('users.cancelLimitAria')}
                            className="p-1 text-slate-500 hover:bg-slate-100 rounded cursor-pointer"
                          >
                            <X className="w-4 h-4" />
                          </button>
                        </div>
                      ) : (
                        <div className="inline-flex items-center gap-2">
                          <span className="font-mono text-xs tabular-nums font-semibold text-slate-900">
                            {user.maxConnections}
                          </span>
                          <button
                            type="button"
                            onClick={() => {
                              setEditingLimitUid(user.uid);
                              setDraftLimit(user.maxConnections);
                            }}
                            className="text-xs font-medium text-emerald-700 hover:text-emerald-800 cursor-pointer"
                          >
                            {t('users.editLimit')}
                          </button>
                        </div>
                      )}
                    </td>

                    <td className="py-3.5 px-4 align-middle text-xs text-slate-500 tabular-nums">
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
                            placeholder={t('users.newPwPlaceholder', { min: minPasswordLength })}
                            className="w-36 px-2 py-1 text-xs border border-slate-300 rounded focus:outline-none focus:border-emerald-700"
                          />
                          <button
                            type="button"
                            disabled={isBusy}
                            onClick={() => handleSaveResetPassword(user)}
                            aria-label={t('users.savePwAria')}
                            className="p-1 text-emerald-700 hover:bg-emerald-50 rounded cursor-pointer"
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
                            className="p-1 text-slate-500 hover:bg-slate-100 rounded cursor-pointer"
                          >
                            <X className="w-4 h-4" />
                          </button>
                        </div>
                      ) : isConfirmDelete ? (
                        <div className="inline-flex items-center gap-2">
                          <span className="text-xs text-red-700 font-medium">{t('users.removeConfirm')}</span>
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
                            className="px-2 py-1 text-xs font-medium text-slate-700 bg-slate-100 rounded hover:bg-slate-200 cursor-pointer"
                          >
                            {t('users.no')}
                          </button>
                        </div>
                      ) : (
                        <div className="inline-flex items-center gap-2">
                          {user.ssoProvider === 'local' && (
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
                              className="p-1.5 text-slate-400 hover:text-slate-800 hover:bg-slate-100 rounded-lg transition-colors cursor-pointer"
                            >
                              <KeyRound className="w-4 h-4" />
                            </button>
                          )}
                          <button
                            type="button"
                            disabled={isBusy || isSelf}
                            onClick={() => handleStatusToggle(user)}
                            className={`px-3 py-1.5 text-xs font-medium rounded-lg border transition-colors cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed ${
                              user.status === 'active'
                                ? 'text-emerald-800 border-emerald-200 bg-emerald-50 hover:bg-emerald-100'
                                : 'text-red-800 border-red-200 bg-red-50 hover:bg-red-100'
                            }`}
                          >
                            {user.status === 'active' ? t('users.statusActive') : t('users.statusSuspended')}
                          </button>
                          {!isSelf && (
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => setConfirmDeleteUid(user.uid)}
                              title={t('users.deleteUserTitle')}
                              aria-label={t('users.deleteUserTitle')}
                              className="p-1.5 text-slate-400 hover:text-red-700 hover:bg-red-50 rounded-lg transition-colors cursor-pointer"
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
    </div>
  );
};
