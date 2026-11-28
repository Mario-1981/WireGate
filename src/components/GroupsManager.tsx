import React, { useMemo, useState } from 'react';
import {
  Check,
  Globe,
  Lock,
  Network,
  Pencil,
  Plus,
  ShieldCheck,
  Trash2,
  Users,
  X,
} from 'lucide-react';
import { useI18n } from '../lib/i18n';
import { parseIpv4CidrRange } from '../lib/wireguard';
import {
  ALL_PERMISSIONS,
  type InternetGatewaySummary,
  type PermissionKey,
  type ServerSettings,
  type UserGroup,
  type UserProfile,
} from '../types/wireguard';

interface GroupsManagerProps {
  groups: UserGroup[];
  gateways?: InternetGatewaySummary[];
  currentUser: UserProfile;
  server: ServerSettings;
  defaultLimit: number;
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

const PERMISSION_CATEGORIES: Array<{
  id: string;
  labelKey: string;
  permissions: PermissionKey[];
}> = [
  {
    id: 'own',
    labelKey: 'permissions.catOwn',
    permissions: ['clients.manage_own', 'subnets.request_own', 'gateways.select_own', 'api.use'],
  },
  {
    id: 'clients',
    labelKey: 'permissions.catClients',
    permissions: ['clients.manage_all', 'status.view', 'firewall.manage'],
  },
  {
    id: 'server',
    labelKey: 'permissions.catServer',
    permissions: ['server.manage', 'server.control'],
  },
  {
    id: 'admin',
    labelKey: 'permissions.catAdmin',
    permissions: ['users.manage', 'groups.manage', 'settings.manage'],
  },
];

export const GroupsManager: React.FC<GroupsManagerProps> = ({
  groups,
  gateways = [],
  currentUser,
  server,
  defaultLimit,
  onCreateGroup,
  onUpdateGroup,
  onDeleteGroup,
}) => {
  const { t } = useI18n();
  const isActorAdmin = currentUser.groupId === 'admin' || currentUser.role === 'admin';
  const actorPermSet = useMemo(
    () => new Set<PermissionKey>(currentUser.permissions || []),
    [currentUser.permissions]
  );
  const actorCanManageAll = isActorAdmin || actorPermSet.has('clients.manage_all');
  const actorCanAssignAllGateways =
    isActorAdmin ||
    actorPermSet.has('clients.manage_all') ||
    actorPermSet.has('firewall.manage') ||
    actorPermSet.has('server.manage');
  const actorAllowedGwSet = useMemo(
    () => new Set(currentUser.allowedInternetGatewayIds || []),
    [currentUser.allowedInternetGatewayIds]
  );
  const actorMaxConnections = isActorAdmin ? null : currentUser.maxConnections;

  const parsedPool = parseIpv4CidrRange(server.ipv4DelegationPrefix || '10.100.0.0/16');
  const poolMinIpv4Prefix = Math.max(16, parsedPool?.prefix ?? 16);
  const globalIpv4MaxPrefix = server.ipv4DelegationMaxSizePrefix || 24;
  const globalIpv6MaxPrefix = server.ipv6DelegationMaxSizePrefix || 64;

  const actorMinIpv4Prefix = actorCanManageAll
    ? poolMinIpv4Prefix
    : Math.max(
        poolMinIpv4Prefix,
        Math.min(30, currentUser.maxIpv4SubnetPrefix ?? globalIpv4MaxPrefix)
      );
  const actorMinIpv6Prefix = actorCanManageAll
    ? 56
    : Math.max(56, Math.min(64, currentUser.maxIpv6SubnetPrefix ?? globalIpv6MaxPrefix));

  const ipv4PrefixOptions = useMemo(() => {
    const opts: number[] = [];
    for (let p = poolMinIpv4Prefix; p <= 30; p++) {
      if (actorCanManageAll || p >= actorMinIpv4Prefix) {
        opts.push(p);
      }
    }
    return opts;
  }, [actorCanManageAll, actorMinIpv4Prefix, poolMinIpv4Prefix]);

  const ipv6PrefixOptions = useMemo(() => {
    const opts: number[] = [];
    for (let p = 56; p <= 64; p++) {
      if (actorCanManageAll || p >= actorMinIpv6Prefix) {
        opts.push(p);
      }
    }
    return opts;
  }, [actorCanManageAll, actorMinIpv6Prefix]);

  const initialNewLimit =
    actorMaxConnections !== null ? Math.min(defaultLimit, actorMaxConnections) : defaultLimit;

  // Create form state
  const [newName, setNewName] = useState('');
  const [newDescription, setNewDescription] = useState('');
  const [newPermissions, setNewPermissions] = useState<PermissionKey[]>(['clients.manage_own']);
  const [newUnlimitedClients, setNewUnlimitedClients] = useState(false);
  const [newMaxConnections, setNewMaxConnections] = useState<number>(initialNewLimit);
  const [newMaxV4Prefix, setNewMaxV4Prefix] = useState<string>('');
  const [newMaxV6Prefix, setNewMaxV6Prefix] = useState<string>('');
  const [newGatewayId, setNewGatewayId] = useState<string>('');
  const [newAllowedGatewayIds, setNewAllowedGatewayIds] = useState<string[]>([]);
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState<string | null>(null);
  const [createNotice, setCreateNotice] = useState<string | null>(null);

  // Edit / delete state
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editName, setEditName] = useState('');
  const [editDescription, setEditDescription] = useState('');
  const [editPermissions, setEditPermissions] = useState<PermissionKey[]>([]);
  const [editUnlimitedClients, setEditUnlimitedClients] = useState(false);
  const [editMaxConnections, setEditMaxConnections] = useState<number>(defaultLimit);
  const [editMaxV4Prefix, setEditMaxV4Prefix] = useState<string>('');
  const [editMaxV6Prefix, setEditMaxV6Prefix] = useState<string>('');
  const [editGatewayId, setEditGatewayId] = useState<string>('');
  const [editAllowedGatewayIds, setEditAllowedGatewayIds] = useState<string[]>([]);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [actionNotice, setActionNotice] = useState<string | null>(null);

  const gatewayMap = useMemo(
    () => new Map(gateways.map((g) => [g.id, g])),
    [gateways]
  );

  const canGrantPermission = (perm: PermissionKey): boolean =>
    isActorAdmin || actorPermSet.has(perm);

  const canGrantGateway = (gwId: string): boolean =>
    actorCanAssignAllGateways || actorAllowedGwSet.has(gwId);

  const canModifyGroup = (group: UserGroup): boolean => {
    if (group.isReadOnly || group.id === 'admin') return false;
    if (isActorAdmin) return true;
    if (group.permissions.some((p) => !actorPermSet.has(p))) return false;
    if (
      !actorCanAssignAllGateways &&
      (group.allowedInternetGatewayIds || []).some((gwId) => !actorAllowedGwSet.has(gwId))
    ) {
      return false;
    }
    if (
      actorMaxConnections !== null &&
      (group.maxConnections === null || group.maxConnections > actorMaxConnections)
    ) {
      return false;
    }
    return true;
  };

  const orderedGroups = useMemo(() => {
    const rank = (g: UserGroup) => (g.id === 'admin' ? 0 : g.id === 'user' ? 1 : 2);
    return [...groups].sort((a, b) => {
      const diff = rank(a) - rank(b);
      if (diff !== 0) return diff;
      return a.name.localeCompare(b.name);
    });
  }, [groups]);

  const toggleInList = (
    list: PermissionKey[],
    perm: PermissionKey
  ): PermissionKey[] =>
    list.includes(perm) ? list.filter((p) => p !== perm) : [...list, perm];

  const handleCreateSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setCreateError(null);
    setCreateNotice(null);

    const trimmed = newName.trim();
    if (trimmed.length < 2) {
      setCreateError(t('groups.errNameShort'));
      return;
    }

    const hasOwnSubnets =
      newPermissions.includes('subnets.request_own') &&
      !newPermissions.includes('clients.manage_all');

    setCreating(true);
    try {
      await onCreateGroup({
        name: trimmed,
        description: newDescription.trim(),
        permissions: newPermissions,
        maxConnections: newUnlimitedClients ? null : newMaxConnections,
        maxIpv4SubnetPrefix: hasOwnSubnets && newMaxV4Prefix ? Number(newMaxV4Prefix) : null,
        maxIpv6SubnetPrefix: hasOwnSubnets && newMaxV6Prefix ? Number(newMaxV6Prefix) : null,
        internetGatewayId: newGatewayId || null,
        allowedInternetGatewayIds: newPermissions.includes('gateways.select_own')
          ? newAllowedGatewayIds
          : [],
      });
      setCreateNotice(t('groups.noticeCreated', { name: trimmed }));
      setNewName('');
      setNewDescription('');
      setNewPermissions(['clients.manage_own']);
      setNewUnlimitedClients(false);
      setNewMaxConnections(initialNewLimit);
      setNewMaxV4Prefix('');
      setNewMaxV6Prefix('');
      setNewGatewayId('');
      setNewAllowedGatewayIds([]);
    } catch (err) {
      setCreateError(err instanceof Error ? err.message : t('groups.errCreate'));
    } finally {
      setCreating(false);
    }
  };

  const startEdit = (group: UserGroup) => {
    setEditingId(group.id);
    setEditName(group.name);
    setEditDescription(group.description);
    setEditPermissions([...group.permissions]);
    setEditUnlimitedClients(group.maxConnections === null);
    setEditMaxConnections(group.maxConnections ?? defaultLimit);
    setEditMaxV4Prefix(
      group.maxIpv4SubnetPrefix !== null && group.maxIpv4SubnetPrefix !== undefined
        ? String(group.maxIpv4SubnetPrefix)
        : ''
    );
    setEditMaxV6Prefix(
      group.maxIpv6SubnetPrefix !== null && group.maxIpv6SubnetPrefix !== undefined
        ? String(group.maxIpv6SubnetPrefix)
        : ''
    );
    setEditGatewayId(group.internetGatewayId || '');
    setEditAllowedGatewayIds([...(group.allowedInternetGatewayIds || [])]);
    setConfirmDeleteId(null);
    setActionError(null);
    setActionNotice(null);
  };

  const handleSaveEdit = async (group: UserGroup) => {
    setActionError(null);
    setActionNotice(null);
    const trimmed = editName.trim();
    if (!group.isSystem && trimmed.length < 2) {
      setActionError(t('groups.errNameShort'));
      return;
    }

    const hasOwnSubnets =
      editPermissions.includes('subnets.request_own') &&
      !editPermissions.includes('clients.manage_all');

    setBusyId(group.id);
    try {
      await onUpdateGroup(group.id, {
        name: group.isSystem ? undefined : trimmed,
        description: editDescription.trim(),
        permissions: editPermissions,
        maxConnections: editUnlimitedClients ? null : editMaxConnections,
        maxIpv4SubnetPrefix: hasOwnSubnets && editMaxV4Prefix ? Number(editMaxV4Prefix) : null,
        maxIpv6SubnetPrefix: hasOwnSubnets && editMaxV6Prefix ? Number(editMaxV6Prefix) : null,
        internetGatewayId: editGatewayId || null,
        allowedInternetGatewayIds: editPermissions.includes('gateways.select_own')
          ? editAllowedGatewayIds
          : [],
      });
      setEditingId(null);
      setActionNotice(
        t('groups.noticeUpdated', { name: group.isSystem ? group.name : trimmed })
      );
    } catch (err) {
      setActionError(err instanceof Error ? err.message : t('groups.errUpdate'));
    } finally {
      setBusyId(null);
    }
  };

  const handleDelete = async (group: UserGroup) => {
    setActionError(null);
    setActionNotice(null);
    setBusyId(group.id);
    try {
      await onDeleteGroup(group.id);
      setConfirmDeleteId(null);
      setActionNotice(t('groups.noticeDeleted', { name: group.name }));
    } catch (err) {
      setActionError(err instanceof Error ? err.message : t('groups.errDelete'));
    } finally {
      setBusyId(null);
    }
  };

  const selectablePerms = ALL_PERMISSIONS.filter((p) => canGrantPermission(p));

  const renderQuotaControls = (opts: {
    prefixId: string;
    selectedPerms: PermissionKey[];
    unlimited: boolean;
    onUnlimitedChange: (v: boolean) => void;
    maxClients: number;
    onMaxClientsChange: (v: number) => void;
    maxV4: string;
    onMaxV4Change: (v: string) => void;
    maxV6: string;
    onMaxV6Change: (v: string) => void;
    gatewayId: string;
    onGatewayIdChange: (v: string) => void;
    allowedGatewayIds: string[];
    onAllowedGatewayIdsChange: (next: string[]) => void;
  }) => {
    const hasManageAll = opts.selectedPerms.includes('clients.manage_all');
    const hasOwnSubnets = opts.selectedPerms.includes('subnets.request_own');
    const hasSelectOwnGateways = opts.selectedPerms.includes('gateways.select_own');
    const canSetUnlimited = isActorAdmin || actorMaxConnections === null;
    const maxAllowedClientsInput = actorMaxConnections !== null ? actorMaxConnections : 100;
    const grantableGatewayIds = gateways
      .filter((gw) => canGrantGateway(gw.id))
      .map((gw) => gw.id);

    return (
      <div className="border border-slate-200 dark:border-slate-800 rounded-lg p-4 bg-slate-50/50 dark:bg-slate-800/40 space-y-4">
        <div className="flex items-center gap-2 text-xs font-semibold text-slate-800 dark:text-slate-200">
          <Network className="w-4 h-4 text-emerald-700 dark:text-emerald-400 shrink-0" />
          <span>{t('groups.quotasHeading')}</span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-12 gap-4 items-end">
          {/* VPN Client Limit */}
          <div className="md:col-span-5 space-y-1.5">
            <label
              htmlFor={`${opts.prefixId}-max-clients`}
              className="block text-xs font-medium text-slate-700 dark:text-slate-300"
            >
              {t('groups.clientLimitLabel')}
            </label>
            <div className="flex flex-wrap items-center gap-3">
              <input
                id={`${opts.prefixId}-max-clients`}
                type="number"
                min={0}
                max={maxAllowedClientsInput}
                disabled={opts.unlimited || hasManageAll}
                value={opts.maxClients}
                onChange={(e) => opts.onMaxClientsChange(Number(e.target.value))}
                className="w-24 px-3 py-1.5 text-sm font-mono tabular-nums border border-slate-300 dark:border-slate-700 rounded-lg bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 disabled:bg-slate-100 dark:disabled:bg-slate-800/70 disabled:text-slate-400 dark:disabled:text-slate-500 focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
              />
              <label
                className={`inline-flex items-center gap-1.5 text-xs text-slate-700 dark:text-slate-300 select-none ${
                  !canSetUnlimited || hasManageAll
                    ? 'opacity-60 cursor-default'
                    : 'cursor-pointer'
                }`}
              >
                <input
                  type="checkbox"
                  checked={hasManageAll ? true : opts.unlimited}
                  disabled={!canSetUnlimited || hasManageAll}
                  onChange={(e) => opts.onUnlimitedChange(e.target.checked)}
                  className="w-4 h-4 rounded border-slate-300 dark:border-slate-600 text-emerald-700 dark:text-emerald-500 focus:ring-emerald-600"
                />
                <span>{t('groups.unlimitedClients')}</span>
              </label>
            </div>
            <p className="text-[11px] text-slate-500 dark:text-slate-400">
              {hasManageAll
                ? t('groups.clientLimitManageAllHint')
                : t('groups.clientLimitHint')}
            </p>
          </div>

          {/* IPv4 / IPv6 Subnet Sizes */}
          <div className="md:col-span-7 space-y-1.5">
            <div className="text-xs font-medium text-slate-700 dark:text-slate-300">
              {t('groups.subnetSizesLabel')}
            </div>

            {hasManageAll ? (
              <div className="px-3 py-2 text-xs text-slate-600 dark:text-slate-400 bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg">
                {t('groups.subnetManageAllHint')}
              </div>
            ) : !hasOwnSubnets ? (
              <div className="px-3 py-2 text-xs text-slate-500 dark:text-slate-400 bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg">
                {t('groups.subnetDisabledHint')}
              </div>
            ) : (
              <div className="flex flex-wrap items-center gap-3">
                <label className="inline-flex items-center gap-1.5 text-xs text-slate-700 dark:text-slate-300">
                  <span className="font-medium">{t('users.maxIpv4Short')}</span>
                  <select
                    aria-label={t('users.maxIpv4Short')}
                    value={opts.maxV4}
                    onChange={(e) => opts.onMaxV4Change(e.target.value)}
                    className="px-2.5 py-1.5 text-xs font-mono bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                  >
                    {(actorCanManageAll || globalIpv4MaxPrefix >= actorMinIpv4Prefix) && (
                      <option value="">
                        {t('users.globalSubnetOption', { prefix: globalIpv4MaxPrefix })}
                      </option>
                    )}
                    {ipv4PrefixOptions.map((p) => (
                      <option key={p} value={p}>
                        /{p}
                      </option>
                    ))}
                  </select>
                </label>

                {server.ipv6Enabled && (
                  <label className="inline-flex items-center gap-1.5 text-xs text-slate-700 dark:text-slate-300">
                    <span className="font-medium">{t('users.maxIpv6Short')}</span>
                    <select
                      aria-label={t('users.maxIpv6Short')}
                      value={opts.maxV6}
                      onChange={(e) => opts.onMaxV6Change(e.target.value)}
                      className="px-2.5 py-1.5 text-xs font-mono bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                    >
                      {(actorCanManageAll || globalIpv6MaxPrefix >= actorMinIpv6Prefix) && (
                        <option value="">
                          {t('users.globalSubnetOption', { prefix: globalIpv6MaxPrefix })}
                        </option>
                      )}
                      {ipv6PrefixOptions.map((p) => (
                        <option key={p} value={p}>
                          /{p}
                        </option>
                      ))}
                    </select>
                  </label>
                )}
              </div>
            )}
          </div>
        </div>

        {gateways.length > 0 && (
          <div className="pt-3 border-t border-slate-200 dark:border-slate-700/70 grid grid-cols-1 md:grid-cols-12 gap-3 items-center">
            <div className="md:col-span-5">
              <label
                htmlFor={`${opts.prefixId}-gateway`}
                className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-700 dark:text-slate-300"
              >
                <Globe className="w-3.5 h-3.5 text-emerald-700 dark:text-emerald-400" />
                <span>{t('groups.gatewayLabel')}</span>
              </label>
              <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                {t('groups.gatewayHint')}
              </p>
            </div>
            <div className="md:col-span-7">
              <select
                id={`${opts.prefixId}-gateway`}
                value={opts.gatewayId}
                onChange={(e) => opts.onGatewayIdChange(e.target.value)}
                className="w-full px-3 py-1.5 text-xs bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
              >
                <option value="">{t('groups.gatewayDefaultServer')}</option>
                {gateways.map((gw) => (
                  <option key={gw.id} value={gw.id}>
                    {gw.name} ({gw.interfaceName})
                    {!gw.enabled ? ` — ${t('gateways.statusDisabled')}` : ''}
                  </option>
                ))}
              </select>
            </div>
          </div>
        )}

        {/* Allowed Internet Gateways for Member Self-Selection */}
        <div className="pt-3 border-t border-slate-200 dark:border-slate-700/70 space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-700 dark:text-slate-300">
                <Globe className="w-3.5 h-3.5 text-emerald-700 dark:text-emerald-400" />
                <span>{t('groups.allowedGatewaysLabel')}</span>
              </div>
              <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                {t('groups.allowedGatewaysHint')}
              </p>
            </div>

            {hasSelectOwnGateways && gateways.length > 0 && (
              <div className="inline-flex items-center gap-2 shrink-0">
                <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
                  {t('groups.allowedGatewaysCount', { count: opts.allowedGatewayIds.length })}
                </span>
                <button
                  type="button"
                  onClick={() => opts.onAllowedGatewayIdsChange([...grantableGatewayIds])}
                  className="px-2 py-1 text-[11px] font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md transition-colors cursor-pointer"
                >
                  {t('groups.allowedGatewaysAll')}
                </button>
                <button
                  type="button"
                  onClick={() => opts.onAllowedGatewayIdsChange([])}
                  className="px-2 py-1 text-[11px] font-medium text-slate-600 dark:text-slate-300 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-md transition-colors cursor-pointer"
                >
                  {t('groups.allowedGatewaysNone')}
                </button>
              </div>
            )}
          </div>

          {!hasSelectOwnGateways ? (
            <div className="px-3 py-2 text-xs text-slate-500 dark:text-slate-400 bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg">
              {t('groups.allowedGatewaysDisabledHint')}
            </div>
          ) : gateways.length === 0 ? (
            <div className="px-3 py-2 text-xs text-slate-500 dark:text-slate-400 bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-lg">
              {t('groups.allowedGatewaysNoneConfigured')}
            </div>
          ) : (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              {gateways.map((gw) => {
                const checked = opts.allowedGatewayIds.includes(gw.id);
                const disabled = !canGrantGateway(gw.id);
                return (
                  <label
                    key={gw.id}
                    className={`flex items-start gap-2.5 p-2.5 rounded-lg border text-xs transition-colors ${
                      checked
                        ? 'bg-emerald-50/70 dark:bg-emerald-950/35 border-emerald-300 dark:border-emerald-800/80'
                        : 'bg-white dark:bg-slate-950 border-slate-200 dark:border-slate-800'
                    } ${disabled ? 'opacity-60 cursor-default' : 'cursor-pointer hover:border-emerald-400 dark:hover:border-emerald-700'}`}
                  >
                    <input
                      type="checkbox"
                      checked={checked}
                      disabled={disabled}
                      onChange={() => {
                        if (disabled) return;
                        opts.onAllowedGatewayIdsChange(
                          checked
                            ? opts.allowedGatewayIds.filter((id) => id !== gw.id)
                            : [...opts.allowedGatewayIds, gw.id]
                        );
                      }}
                      className="mt-0.5 w-4 h-4 rounded border-slate-300 dark:border-slate-600 text-emerald-700 dark:text-emerald-500 focus:ring-emerald-600"
                    />
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-1.5 flex-wrap">
                        <span className="font-medium text-slate-900 dark:text-slate-100 truncate">
                          {gw.name}
                        </span>
                        <span className="font-mono text-[10px] text-slate-500 dark:text-slate-400">
                          {gw.interfaceName}
                        </span>
                        {!gw.enabled && (
                          <span className="text-[10px] font-medium text-amber-700 dark:text-amber-400">
                            ({t('gateways.statusDisabled')})
                          </span>
                        )}
                      </div>
                      {gw.description && (
                        <div className="text-[11px] text-slate-500 dark:text-slate-400 truncate mt-0.5">
                          {gw.description}
                        </div>
                      )}
                    </div>
                  </label>
                );
              })}
            </div>
          )}
        </div>
      </div>
    );
  };

  const renderPermissionMatrix = (
    selected: PermissionKey[],
    onToggle: (perm: PermissionKey) => void,
    readOnly: boolean
  ) => (
    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
      {PERMISSION_CATEGORIES.map((category) => (
        <div
          key={category.id}
          className="border border-slate-200 dark:border-slate-800 rounded-lg p-3.5 bg-slate-50/50 dark:bg-slate-800/40 space-y-2.5"
        >
          <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
            {t(category.labelKey)}
          </div>
          <div className="space-y-2">
            {category.permissions.map((perm) => {
              const checked = selected.includes(perm);
              const disabled = readOnly || !canGrantPermission(perm);
              return (
                <label
                  key={perm}
                  className={`flex items-start gap-2.5 text-xs ${
                    disabled ? 'cursor-default opacity-80' : 'cursor-pointer'
                  }`}
                >
                  <input
                    type="checkbox"
                    checked={checked}
                    disabled={disabled}
                    onChange={() => {
                      if (!disabled) onToggle(perm);
                    }}
                    className="mt-0.5 w-4 h-4 rounded border-slate-300 dark:border-slate-600 text-emerald-700 dark:text-emerald-500 focus:ring-emerald-600 disabled:opacity-65"
                  />
                  <div className="min-w-0">
                    <div className="font-medium text-slate-900 dark:text-slate-100">
                      {t(`permissions.${perm}.label`)}
                    </div>
                    <div className="text-[11px] text-slate-500 dark:text-slate-400 leading-snug">
                      {t(`permissions.${perm}.desc`)}
                    </div>
                  </div>
                </label>
              );
            })}
          </div>
        </div>
      ))}
    </div>
  );

  const formatGroupQuotaSummary = (group: UserGroup) => {
    const isUnlimited =
      group.id === 'admin' ||
      group.maxConnections === null ||
      group.permissions.includes('clients.manage_all');
    const clientLimitText =
      isUnlimited || group.maxConnections === null
        ? t('groups.quotaClientsUnlimited')
        : t('groups.quotaClientsMax', { limit: group.maxConnections });

    let subnetText = t('groups.quotaSubnetsOff');
    if (group.id === 'admin' || group.permissions.includes('clients.manage_all')) {
      subnetText = t('groups.quotaSubnetsUnlimited');
    } else if (group.permissions.includes('subnets.request_own')) {
      const v4 = group.maxIpv4SubnetPrefix ?? globalIpv4MaxPrefix;
      const v6 = group.maxIpv6SubnetPrefix ?? globalIpv6MaxPrefix;
      subnetText = server.ipv6Enabled
        ? t('groups.quotaSubnetsV4V6', { v4, v6 })
        : t('groups.quotaSubnetsV4', { v4 });
    }

    const apiAllowed = group.id === 'admin' || group.permissions.includes('api.use');
    const apiText = apiAllowed ? t('groups.quotaApiYes') : t('groups.quotaApiNo');

    return { clientLimitText, subnetText, apiAllowed, apiText };
  };

  return (
    <div className="space-y-6">
      {/* Create Custom Group Card */}
      <form
        onSubmit={handleCreateSubmit}
        className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5"
      >
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-4 border-b border-slate-200 dark:border-slate-800">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
              {t('groups.createTitle')}
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">{t('groups.createDesc')}</p>
          </div>
          <div className="inline-flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setNewPermissions([...selectablePerms])}
              className="px-2.5 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 rounded-lg transition-colors cursor-pointer"
            >
              {t('groups.selectAll')}
            </button>
            <button
              type="button"
              onClick={() => setNewPermissions([])}
              className="px-2.5 py-1.5 text-xs font-medium text-slate-600 dark:text-slate-300 bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-700 rounded-lg transition-colors cursor-pointer"
            >
              {t('groups.clearAll')}
            </button>
          </div>
        </div>

        {createError && (
          <div className="bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900/70 rounded-lg p-3 text-sm text-red-800 dark:text-red-200">
            {createError}
          </div>
        )}
        {createNotice && (
          <div className="bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-800/70 rounded-lg p-3 text-sm text-emerald-900 dark:text-emerald-200">
            {createNotice}
          </div>
        )}

        <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
          <div className="md:col-span-4">
            <label
              htmlFor="new-group-name"
              className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1"
            >
              {t('groups.nameLabel')}
            </label>
            <input
              id="new-group-name"
              type="text"
              required
              minLength={2}
              maxLength={60}
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
              placeholder={t('groups.namePlaceholder')}
              className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
            />
          </div>
          <div className="md:col-span-8">
            <label
              htmlFor="new-group-desc"
              className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1"
            >
              {t('groups.descLabel')}
            </label>
            <input
              id="new-group-desc"
              type="text"
              maxLength={240}
              value={newDescription}
              onChange={(e) => setNewDescription(e.target.value)}
              placeholder={t('groups.descPlaceholder')}
              className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
            />
          </div>
        </div>

        <div className="space-y-2">
          <div className="flex items-center justify-between text-xs font-medium text-slate-700 dark:text-slate-300">
            <span>{t('groups.permissionsHeading')}</span>
            <span className="font-mono text-slate-500 dark:text-slate-400 tabular-nums">
              {newPermissions.length} / {ALL_PERMISSIONS.length}
            </span>
          </div>
          {renderPermissionMatrix(
            newPermissions,
            (perm) => setNewPermissions((prev) => toggleInList(prev, perm)),
            false
          )}
        </div>

        {renderQuotaControls({
          prefixId: 'new-group',
          selectedPerms: newPermissions,
          unlimited: newUnlimitedClients,
          onUnlimitedChange: setNewUnlimitedClients,
          maxClients: newMaxConnections,
          onMaxClientsChange: setNewMaxConnections,
          maxV4: newMaxV4Prefix,
          onMaxV4Change: setNewMaxV4Prefix,
          maxV6: newMaxV6Prefix,
          onMaxV6Change: setNewMaxV6Prefix,
          gatewayId: newGatewayId,
          onGatewayIdChange: setNewGatewayId,
          allowedGatewayIds: newAllowedGatewayIds,
          onAllowedGatewayIdsChange: setNewAllowedGatewayIds,
        })}

        <div className="flex justify-end">
          <button
            type="submit"
            disabled={creating}
            className="inline-flex items-center gap-2 px-4 py-2 text-sm font-semibold text-white bg-slate-900 dark:bg-slate-100 dark:text-slate-900 rounded-lg hover:bg-slate-800 dark:hover:bg-white disabled:opacity-50 transition-colors cursor-pointer"
          >
            <Plus className="w-4 h-4" />
            <span>{creating ? t('groups.creating') : t('groups.createButton')}</span>
          </button>
        </div>
      </form>

      {/* Existing Groups List */}
      <div className="space-y-4">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
              {t('groups.listTitle', { count: groups.length })}
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">{t('groups.listDesc')}</p>
          </div>
        </div>

        {actionError && (
          <div className="bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900/70 rounded-xl p-3.5 text-sm text-red-800 dark:text-red-200">
            {actionError}
          </div>
        )}
        {actionNotice && (
          <div className="bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-800/70 rounded-xl p-3.5 text-sm text-emerald-900 dark:text-emerald-200">
            {actionNotice}
          </div>
        )}

        <div className="space-y-4">
          {orderedGroups.map((group) => {
            const isEditing = editingId === group.id;
            const isConfirmDelete = confirmDeleteId === group.id;
            const isBusy = busyId === group.id;
            const isLockedAdmin = group.isReadOnly || group.id === 'admin';
            const editable = canModifyGroup(group);
            const quotaSummary = formatGroupQuotaSummary(group);

            return (
              <div
                key={group.id}
                className={`bg-white dark:bg-slate-900 border rounded-xl p-5 space-y-4 ${
                  isLockedAdmin ? 'border-slate-300 dark:border-slate-700' : 'border-slate-200 dark:border-slate-800'
                }`}
              >
                <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
                  <div className="space-y-1.5 min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      {isLockedAdmin ? (
                        <Lock className="w-4 h-4 text-slate-700 dark:text-slate-300 shrink-0" />
                      ) : (
                        <ShieldCheck className="w-4 h-4 text-emerald-700 dark:text-emerald-400 shrink-0" />
                      )}
                      <h3 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                        {group.name}
                      </h3>

                      {isLockedAdmin && (
                        <span className="inline-flex items-center gap-1 px-2 py-0.5 text-[11px] font-semibold bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 rounded-md">
                          {t('groups.badgeReadOnly')}
                        </span>
                      )}
                      {!isLockedAdmin && group.isSystem && (
                        <span className="inline-flex items-center px-2 py-0.5 text-[11px] font-medium bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300 border border-slate-200 dark:border-slate-700 rounded-md">
                          {t('groups.badgeDefault')}
                        </span>
                      )}
                      {!group.isSystem && (
                        <span className="inline-flex items-center px-2 py-0.5 text-[11px] font-medium bg-emerald-50 dark:bg-emerald-950/50 text-emerald-800 dark:text-emerald-300 border border-emerald-200 dark:border-emerald-800/70 rounded-md">
                          {t('groups.badgeCustom')}
                        </span>
                      )}

                      <span className="inline-flex items-center gap-1 text-xs text-slate-500 dark:text-slate-400">
                        <Users className="w-3.5 h-3.5" />
                        <span>{t('groups.memberCount', { count: group.memberCount })}</span>
                      </span>
                    </div>

                    {group.description && !isEditing && (
                      <p className="text-xs text-slate-600 dark:text-slate-400">{group.description}</p>
                    )}

                    {!isEditing && (
                      <div className="flex flex-wrap items-center gap-2 pt-0.5 text-xs">
                        <span className="inline-flex items-center px-2 py-0.5 font-mono text-[11px] font-medium bg-slate-100 dark:bg-slate-800 text-slate-800 dark:text-slate-200 border border-slate-200 dark:border-slate-700 rounded-md">
                          {quotaSummary.clientLimitText}
                        </span>
                        <span className="inline-flex items-center px-2 py-0.5 font-mono text-[11px] font-medium bg-slate-100 dark:bg-slate-800 text-slate-800 dark:text-slate-200 border border-slate-200 dark:border-slate-700 rounded-md">
                          {quotaSummary.subnetText}
                        </span>
                        <span
                          className={`inline-flex items-center px-2 py-0.5 font-mono text-[11px] font-medium border rounded-md ${
                            quotaSummary.apiAllowed
                              ? 'bg-emerald-50 dark:bg-emerald-950/50 text-emerald-800 dark:text-emerald-300 border-emerald-200 dark:border-emerald-800/70'
                              : 'bg-slate-100 dark:bg-slate-800 text-slate-500 dark:text-slate-400 border-slate-200 dark:border-slate-700'
                          }`}
                        >
                          {quotaSummary.apiText}
                        </span>
                        {group.internetGatewayId && gatewayMap.get(group.internetGatewayId) && (
                          <span className="inline-flex items-center gap-1 px-2 py-0.5 text-[11px] font-medium bg-sky-50 dark:bg-sky-950/50 text-sky-800 dark:text-sky-300 border border-sky-200 dark:border-sky-800/70 rounded-md">
                            <Globe className="w-3 h-3 shrink-0" />
                            <span>
                              {t('groups.gatewayBadge', {
                                name: gatewayMap.get(group.internetGatewayId)!.name,
                              })}
                            </span>
                          </span>
                        )}
                        {group.id === 'admin' && gateways.length > 0 ? (
                          <span className="inline-flex items-center gap-1 px-2 py-0.5 text-[11px] font-medium bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300 border border-slate-200 dark:border-slate-700 rounded-md">
                            <Globe className="w-3 h-3 shrink-0" />
                            <span>{t('groups.allowedGatewaysBadgeAll')}</span>
                          </span>
                        ) : group.permissions.includes('gateways.select_own') ? (() => {
                          const resolvedNames = (group.allowedInternetGatewayIds || [])
                            .map((id) => gatewayMap.get(id)?.name)
                            .filter((n): n is string => Boolean(n));
                          const badgeText =
                            resolvedNames.length === 0
                              ? t('groups.allowedGatewaysBadgeZero')
                              : resolvedNames.length === 1
                                ? t('groups.allowedGatewaysBadgeSingle', { name: resolvedNames[0] })
                                : t('groups.allowedGatewaysBadgeMulti', { count: resolvedNames.length });
                          return (
                            <span
                              title={resolvedNames.length > 0 ? resolvedNames.join(', ') : undefined}
                              className={`inline-flex items-center gap-1 px-2 py-0.5 text-[11px] font-medium border rounded-md ${
                                resolvedNames.length > 0
                                  ? 'bg-emerald-50 dark:bg-emerald-950/50 text-emerald-800 dark:text-emerald-300 border-emerald-200 dark:border-emerald-800/70'
                                  : 'bg-slate-100 dark:bg-slate-800 text-slate-500 dark:text-slate-400 border-slate-200 dark:border-slate-700'
                              }`}
                            >
                              <Globe className="w-3 h-3 shrink-0" />
                              <span>{badgeText}</span>
                            </span>
                          );
                        })() : null}
                      </div>
                    )}

                    {isLockedAdmin && (
                      <p className="text-xs text-slate-500 dark:text-slate-400">{t('groups.adminLockedHint')}</p>
                    )}
                  </div>

                  {/* Action Buttons */}
                  {!isLockedAdmin && !isEditing && (
                    <div className="flex items-center gap-2 shrink-0">
                      {isConfirmDelete ? (
                        <div className="inline-flex items-center gap-2 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900/70 rounded-lg px-3 py-1.5">
                          <span className="text-xs text-red-800 dark:text-red-200 font-medium">
                            {group.memberCount > 0
                              ? t('groups.confirmDeleteWithMembers', { count: group.memberCount })
                              : t('groups.confirmDeleteEmpty')}
                          </span>
                          <button
                            type="button"
                            disabled={isBusy}
                            onClick={() => handleDelete(group)}
                            className="px-2 py-1 text-xs font-semibold text-white bg-red-600 hover:bg-red-700 rounded cursor-pointer"
                          >
                            {t('groups.yesDelete')}
                          </button>
                          <button
                            type="button"
                            disabled={isBusy}
                            onClick={() => setConfirmDeleteId(null)}
                            className="px-2 py-1 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-700 rounded cursor-pointer"
                          >
                            {t('groups.cancel')}
                          </button>
                        </div>
                      ) : (
                        <>
                          <button
                            type="button"
                            disabled={!editable || isBusy}
                            onClick={() => startEdit(group)}
                            title={
                              editable ? t('groups.editButton') : t('groups.cannotEditHigher')
                            }
                            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-lg hover:bg-slate-50 dark:hover:bg-slate-700 disabled:opacity-45 disabled:cursor-not-allowed transition-colors cursor-pointer"
                          >
                            <Pencil className="w-3.5 h-3.5" />
                            <span>{t('groups.editButton')}</span>
                          </button>
                          {!group.isSystem && (
                            <button
                              type="button"
                              disabled={!editable || isBusy}
                              onClick={() => setConfirmDeleteId(group.id)}
                              title={
                                editable ? t('groups.deleteButton') : t('groups.cannotEditHigher')
                              }
                              aria-label={t('groups.deleteButton')}
                              className="p-1.5 text-slate-400 dark:text-slate-500 hover:text-red-700 dark:hover:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40 rounded-lg disabled:opacity-40 disabled:cursor-not-allowed transition-colors cursor-pointer"
                            >
                              <Trash2 className="w-4 h-4" />
                            </button>
                          )}
                        </>
                      )}
                    </div>
                  )}
                </div>

                {/* Inline Edit Form OR Permission Summary */}
                {isEditing ? (
                  <div className="pt-3 border-t border-slate-200 dark:border-slate-800 space-y-4">
                    <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
                      <div className="md:col-span-4">
                        <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                          {t('groups.nameLabel')}
                        </label>
                        <input
                          type="text"
                          disabled={group.isSystem}
                          minLength={2}
                          maxLength={60}
                          value={editName}
                          onChange={(e) => setEditName(e.target.value)}
                          className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg disabled:bg-slate-50 dark:disabled:bg-slate-800/70 disabled:text-slate-500 dark:disabled:text-slate-400 focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                        />
                      </div>
                      <div className="md:col-span-8">
                        <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                          {t('groups.descLabel')}
                        </label>
                        <input
                          type="text"
                          maxLength={240}
                          value={editDescription}
                          onChange={(e) => setEditDescription(e.target.value)}
                          className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                        />
                      </div>
                    </div>

                    {renderPermissionMatrix(
                      editPermissions,
                      (perm) => setEditPermissions((prev) => toggleInList(prev, perm)),
                      false
                    )}

                    {renderQuotaControls({
                      prefixId: `edit-group-${group.id}`,
                      selectedPerms: editPermissions,
                      unlimited: editUnlimitedClients,
                      onUnlimitedChange: setEditUnlimitedClients,
                      maxClients: editMaxConnections,
                      onMaxClientsChange: setEditMaxConnections,
                      maxV4: editMaxV4Prefix,
                      onMaxV4Change: setEditMaxV4Prefix,
                      maxV6: editMaxV6Prefix,
                      onMaxV6Change: setEditMaxV6Prefix,
                      gatewayId: editGatewayId,
                      onGatewayIdChange: setEditGatewayId,
                      allowedGatewayIds: editAllowedGatewayIds,
                      onAllowedGatewayIdsChange: setEditAllowedGatewayIds,
                    })}

                    <div className="flex items-center justify-end gap-2">
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => setEditingId(null)}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-lg hover:bg-slate-50 dark:hover:bg-slate-700 cursor-pointer"
                      >
                        <X className="w-3.5 h-3.5" />
                        <span>{t('groups.cancel')}</span>
                      </button>
                      <button
                        type="button"
                        disabled={isBusy}
                        onClick={() => handleSaveEdit(group)}
                        className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-semibold text-white bg-emerald-700 dark:bg-emerald-600 rounded-lg hover:bg-emerald-800 dark:hover:bg-emerald-500 disabled:opacity-50 cursor-pointer"
                      >
                        <Check className="w-3.5 h-3.5" />
                        <span>{isBusy ? t('groups.saving') : t('groups.saveChanges')}</span>
                      </button>
                    </div>
                  </div>
                ) : (
                  <div className="pt-3 border-t border-slate-100 dark:border-slate-800/70">
                    {group.permissions.length === 0 ? (
                      <span className="text-xs text-slate-400 dark:text-slate-500 italic">
                        {t('groups.noPermissions')}
                      </span>
                    ) : (
                      <div className="flex flex-wrap gap-1.5">
                        {group.permissions.map((perm) => (
                          <span
                            key={perm}
                            className={`inline-flex items-center px-2 py-0.5 text-[11px] font-medium rounded-md border ${
                              isLockedAdmin
                                ? 'bg-slate-50 dark:bg-slate-800/70 text-slate-700 dark:text-slate-300 border-slate-200 dark:border-slate-700'
                                : 'bg-emerald-50/70 dark:bg-emerald-950/40 text-emerald-900 dark:text-emerald-300 border-emerald-200/80 dark:border-emerald-800/70'
                            }`}
                          >
                            {t(`permissions.${perm}.label`)}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
};
