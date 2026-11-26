import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  ArrowDown,
  ArrowLeftRight,
  ArrowRight,
  ArrowUp,
  Check,
  Copy,
  Download,
  Globe,
  Grid3X3,
  Laptop,
  Network,
  Plus,
  RefreshCw,
  ShieldBan,
  ShieldCheck,
  Terminal,
  Trash2,
  User,
  Users,
} from 'lucide-react';
import { adminApplyFirewall, adminFetchFirewall, adminSaveFirewall } from '../lib/api';
import { triggerFileDownload } from '../lib/wireguard';
import { useI18n } from '../lib/i18n';
import type {
  FirewallAction,
  FirewallConfig,
  FirewallDefaultPolicy,
  FirewallProtocol,
  FirewallRule,
  FirewallSourceType,
  FirewallTargetType,
  KnownRoutedSubnet,
  UserProfile,
  WireGuardClient,
} from '../types/wireguard';

interface FirewallViewProps {
  clients: WireGuardClient[];
  users: UserProfile[];
  interfaceName: string;
}

type ServicePreset = 'all' | 'ssh' | 'web' | 'rdp' | 'smb' | 'ping' | 'custom';

const SERVICE_PRESETS: Record<
  Exclude<ServicePreset, 'custom'>,
  { protocol: FirewallProtocol; ports: string }
> = {
  all: { protocol: 'all', ports: '' },
  ssh: { protocol: 'tcp', ports: '22' },
  web: { protocol: 'tcp', ports: '80,443' },
  rdp: { protocol: 'tcp', ports: '3389' },
  smb: { protocol: 'tcp', ports: '445' },
  ping: { protocol: 'icmp', ports: '' },
};

export const FirewallView: React.FC<FirewallViewProps> = ({
  clients,
  users,
  interfaceName,
}) => {
  const { t } = useI18n();

  const [config, setConfig] = useState<FirewallConfig>({
    defaultPolicy: 'internet-only',
    allowSameUserCommunication: false,
    rules: [],
    updatedBy: 'system',
    updatedAt: '',
  });
  const [script, setScript] = useState('');
  const [runtimeEnabled, setRuntimeEnabled] = useState(false);
  const [knownSubnets, setKnownSubnets] = useState<KnownRoutedSubnet[]>([]);

  const [activeTab, setActiveTab] = useState<'rules' | 'matrix' | 'script'>('rules');
  const [matrixMode, setMatrixMode] = useState<'client' | 'user'>('client');

  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [applying, setApplying] = useState(false);
  const [copiedScript, setCopiedScript] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Visual Click Builder State
  const [sourceType, setSourceType] = useState<FirewallSourceType>('client');
  const [sourceId, setSourceId] = useState('');
  const [targetType, setTargetType] = useState<FirewallTargetType>('client');
  const [targetId, setTargetId] = useState('');
  const [action, setAction] = useState<FirewallAction>('allow');
  const [bidirectional, setBidirectional] = useState(true);
  const [servicePreset, setServicePreset] = useState<ServicePreset>('all');
  const [protocol, setProtocol] = useState<FirewallProtocol>('all');
  const [ports, setPorts] = useState('');
  const [ruleName, setRuleName] = useState('');

  const loadFirewall = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await adminFetchFirewall();
      setConfig(res.firewall);
      setScript(res.script);
      setRuntimeEnabled(res.runtimeEnabled);
      setKnownSubnets(res.knownSubnets || []);
    } catch (err) {
      setError(err instanceof Error ? err.message : t('firewall.errLoad'));
    } finally {
      setLoading(false);
    }
  }, [t]);

  useEffect(() => {
    void loadFirewall();
  }, [loadFirewall]);

  // Keep sensible default selections in builder when lists populate
  useEffect(() => {
    if (sourceType === 'client' && !sourceId && clients.length > 0) {
      setSourceId(clients[0].id);
    } else if (sourceType === 'user' && !sourceId && users.length > 0) {
      setSourceId(users[0].uid);
    }
  }, [clients, sourceId, sourceType, users]);

  useEffect(() => {
    if (targetType === 'client' && !targetId && clients.length > 0) {
      const alt = clients.find((c) => c.id !== sourceId) || clients[0];
      setTargetId(alt.id);
    } else if (targetType === 'user' && !targetId && users.length > 0) {
      const alt = users.find((u) => u.uid !== sourceId) || users[0];
      setTargetId(alt.uid);
    }
  }, [clients, sourceId, targetId, targetType, users]);

  const clientMap = useMemo(() => new Map(clients.map((c) => [c.id, c])), [clients]);
  const userMap = useMemo(() => new Map(users.map((u) => [u.uid, u])), [users]);

  const persistFirewall = useCallback(
    async (
      nextDefaultPolicy: FirewallDefaultPolicy,
      nextSameUser: boolean,
      nextRules: Array<Partial<FirewallRule>>
    ) => {
      setSaving(true);
      setError(null);
      setNotice(null);
      try {
        const res = await adminSaveFirewall({
          defaultPolicy: nextDefaultPolicy,
          allowSameUserCommunication: nextSameUser,
          rules: nextRules,
        });
        setConfig(res.firewall);
        setScript(res.script);
        setRuntimeEnabled(res.runtimeEnabled);
        if (res.runtimeError) {
          setError(res.runtimeError);
        } else if (res.applied) {
          setNotice(t('firewall.noticeSavedApplied'));
        } else if (!res.runtimeEnabled) {
          setNotice(t('firewall.noticeControlPlane'));
        } else {
          setNotice(t('firewall.noticeSaved'));
        }
        return true;
      } catch (err) {
        setError(err instanceof Error ? err.message : t('firewall.errSave'));
        return false;
      } finally {
        setSaving(false);
      }
    },
    [t]
  );

  const handleSelectPolicy = async (policy: FirewallDefaultPolicy) => {
    if (policy === config.defaultPolicy || saving) return;
    await persistFirewall(policy, config.allowSameUserCommunication, config.rules);
  };

  const handleToggleSameUser = async () => {
    if (saving) return;
    await persistFirewall(
      config.defaultPolicy,
      !config.allowSameUserCommunication,
      config.rules
    );
  };

  const handlePresetClick = (preset: ServicePreset) => {
    setServicePreset(preset);
    if (preset !== 'custom') {
      setProtocol(SERVICE_PRESETS[preset].protocol);
      setPorts(SERVICE_PRESETS[preset].ports);
    }
  };

  const handleAddRule = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    if (sourceType !== 'all-vpn' && !sourceId.trim()) {
      setError(t('firewall.errSelectSource'));
      return;
    }
    if (targetType !== 'all-vpn' && targetType !== 'internet' && !targetId.trim()) {
      setError(t('firewall.errSelectTarget'));
      return;
    }
    if (sourceType === targetType && sourceId === targetId && sourceType !== 'all-vpn') {
      setError(t('firewall.errSameSourceTarget'));
      return;
    }

    const newRule: Partial<FirewallRule> = {
      enabled: true,
      name: ruleName.trim(),
      action,
      sourceType,
      sourceId: sourceType === 'all-vpn' ? '' : sourceId.trim(),
      targetType,
      targetId: targetType === 'all-vpn' || targetType === 'internet' ? '' : targetId.trim(),
      bidirectional: targetType === 'internet' ? false : bidirectional,
      protocol,
      ports: protocol === 'tcp' || protocol === 'udp' ? ports.trim() : '',
    };

    const ok = await persistFirewall(
      config.defaultPolicy,
      config.allowSameUserCommunication,
      [...config.rules, newRule]
    );
    if (ok) {
      setRuleName('');
      if (targetType === 'subnet') {
        setTargetId('');
      }
    }
  };

  const handleToggleRule = async (ruleId: string) => {
    const next = config.rules.map((r) =>
      r.id === ruleId ? { ...r, enabled: !r.enabled } : r
    );
    await persistFirewall(config.defaultPolicy, config.allowSameUserCommunication, next);
  };

  const handleDeleteRule = async (ruleId: string) => {
    const next = config.rules.filter((r) => r.id !== ruleId);
    await persistFirewall(config.defaultPolicy, config.allowSameUserCommunication, next);
  };

  const handleMoveRule = async (index: number, direction: -1 | 1) => {
    const targetIdx = index + direction;
    if (targetIdx < 0 || targetIdx >= config.rules.length) return;
    const next = [...config.rules];
    const [moved] = next.splice(index, 1);
    next.splice(targetIdx, 0, moved);
    await persistFirewall(config.defaultPolicy, config.allowSameUserCommunication, next);
  };

  const handleApplyNow = async () => {
    setApplying(true);
    setError(null);
    setNotice(null);
    try {
      const res = await adminApplyFirewall();
      setScript(res.script);
      setRuntimeEnabled(res.runtimeEnabled);
      if (res.runtimeError) {
        setError(res.runtimeError);
      } else if (res.applied) {
        setNotice(t('firewall.noticeApplied'));
      } else {
        setNotice(t('firewall.noticeControlPlane'));
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : t('firewall.errSave'));
    } finally {
      setApplying(false);
    }
  };

  // Matrix helpers: find existing simple full-protocol allow rule between two entities (or entity -> all-vpn)
  const findMatrixRule = useCallback(
    (
      entityType: 'client' | 'user',
      aId: string,
      targetKind: 'all-vpn' | 'peer',
      bId?: string
    ): FirewallRule | undefined => {
      return config.rules.find((r) => {
        if (!r.enabled || r.action !== 'allow' || r.protocol !== 'all') return false;
        if (targetKind === 'all-vpn') {
          return r.sourceType === entityType && r.sourceId === aId && r.targetType === 'all-vpn';
        }
        if (!bId) return false;
        const forward =
          r.sourceType === entityType &&
          r.sourceId === aId &&
          r.targetType === entityType &&
          r.targetId === bId;
        const reverse =
          r.bidirectional &&
          r.sourceType === entityType &&
          r.sourceId === bId &&
          r.targetType === entityType &&
          r.targetId === aId;
        return forward || reverse;
      });
    },
    [config.rules]
  );

  const handleMatrixToggle = async (
    entityType: 'client' | 'user',
    aId: string,
    targetKind: 'all-vpn' | 'peer',
    bId?: string
  ) => {
    if (saving) return;
    const existing = findMatrixRule(entityType, aId, targetKind, bId);
    if (existing) {
      const next = config.rules.filter((r) => r.id !== existing.id);
      await persistFirewall(config.defaultPolicy, config.allowSameUserCommunication, next);
      return;
    }

    const newRule: Partial<FirewallRule> = {
      enabled: true,
      name: '',
      action: 'allow',
      sourceType: entityType,
      sourceId: aId,
      targetType: targetKind === 'all-vpn' ? 'all-vpn' : entityType,
      targetId: targetKind === 'all-vpn' ? '' : bId || '',
      bidirectional: true,
      protocol: 'all',
      ports: '',
    };
    await persistFirewall(config.defaultPolicy, config.allowSameUserCommunication, [
      ...config.rules,
      newRule,
    ]);
  };

  const renderEndpointLabel = (
    type: FirewallSourceType | FirewallTargetType,
    id: string
  ): { icon: React.ReactNode; label: string; sub?: string } => {
    if (type === 'all-vpn') {
      return {
        icon: <Network className="w-3.5 h-3.5 text-emerald-700 dark:text-emerald-400 shrink-0" />,
        label: t('firewall.typeAllVpn'),
      };
    }
    if (type === 'internet') {
      return {
        icon: <Globe className="w-3.5 h-3.5 text-sky-700 dark:text-sky-400 shrink-0" />,
        label: t('firewall.typeInternet'),
      };
    }
    if (type === 'subnet') {
      return {
        icon: <Network className="w-3.5 h-3.5 text-indigo-700 dark:text-indigo-400 shrink-0" />,
        label: id,
        sub: t('firewall.typeSubnet'),
      };
    }
    if (type === 'user') {
      const u = userMap.get(id);
      return {
        icon: <User className="w-3.5 h-3.5 text-slate-700 dark:text-slate-300 shrink-0" />,
        label: u ? u.displayName : t('firewall.unknownEntity', { id }),
        sub: u ? `${u.email} (${u.connectionCount})` : undefined,
      };
    }
    const c = clientMap.get(id);
    return {
      icon: <Laptop className="w-3.5 h-3.5 text-slate-700 dark:text-slate-300 shrink-0" />,
      label: c ? c.name : t('firewall.unknownEntity', { id }),
      sub: c ? `${c.ownerName} · ${c.ipv4Address}` : undefined,
    };
  };

  const formatServiceBadge = (rule: FirewallRule): string => {
    if (rule.protocol === 'all') return t('firewall.presetAll');
    if (rule.protocol === 'icmp') return 'ICMP';
    return rule.ports
      ? `${rule.protocol.toUpperCase()} ${rule.ports}`
      : rule.protocol.toUpperCase();
  };

  if (loading) {
    return (
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-10 text-center text-sm text-slate-500 dark:text-slate-400">
        {t('status.loading')}
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Default Policy + Same-User Toggle Card */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5">
        <div>
          <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
            {t('firewall.policyTitle')}
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">{t('firewall.subtitle')}</p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
          {/* Internet-Only Default Card */}
          <button
            type="button"
            disabled={saving}
            onClick={() => void handleSelectPolicy('internet-only')}
            className={`text-left p-4 rounded-xl border-2 transition-all cursor-pointer ${
              config.defaultPolicy === 'internet-only'
                ? 'border-emerald-700 dark:border-emerald-500 bg-emerald-50/50 dark:bg-emerald-950/30'
                : 'border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 hover:border-slate-300 dark:hover:border-slate-700'
            }`}
          >
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2.5">
                <ShieldCheck
                  className={`w-5 h-5 shrink-0 ${
                    config.defaultPolicy === 'internet-only'
                      ? 'text-emerald-700 dark:text-emerald-400'
                      : 'text-slate-400 dark:text-slate-500'
                  }`}
                />
                <span className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
                  {t('firewall.policyInternetTitle')}
                </span>
              </div>
              {config.defaultPolicy === 'internet-only' && (
                <span className="px-2 py-0.5 text-[11px] font-semibold bg-emerald-700 dark:bg-emerald-600 text-white rounded-md">
                  {t('firewall.activeBadge')}
                </span>
              )}
            </div>
            <p className="text-xs text-slate-600 dark:text-slate-400 mt-2 leading-relaxed">
              {t('firewall.policyInternetDesc')}
            </p>
          </button>

          {/* Open VPN Card */}
          <button
            type="button"
            disabled={saving}
            onClick={() => void handleSelectPolicy('allow-all-vpn')}
            className={`text-left p-4 rounded-xl border-2 transition-all cursor-pointer ${
              config.defaultPolicy === 'allow-all-vpn'
                ? 'border-slate-900 dark:border-slate-300 bg-slate-50 dark:bg-slate-800/70'
                : 'border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 hover:border-slate-300 dark:hover:border-slate-700'
            }`}
          >
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2.5">
                <Network
                  className={`w-5 h-5 shrink-0 ${
                    config.defaultPolicy === 'allow-all-vpn'
                      ? 'text-slate-900 dark:text-slate-100'
                      : 'text-slate-400 dark:text-slate-500'
                  }`}
                />
                <span className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
                  {t('firewall.policyOpenTitle')}
                </span>
              </div>
              {config.defaultPolicy === 'allow-all-vpn' && (
                <span className="px-2 py-0.5 text-[11px] font-semibold bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 rounded-md">
                  {t('firewall.activeBadge')}
                </span>
              )}
            </div>
            <p className="text-xs text-slate-600 dark:text-slate-400 mt-2 leading-relaxed">
              {t('firewall.policyOpenDesc')}
            </p>
          </button>
        </div>

        {/* 1-Click Same-User Device Mesh Toggle */}
        <div className="pt-4 border-t border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-start gap-3">
            <Users className="w-4 h-4 text-slate-600 dark:text-slate-400 shrink-0 mt-0.5" />
            <div>
              <div className="text-sm font-medium text-slate-900 dark:text-slate-100">
                {t('firewall.sameUserTitle')}
              </div>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">{t('firewall.sameUserDesc')}</p>
            </div>
          </div>

          <button
            type="button"
            role="switch"
            aria-checked={config.allowSameUserCommunication}
            disabled={saving}
            onClick={() => void handleToggleSameUser()}
            className={`relative inline-flex h-6 w-11 shrink-0 items-center rounded-full transition-colors cursor-pointer ${
              config.allowSameUserCommunication ? 'bg-emerald-700 dark:bg-emerald-600' : 'bg-slate-300 dark:bg-slate-700'
            }`}
          >
            <span
              className={`inline-block h-4 w-4 transform rounded-full bg-white transition-transform ${
                config.allowSameUserCommunication ? 'translate-x-6' : 'translate-x-1'
              }`}
            />
          </button>
        </div>
      </div>

      {error && (
        <div className="bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900/70 rounded-xl p-4 text-sm text-red-800 dark:text-red-200">
          {error}
        </div>
      )}
      {notice && (
        <div className="bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-800/70 rounded-xl p-4 text-sm text-emerald-900 dark:text-emerald-200">
          {notice}
        </div>
      )}

      {/* Navigation Tabs */}
      <div className="flex flex-wrap items-center gap-2 border-b border-slate-200 dark:border-slate-800 pb-3">
        <button
          type="button"
          onClick={() => setActiveTab('rules')}
          className={`inline-flex items-center gap-2 px-3.5 py-2 text-xs font-semibold rounded-lg transition-colors cursor-pointer ${
            activeTab === 'rules'
              ? 'bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900'
              : 'bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800'
          }`}
        >
          <ArrowLeftRight className="w-3.5 h-3.5" />
          <span>{t('firewall.tabRules', { count: config.rules.length })}</span>
        </button>

        <button
          type="button"
          onClick={() => setActiveTab('matrix')}
          className={`inline-flex items-center gap-2 px-3.5 py-2 text-xs font-semibold rounded-lg transition-colors cursor-pointer ${
            activeTab === 'matrix'
              ? 'bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900'
              : 'bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800'
          }`}
        >
          <Grid3X3 className="w-3.5 h-3.5" />
          <span>{t('firewall.tabMatrix')}</span>
        </button>

        <button
          type="button"
          onClick={() => setActiveTab('script')}
          className={`inline-flex items-center gap-2 px-3.5 py-2 text-xs font-semibold rounded-lg transition-colors cursor-pointer ${
            activeTab === 'script'
              ? 'bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900'
              : 'bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800'
          }`}
        >
          <Terminal className="w-3.5 h-3.5" />
          <span>{t('firewall.tabScript')}</span>
        </button>
      </div>

      {/* TAB 1: Visual Click Builder & Rules List */}
      {activeTab === 'rules' && (
        <div className="space-y-6">
          {/* 3-Step Visual Click Builder */}
          <form
            onSubmit={handleAddRule}
            className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5"
          >
            <div>
              <h3 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                {t('firewall.builderTitle')}
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">{t('firewall.builderDesc')}</p>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
              {/* Step 1: Source (Who?) */}
              <div className="bg-slate-50 dark:bg-slate-800/50 border border-slate-200 dark:border-slate-800 rounded-xl p-4 space-y-3">
                <div className="text-xs font-semibold text-slate-800 dark:text-slate-200">{t('firewall.stepWho')}</div>
                <div className="flex flex-wrap gap-1.5">
                  {(
                    [
                      ['client', t('firewall.typeClient')],
                      ['user', t('firewall.typeUser')],
                      ['all-vpn', t('firewall.typeAllVpn')],
                    ] as const
                  ).map(([typeKey, label]) => (
                    <button
                      key={typeKey}
                      type="button"
                      onClick={() => {
                        setSourceType(typeKey);
                        if (typeKey === 'client') setSourceId(clients[0]?.id || '');
                        else if (typeKey === 'user') setSourceId(users[0]?.uid || '');
                        else setSourceId('');
                      }}
                      className={`px-2.5 py-1.5 text-xs font-medium rounded-lg border transition-colors cursor-pointer ${
                        sourceType === typeKey
                          ? 'bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 border-slate-900 dark:border-slate-100'
                          : 'bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-300 border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800'
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                </div>

                {sourceType === 'client' && (
                  <select
                    value={sourceId}
                    onChange={(e) => setSourceId(e.target.value)}
                    className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                  >
                    <option value="">{t('firewall.selectClientPlaceholder')}</option>
                    {clients.map((c) => (
                      <option key={c.id} value={c.id}>
                        {c.name} — {c.ownerName} ({c.ipv4Address})
                      </option>
                    ))}
                  </select>
                )}

                {sourceType === 'user' && (
                  <select
                    value={sourceId}
                    onChange={(e) => setSourceId(e.target.value)}
                    className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                  >
                    <option value="">{t('firewall.selectUserPlaceholder')}</option>
                    {users.map((u) => (
                      <option key={u.uid} value={u.uid}>
                        {u.displayName} ({u.email}) · {u.connectionCount} Clients
                      </option>
                    ))}
                  </select>
                )}

                {sourceType === 'all-vpn' && (
                  <p className="text-xs text-slate-500 dark:text-slate-400 pt-1">{t('firewall.allVpnSummary')}</p>
                )}
              </div>

              {/* Step 2: Target (Where?) */}
              <div className="bg-slate-50 dark:bg-slate-800/50 border border-slate-200 dark:border-slate-800 rounded-xl p-4 space-y-3">
                <div className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                  {t('firewall.stepTarget')}
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {(
                    [
                      ['client', t('firewall.typeClient')],
                      ['user', t('firewall.typeUser')],
                      ['all-vpn', t('firewall.typeAllVpn')],
                      ['subnet', t('firewall.typeSubnet')],
                      ['internet', t('firewall.typeInternet')],
                    ] as const
                  ).map(([typeKey, label]) => (
                    <button
                      key={typeKey}
                      type="button"
                      onClick={() => {
                        setTargetType(typeKey);
                        if (typeKey === 'client') {
                          const alt = clients.find((c) => c.id !== sourceId) || clients[0];
                          setTargetId(alt?.id || '');
                        } else if (typeKey === 'user') {
                          const alt = users.find((u) => u.uid !== sourceId) || users[0];
                          setTargetId(alt?.uid || '');
                        } else {
                          setTargetId('');
                        }
                      }}
                      className={`px-2.5 py-1.5 text-xs font-medium rounded-lg border transition-colors cursor-pointer ${
                        targetType === typeKey
                          ? 'bg-emerald-700 dark:bg-emerald-600 text-white border-emerald-700 dark:border-emerald-600'
                          : 'bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-300 border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800'
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                </div>

                {targetType === 'client' && (
                  <select
                    value={targetId}
                    onChange={(e) => setTargetId(e.target.value)}
                    className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                  >
                    <option value="">{t('firewall.selectClientPlaceholder')}</option>
                    {clients.map((c) => (
                      <option key={c.id} value={c.id}>
                        {c.name} — {c.ownerName} ({c.ipv4Address})
                      </option>
                    ))}
                  </select>
                )}

                {targetType === 'user' && (
                  <select
                    value={targetId}
                    onChange={(e) => setTargetId(e.target.value)}
                    className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                  >
                    <option value="">{t('firewall.selectUserPlaceholder')}</option>
                    {users.map((u) => (
                      <option key={u.uid} value={u.uid}>
                        {u.displayName} ({u.email}) · {u.connectionCount} Clients
                      </option>
                    ))}
                  </select>
                )}

                {targetType === 'subnet' && (
                  <div className="space-y-2">
                    <input
                      type="text"
                      value={targetId}
                      onChange={(e) => setTargetId(e.target.value)}
                      placeholder={t('firewall.subnetInputPlaceholder')}
                      className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                    />
                    {knownSubnets.length > 0 && (
                      <div className="space-y-1">
                        <div className="text-[11px] text-slate-500 dark:text-slate-400">
                          {t('firewall.knownSubnetsHint')}
                        </div>
                        <div className="flex flex-wrap gap-1.5">
                          {knownSubnets.map((sub) => (
                            <button
                              key={`${sub.clientId}-${sub.cidr}`}
                              type="button"
                              onClick={() => setTargetId(sub.cidr)}
                              className="px-2 py-1 text-[11px] font-mono bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-200 border border-slate-200 dark:border-slate-700 rounded-md hover:border-emerald-600 dark:hover:border-emerald-500 hover:text-emerald-800 dark:hover:text-emerald-400 cursor-pointer"
                            >
                              {sub.cidr}{' '}
                              <span className="font-sans text-slate-400 dark:text-slate-500">({sub.clientName})</span>
                            </button>
                          ))}
                        </div>
                      </div>
                    )}
                  </div>
                )}

                {targetType === 'all-vpn' && (
                  <p className="text-xs text-slate-500 dark:text-slate-400 pt-1">{t('firewall.allVpnTargetSummary')}</p>
                )}

                {targetType === 'internet' && (
                  <p className="text-xs text-slate-500 dark:text-slate-400 pt-1">
                    {t('firewall.internetTargetSummary')}
                  </p>
                )}
              </div>
            </div>

            {/* Step 3: Action, Direction, Service Preset & Label */}
            <div className="bg-slate-50 dark:bg-slate-800/50 border border-slate-200 dark:border-slate-800 rounded-xl p-4 space-y-4">
              <div className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                {t('firewall.stepOptions')}
              </div>

              <div className="flex flex-wrap items-center gap-3">
                {/* Allow / Deny */}
                <div className="inline-flex rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 p-0.5 text-xs">
                  <button
                    type="button"
                    onClick={() => setAction('allow')}
                    className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md font-semibold cursor-pointer ${
                      action === 'allow'
                        ? 'bg-emerald-700 dark:bg-emerald-600 text-white'
                        : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                    }`}
                  >
                    <ShieldCheck className="w-3.5 h-3.5" />
                    <span>{t('firewall.actionAllow')}</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => setAction('deny')}
                    className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md font-semibold cursor-pointer ${
                      action === 'deny'
                        ? 'bg-red-700 dark:bg-red-600 text-white'
                        : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                    }`}
                  >
                    <ShieldBan className="w-3.5 h-3.5" />
                    <span>{t('firewall.actionDeny')}</span>
                  </button>
                </div>

                {/* Bidirectional / One-Way */}
                {targetType !== 'internet' && (
                  <div className="inline-flex rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 p-0.5 text-xs">
                    <button
                      type="button"
                      onClick={() => setBidirectional(true)}
                      className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md font-medium cursor-pointer ${
                        bidirectional
                          ? 'bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900'
                          : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                      }`}
                    >
                      <ArrowLeftRight className="w-3.5 h-3.5" />
                      <span>{t('firewall.directionBoth')}</span>
                    </button>
                    <button
                      type="button"
                      onClick={() => setBidirectional(false)}
                      className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md font-medium cursor-pointer ${
                        !bidirectional
                          ? 'bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900'
                          : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                      }`}
                    >
                      <ArrowRight className="w-3.5 h-3.5" />
                      <span>{t('firewall.directionOneWay')}</span>
                    </button>
                  </div>
                )}
              </div>

              {/* Service Presets */}
              <div className="space-y-2">
                <div className="text-[11px] font-medium text-slate-600 dark:text-slate-400">
                  {t('firewall.servicePresetLabel')}
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {(
                    [
                      ['all', t('firewall.presetAll')],
                      ['ssh', t('firewall.presetSsh')],
                      ['web', t('firewall.presetWeb')],
                      ['rdp', t('firewall.presetRdp')],
                      ['smb', t('firewall.presetSmb')],
                      ['ping', t('firewall.presetPing')],
                      ['custom', t('firewall.presetCustom')],
                    ] as const
                  ).map(([presetKey, label]) => (
                    <button
                      key={presetKey}
                      type="button"
                      onClick={() => handlePresetClick(presetKey)}
                      className={`px-2.5 py-1 text-xs rounded-lg border transition-colors cursor-pointer ${
                        servicePreset === presetKey
                          ? 'bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 border-slate-900 dark:border-slate-100 font-medium'
                          : 'bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-300 border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800'
                      }`}
                    >
                      {label}
                    </button>
                  ))}
                </div>
              </div>

              {servicePreset === 'custom' && (
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
                  <div>
                    <label className="block text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1">
                      {t('firewall.protocolLabel')}
                    </label>
                    <select
                      value={protocol}
                      onChange={(e) => setProtocol(e.target.value as FirewallProtocol)}
                      className="w-full px-3 py-1.5 text-sm bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                    >
                      <option value="all">{t('firewall.presetAll')}</option>
                      <option value="tcp">TCP</option>
                      <option value="udp">UDP</option>
                      <option value="icmp">ICMP</option>
                    </select>
                  </div>
                  {(protocol === 'tcp' || protocol === 'udp') && (
                    <div>
                      <label className="block text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1">
                        {t('firewall.portsLabel')}
                      </label>
                      <input
                        type="text"
                        value={ports}
                        onChange={(e) => setPorts(e.target.value)}
                        placeholder={t('firewall.portsPlaceholder')}
                        className="w-full px-3 py-1.5 text-sm font-mono bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                      />
                    </div>
                  )}
                </div>
              )}

              <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-3 pt-1">
                <div className="flex-1">
                  <label className="block text-[11px] font-medium text-slate-600 dark:text-slate-400 mb-1">
                    {t('firewall.ruleNameLabel')}
                  </label>
                  <input
                    type="text"
                    maxLength={100}
                    value={ruleName}
                    onChange={(e) => setRuleName(e.target.value)}
                    placeholder={t('firewall.ruleNamePlaceholder')}
                    className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                  />
                </div>
                <button
                  type="submit"
                  disabled={saving}
                  className="inline-flex items-center justify-center gap-2 px-4 py-2 text-sm font-semibold text-white bg-emerald-700 dark:bg-emerald-600 rounded-lg hover:bg-emerald-800 dark:hover:bg-emerald-500 disabled:opacity-50 transition-colors cursor-pointer whitespace-nowrap"
                >
                  <Plus className="w-4 h-4" />
                  <span>{saving ? t('firewall.saving') : t('firewall.addRuleButton')}</span>
                </button>
              </div>
            </div>
          </form>

          {/* Configured Rules List */}
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
            <div className="p-5 border-b border-slate-200 dark:border-slate-800">
              <h3 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                {t('firewall.rulesListTitle', { count: config.rules.length })}
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">{t('firewall.rulesListDesc')}</p>
            </div>

            {config.rules.length === 0 ? (
              <div className="p-10 text-center space-y-1.5">
                <div className="text-sm font-semibold text-slate-800 dark:text-slate-200">
                  {t('firewall.noRulesTitle')}
                </div>
                <p className="text-xs text-slate-500 dark:text-slate-400 max-w-md mx-auto">
                  {t('firewall.noRulesDesc')}
                </p>
              </div>
            ) : (
              <div className="divide-y divide-slate-200 dark:divide-slate-800">
                {config.rules.map((rule, idx) => {
                  const src = renderEndpointLabel(rule.sourceType, rule.sourceId);
                  const dst = renderEndpointLabel(rule.targetType, rule.targetId);
                  return (
                    <div
                      key={rule.id}
                      className={`p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-4 transition-colors ${
                        rule.enabled ? 'bg-white dark:bg-slate-900' : 'bg-slate-50/70 dark:bg-slate-800/40 opacity-65'
                      }`}
                    >
                      <div className="flex flex-wrap items-center gap-2.5 min-w-0">
                        <span className="font-mono text-[11px] text-slate-400 dark:text-slate-500 w-5 text-right shrink-0">
                          #{idx + 1}
                        </span>

                        <span
                          className={`inline-flex items-center gap-1 px-2 py-0.5 text-[11px] font-semibold rounded-md border shrink-0 ${
                            rule.action === 'allow'
                              ? 'bg-emerald-50 dark:bg-emerald-950/50 text-emerald-800 dark:text-emerald-300 border-emerald-200 dark:border-emerald-800/70'
                              : 'bg-red-50 dark:bg-red-950/50 text-red-800 dark:text-red-300 border-red-200 dark:border-red-900/70'
                          }`}
                        >
                          {rule.action === 'allow' ? (
                            <ShieldCheck className="w-3 h-3" />
                          ) : (
                            <ShieldBan className="w-3 h-3" />
                          )}
                          {rule.action === 'allow'
                            ? t('firewall.actionAllow')
                            : t('firewall.actionDeny')}
                        </span>

                        {/* Source Chip */}
                        <div className="inline-flex items-center gap-1.5 px-2.5 py-1 bg-slate-100 dark:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-lg text-xs">
                          {src.icon}
                          <span className="font-medium text-slate-900 dark:text-slate-100">{src.label}</span>
                          {src.sub && (
                            <span className="text-[11px] text-slate-500 dark:text-slate-400 hidden sm:inline">
                              ({src.sub})
                            </span>
                          )}
                        </div>

                        {/* Direction Arrow */}
                        <span className="text-slate-400 dark:text-slate-500 shrink-0" aria-hidden="true">
                          {rule.bidirectional ? (
                            <ArrowLeftRight className="w-4 h-4" />
                          ) : (
                            <ArrowRight className="w-4 h-4" />
                          )}
                        </span>

                        {/* Target Chip */}
                        <div className="inline-flex items-center gap-1.5 px-2.5 py-1 bg-slate-100 dark:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-lg text-xs">
                          {dst.icon}
                          <span className="font-medium text-slate-900 dark:text-slate-100">{dst.label}</span>
                          {dst.sub && (
                            <span className="text-[11px] text-slate-500 dark:text-slate-400 hidden sm:inline">
                              ({dst.sub})
                            </span>
                          )}
                        </div>

                        {/* Service/Ports */}
                        <span className="px-2 py-0.5 text-[11px] font-mono bg-white dark:bg-slate-950 border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 rounded-md">
                          {formatServiceBadge(rule)}
                        </span>

                        {rule.name && (
                          <span className="text-xs text-slate-500 dark:text-slate-400 italic truncate max-w-xs">
                            — {rule.name}
                          </span>
                        )}
                      </div>

                      <div className="flex items-center gap-1.5 shrink-0 self-end lg:self-auto">
                        <button
                          type="button"
                          disabled={saving || idx === 0}
                          onClick={() => void handleMoveRule(idx, -1)}
                          title={t('firewall.moveUp')}
                          className="p-1.5 text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-lg disabled:opacity-30 cursor-pointer"
                        >
                          <ArrowUp className="w-3.5 h-3.5" />
                        </button>
                        <button
                          type="button"
                          disabled={saving || idx === config.rules.length - 1}
                          onClick={() => void handleMoveRule(idx, 1)}
                          title={t('firewall.moveDown')}
                          className="p-1.5 text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-lg disabled:opacity-30 cursor-pointer"
                        >
                          <ArrowDown className="w-3.5 h-3.5" />
                        </button>
                        <button
                          type="button"
                          role="switch"
                          aria-checked={rule.enabled}
                          aria-label={t('firewall.toggleRule')}
                          disabled={saving}
                          onClick={() => void handleToggleRule(rule.id)}
                          className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full transition-colors cursor-pointer mx-1 ${
                            rule.enabled ? 'bg-emerald-700 dark:bg-emerald-600' : 'bg-slate-300 dark:bg-slate-700'
                          }`}
                        >
                          <span
                            className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition-transform ${
                              rule.enabled ? 'translate-x-4.5' : 'translate-x-1'
                            }`}
                          />
                        </button>
                        <button
                          type="button"
                          disabled={saving}
                          onClick={() => void handleDeleteRule(rule.id)}
                          title={t('firewall.deleteRule')}
                          className="p-1.5 text-slate-500 dark:text-slate-400 hover:text-red-700 dark:hover:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/50 rounded-lg cursor-pointer"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 2: Click Matrix (1-Click Peer-to-Peer / User-to-User Grid) */}
      {activeTab === 'matrix' && (
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
          <div className="p-5 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div>
              <h3 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                {t('firewall.matrixTitle')}
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">{t('firewall.matrixDesc')}</p>
            </div>

            <div className="inline-flex rounded-lg border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800/70 p-0.5 text-xs shrink-0">
              <button
                type="button"
                onClick={() => setMatrixMode('client')}
                className={`px-3 py-1.5 rounded-md font-medium cursor-pointer ${
                  matrixMode === 'client'
                    ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                {t('firewall.matrixModeClients')}
              </button>
              <button
                type="button"
                onClick={() => setMatrixMode('user')}
                className={`px-3 py-1.5 rounded-md font-medium cursor-pointer ${
                  matrixMode === 'user'
                    ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                {t('firewall.matrixModeUsers')}
              </button>
            </div>
          </div>

          {(() => {
            const items =
              matrixMode === 'client'
                ? clients.map((c) => ({
                    id: c.id,
                    title: c.name,
                    sub: `${c.ownerName} · ${c.ipv4Address}`,
                    ownerId: c.ownerId,
                  }))
                : users.map((u) => ({
                    id: u.uid,
                    title: u.displayName,
                    sub: `${u.email} (${u.connectionCount})`,
                    ownerId: u.uid,
                  }));

            if (items.length === 0) {
              return (
                <div className="p-10 text-center text-sm text-slate-500 dark:text-slate-400">
                  {t('firewall.matrixEmpty')}
                </div>
              );
            }

            return (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50/80 dark:bg-slate-800/60">
                      <th className="py-3 px-4 font-semibold text-slate-700 dark:text-slate-200 min-w-48 sticky left-0 bg-slate-50 dark:bg-slate-800 z-10 border-r border-slate-200 dark:border-slate-800">
                        {matrixMode === 'client'
                          ? t('firewall.typeClient')
                          : t('firewall.typeUser')}
                      </th>
                      <th className="py-3 px-3 font-semibold text-emerald-800 dark:text-emerald-300 text-center whitespace-nowrap border-r border-slate-200 dark:border-slate-800 bg-emerald-50/40 dark:bg-emerald-950/30">
                        {t('firewall.matrixColFullVpn')}
                      </th>
                      {items.map((col) => (
                        <th
                          key={col.id}
                          className="py-3 px-3 font-medium text-slate-700 dark:text-slate-300 text-center min-w-28"
                        >
                          <div className="truncate max-w-28 mx-auto font-semibold">{col.title}</div>
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                    {items.map((row) => {
                      const hasFullVpn = Boolean(findMatrixRule(matrixMode, row.id, 'all-vpn'));
                      return (
                        <tr key={row.id} className="hover:bg-slate-50/40 dark:hover:bg-slate-800/40">
                          <td className="py-3 px-4 sticky left-0 bg-white dark:bg-slate-900 z-10 border-r border-slate-200 dark:border-slate-800">
                            <div className="font-semibold text-slate-900 dark:text-slate-100">{row.title}</div>
                            <div className="text-[11px] text-slate-500 dark:text-slate-400">{row.sub}</div>
                          </td>

                          {/* Full VPN column */}
                          <td className="py-2.5 px-3 text-center border-r border-slate-200 dark:border-slate-800 bg-emerald-50/20 dark:bg-emerald-950/20">
                            <button
                              type="button"
                              disabled={saving}
                              onClick={() => void handleMatrixToggle(matrixMode, row.id, 'all-vpn')}
                              className={`inline-flex items-center justify-center gap-1 px-2.5 py-1.5 rounded-lg border text-[11px] font-semibold transition-colors cursor-pointer ${
                                hasFullVpn
                                  ? 'bg-emerald-700 dark:bg-emerald-600 text-white border-emerald-700 dark:border-emerald-600'
                                  : config.defaultPolicy === 'allow-all-vpn'
                                    ? 'bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300 border-slate-200 dark:border-slate-700 hover:border-emerald-600 dark:hover:border-emerald-500'
                                    : 'bg-white dark:bg-slate-950 text-slate-500 dark:text-slate-400 border-slate-200 dark:border-slate-700 hover:border-emerald-600 dark:hover:border-emerald-500 hover:text-emerald-800 dark:hover:text-emerald-400'
                              }`}
                            >
                              {hasFullVpn ? (
                                <>
                                  <Check className="w-3 h-3" />
                                  <span>{t('firewall.matrixAllowed')}</span>
                                </>
                              ) : config.defaultPolicy === 'allow-all-vpn' ? (
                                <span>{t('firewall.matrixOpenAuto')}</span>
                              ) : (
                                <span>{t('firewall.matrixBlocked')}</span>
                              )}
                            </button>
                          </td>

                          {/* Peer-to-peer / User-to-user cells */}
                          {items.map((col) => {
                            if (row.id === col.id) {
                              return (
                                <td
                                  key={col.id}
                                  className="py-2.5 px-3 text-center text-[11px] text-slate-300 dark:text-slate-600 bg-slate-50/60 dark:bg-slate-800/40"
                                >
                                  {t('firewall.matrixSelf')}
                                </td>
                              );
                            }

                            const explicit = Boolean(
                              findMatrixRule(matrixMode, row.id, 'peer', col.id)
                            );
                            const autoSameUser =
                              matrixMode === 'client' &&
                              config.allowSameUserCommunication &&
                              row.ownerId === col.ownerId;
                            const autoOpen = config.defaultPolicy === 'allow-all-vpn';

                            return (
                              <td key={col.id} className="py-2.5 px-3 text-center">
                                <button
                                  type="button"
                                  disabled={saving}
                                  onClick={() =>
                                    void handleMatrixToggle(matrixMode, row.id, 'peer', col.id)
                                  }
                                  className={`w-full inline-flex items-center justify-center gap-1 px-2 py-1.5 rounded-lg border text-[11px] font-medium transition-colors cursor-pointer ${
                                    explicit
                                      ? 'bg-emerald-50 dark:bg-emerald-950/50 text-emerald-900 dark:text-emerald-300 border-emerald-400 dark:border-emerald-700 font-semibold'
                                      : autoSameUser || autoOpen || hasFullVpn
                                        ? 'bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300 border-slate-200 dark:border-slate-700 hover:border-emerald-500'
                                        : 'bg-white dark:bg-slate-950 text-slate-400 dark:text-slate-500 border-slate-200 dark:border-slate-700 hover:border-emerald-500 hover:text-emerald-800 dark:hover:text-emerald-400'
                                  }`}
                                >
                                  {explicit ? (
                                    <>
                                      <Check className="w-3 h-3 text-emerald-700 dark:text-emerald-400" />
                                      <span>↔</span>
                                    </>
                                  ) : autoSameUser ? (
                                    <span>{t('firewall.matrixSameUserAuto')}</span>
                                  ) : autoOpen || hasFullVpn ? (
                                    <span>{t('firewall.matrixAllowed')}</span>
                                  ) : (
                                    <span>—</span>
                                  )}
                                </button>
                              </td>
                            );
                          })}
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            );
          })()}
        </div>
      )}

      {/* TAB 3: Generated iptables / ip6tables Script Preview */}
      {activeTab === 'script' && (
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div>
              <h3 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                {t('firewall.scriptTitle')}
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">{t('firewall.scriptDesc')}</p>
            </div>
            <div className="flex flex-wrap items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={async () => {
                  await navigator.clipboard.writeText(script);
                  setCopiedScript(true);
                  setTimeout(() => setCopiedScript(false), 1800);
                }}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-lg hover:bg-slate-50 dark:hover:bg-slate-700 cursor-pointer whitespace-nowrap"
              >
                {copiedScript ? (
                  <Check className="w-3.5 h-3.5 text-emerald-700 dark:text-emerald-400" />
                ) : (
                  <Copy className="w-3.5 h-3.5" />
                )}
                <span>{copiedScript ? t('firewall.copied') : t('firewall.copyScript')}</span>
              </button>

              <button
                type="button"
                onClick={() =>
                  triggerFileDownload(`${interfaceName || 'wg0'}-firewall.sh`, script)
                }
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-lg hover:bg-slate-50 dark:hover:bg-slate-700 cursor-pointer whitespace-nowrap"
              >
                <Download className="w-3.5 h-3.5" />
                <span>{t('firewall.downloadScript')}</span>
              </button>

              {runtimeEnabled && (
                <button
                  type="button"
                  disabled={applying}
                  onClick={() => void handleApplyNow()}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-white bg-emerald-700 dark:bg-emerald-600 rounded-lg hover:bg-emerald-800 dark:hover:bg-emerald-500 disabled:opacity-50 cursor-pointer whitespace-nowrap"
                >
                  <RefreshCw className={`w-3.5 h-3.5 ${applying ? 'animate-spin' : ''}`} />
                  <span>{applying ? t('firewall.applying') : t('firewall.applyNow')}</span>
                </button>
              )}
            </div>
          </div>

          <pre className="bg-slate-900 dark:bg-slate-950 text-slate-100 dark:border dark:border-slate-800 rounded-lg p-4 text-xs font-mono overflow-x-auto leading-relaxed max-h-[28rem]">
            {script}
          </pre>
        </div>
      )}
    </div>
  );
};
