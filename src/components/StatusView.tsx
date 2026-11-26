import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Activity,
  ArrowDown,
  ArrowUp,
  Cpu,
  Network,
  RefreshCw,
  Search,
  Server,
  ShieldCheck,
  Users,
} from 'lucide-react';
import { adminFetchStatus, adminSyncWireGuard } from '../lib/api';
import { useI18n } from '../lib/i18n';
import type { AdminSystemStatus, WireGuardClient } from '../types/wireguard';
import { WireGuardServiceControl } from './WireGuardServiceControl';

interface StatusViewProps {
  clients: WireGuardClient[];
  canControlServer?: boolean;
}

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const exponent = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const value = bytes / Math.pow(1024, exponent);
  return `${value >= 100 || exponent === 0 ? value.toFixed(0) : value.toFixed(1)} ${units[exponent]}`;
}

function formatDuration(totalSeconds: number): string {
  const secs = Math.max(0, Math.floor(totalSeconds));
  const days = Math.floor(secs / 86400);
  const hours = Math.floor((secs % 86400) / 3600);
  const mins = Math.floor((secs % 3600) / 60);
  const remSecs = secs % 60;
  if (days > 0) return `${days}d ${hours}h ${mins}m`;
  if (hours > 0) return `${hours}h ${mins}m`;
  if (mins > 0) return `${mins}m ${remSecs}s`;
  return `${remSecs}s`;
}

export const StatusView: React.FC<StatusViewProps> = ({
  clients,
  canControlServer = true,
}) => {
  const { t, formatDate } = useI18n();
  const [status, setStatus] = useState<AdminSystemStatus | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [syncing, setSyncing] = useState(false);
  const [autoRefresh, setAutoRefresh] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [search, setSearch] = useState('');
  const [peerFilter, setPeerFilter] = useState<'all' | 'online' | 'idle' | 'disabled'>('all');

  const loadStatus = useCallback(
    async (silent = false) => {
      if (silent) {
        setRefreshing(true);
      } else {
        setLoading(true);
      }
      setError(null);
      try {
        const data = await adminFetchStatus();
        setStatus(data);
      } catch (err) {
        setError(err instanceof Error ? err.message : t('status.errLoad'));
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [t]
  );

  useEffect(() => {
    void loadStatus(false);
  }, [loadStatus]);

  useEffect(() => {
    if (!autoRefresh) return;
    const timer = window.setInterval(() => {
      void loadStatus(true);
    }, 10000);
    return () => window.clearInterval(timer);
  }, [autoRefresh, loadStatus]);

  const handleSync = async () => {
    setSyncing(true);
    setError(null);
    setNotice(null);
    try {
      await adminSyncWireGuard();
      setNotice(t('status.syncSuccess'));
      await loadStatus(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : t('status.errSync'));
    } finally {
      setSyncing(false);
    }
  };

  const formatHandshake = useCallback(
    (unixSeconds: number): string => {
      if (!unixSeconds) return t('status.noHandshake');
      const diffSec = Math.max(0, Math.floor(Date.now() / 1000) - unixSeconds);
      if (diffSec < 10) return t('status.handshakeJustNow');
      if (diffSec < 60) return t('status.handshakeSeconds', { count: diffSec });
      const diffMin = Math.floor(diffSec / 60);
      if (diffMin < 60) return t('status.handshakeMinutes', { count: diffMin });
      const diffHours = Math.floor(diffMin / 60);
      if (diffHours < 24) return t('status.handshakeHours', { count: diffHours });
      return t('status.handshakeDays', { count: Math.floor(diffHours / 24) });
    },
    [t]
  );

  const peerRows = useMemo(() => {
    const peerMap = new Map(status?.wireguard.peers.map((p) => [p.clientId, p]) || []);
    return clients.map((client) => {
      const runtime = peerMap.get(client.id);
      const state: 'online' | 'idle' | 'disabled' = !client.enabled
        ? 'disabled'
        : runtime?.connected
          ? 'online'
          : 'idle';
      return {
        client,
        state,
        endpoint: runtime?.endpoint || '',
        latestHandshake: runtime?.latestHandshake || 0,
        transferRx: runtime?.transferRx ?? client.transferRx ?? 0,
        transferTx: runtime?.transferTx ?? client.transferTx ?? 0,
      };
    });
  }, [clients, status]);

  const filteredPeers = useMemo(() => {
    const q = search.trim().toLowerCase();
    return peerRows.filter((row) => {
      if (peerFilter !== 'all' && row.state !== peerFilter) return false;
      if (!q) return true;
      return (
        row.client.name.toLowerCase().includes(q) ||
        row.client.ownerName.toLowerCase().includes(q) ||
        row.client.ownerEmail.toLowerCase().includes(q) ||
        row.client.ipv4Address.toLowerCase().includes(q) ||
        (row.client.ipv4RoutedSubnets || '').toLowerCase().includes(q) ||
        row.client.ipv6Address.toLowerCase().includes(q) ||
        row.client.ipv6RoutedSubnets.toLowerCase().includes(q) ||
        row.endpoint.toLowerCase().includes(q)
      );
    });
  }, [peerFilter, peerRows, search]);

  if (loading && !status) {
    return (
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-10 text-center text-sm text-slate-500 dark:text-slate-400">
        {t('status.loading')}
      </div>
    );
  }

  const memTotal = status?.system.memoryTotalBytes || 0;
  const memUsed = Math.max(0, memTotal - (status?.system.memoryFreeBytes || 0));
  const memPercent = memTotal > 0 ? Math.min(100, Math.round((memUsed / memTotal) * 100)) : 0;

  const wg = status?.wireguard;
  const summary = status?.summary;

  return (
    <div className="space-y-6">
      {/* Header Toolbar */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2.5">
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
              {t('nav.titleStatus')}
            </h2>
            {status?.checkedAt && (
              <span className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                · {t('status.lastUpdated', { time: formatDate(status.checkedAt) })}
              </span>
            )}
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">{t('status.subtitle')}</p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          <label className="inline-flex items-center gap-2 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-300 bg-slate-50 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-800 rounded-lg cursor-pointer select-none">
            <input
              type="checkbox"
              checked={autoRefresh}
              onChange={(e) => setAutoRefresh(e.target.checked)}
              className="w-3.5 h-3.5 rounded border-slate-300 dark:border-slate-600 text-emerald-700 dark:text-emerald-500"
            />
            <span>{t('status.autoRefresh')}</span>
          </label>

          {canControlServer && wg?.runtimeEnabled && (
            <button
              type="button"
              disabled={syncing}
              onClick={handleSync}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-lg hover:bg-slate-50 dark:hover:bg-slate-700 disabled:opacity-50 transition-colors cursor-pointer whitespace-nowrap"
            >
              <Network className="w-3.5 h-3.5" />
              <span>{syncing ? t('status.syncing') : t('status.syncWireguard')}</span>
            </button>
          )}

          <button
            type="button"
            disabled={refreshing}
            onClick={() => void loadStatus(true)}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-white dark:text-slate-900 bg-slate-900 dark:bg-slate-100 rounded-lg hover:bg-slate-800 dark:hover:bg-white disabled:opacity-50 transition-colors cursor-pointer whitespace-nowrap"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? 'animate-spin' : ''}`} />
            <span>{refreshing ? t('status.refreshing') : t('status.refresh')}</span>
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

      {canControlServer && wg && (
        <WireGuardServiceControl
          externalStatus={wg}
          fallbackInterfaceName={wg.interfaceName}
          onAfterAction={() => loadStatus(true)}
        />
      )}

      {wg && !wg.runtimeEnabled && (
        <div className="bg-amber-50 dark:bg-amber-950/40 border border-amber-200 dark:border-amber-800/70 rounded-xl p-4 text-xs sm:text-sm text-amber-900 dark:text-amber-200">
          {t('status.controlPlaneBanner')}
        </div>
      )}

      {/* Top KPI Cards */}
      {status && wg && summary && (
        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
          {/* Card 1: WireGuard Interface */}
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-2">
            <div className="flex items-center justify-between text-xs font-medium text-slate-500 dark:text-slate-400">
              <span>{t('status.cardInterface')}</span>
              <Server className="w-4 h-4 text-slate-400 dark:text-slate-500" />
            </div>
            <div className="flex items-center gap-2.5">
              <span className="font-mono text-xl font-semibold text-slate-900 dark:text-slate-100">
                {wg.interfaceName}
              </span>
              <span
                className={`inline-flex items-center gap-1.5 px-2 py-0.5 text-[11px] font-semibold rounded-md border ${
                  wg.desiredState === 'stopped'
                    ? 'bg-red-50 dark:bg-red-950/40 text-red-800 dark:text-red-300 border-red-200 dark:border-red-900/70'
                    : !wg.runtimeEnabled
                      ? 'bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300 border-slate-200 dark:border-slate-700'
                      : wg.interfaceUp
                        ? 'bg-emerald-50 dark:bg-emerald-950/40 text-emerald-800 dark:text-emerald-300 border-emerald-200 dark:border-emerald-800/70'
                        : 'bg-amber-50 dark:bg-amber-950/40 text-amber-900 dark:text-amber-300 border-amber-200 dark:border-amber-800/70'
                }`}
              >
                <span
                  className={`w-1.5 h-1.5 rounded-full ${
                    wg.desiredState === 'stopped'
                      ? 'bg-red-600 dark:bg-red-400'
                      : !wg.runtimeEnabled
                        ? 'bg-slate-400 dark:bg-slate-500'
                        : wg.interfaceUp
                          ? 'bg-emerald-600 dark:bg-emerald-400'
                          : 'bg-amber-500 dark:bg-amber-400'
                  }`}
                />
                {wg.desiredState === 'stopped'
                  ? t('status.stateStopped')
                  : !wg.runtimeEnabled
                    ? t('status.stateControlPlane')
                    : wg.interfaceUp
                      ? t('status.stateOnline')
                      : t('status.stateOffline')}
              </span>
            </div>
            <div className="text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums">
              {t('status.cardInterfaceMeta', { port: wg.listenPort, mtu: wg.mtu })}
            </div>
          </div>

          {/* Card 2: Connected Peers */}
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-2">
            <div className="flex items-center justify-between text-xs font-medium text-slate-500 dark:text-slate-400">
              <span>{t('status.cardPeers')}</span>
              <Activity className="w-4 h-4 text-slate-400 dark:text-slate-500" />
            </div>
            <div className="flex items-baseline gap-1.5 tabular-nums">
              <span className="font-display text-2xl font-semibold text-slate-900 dark:text-slate-100">
                {summary.connectedPeers}
              </span>
              <span className="text-sm text-slate-400 dark:text-slate-500 font-mono">/ {summary.totalClients}</span>
            </div>
            <div className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
              {t('status.cardPeersMeta', {
                enabled: summary.enabledClients,
                disabled: summary.disabledClients,
              })}
            </div>
          </div>

          {/* Card 3: Total Traffic */}
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-2">
            <div className="flex items-center justify-between text-xs font-medium text-slate-500 dark:text-slate-400">
              <span>{t('status.cardTraffic')}</span>
              <Network className="w-4 h-4 text-slate-400 dark:text-slate-500" />
            </div>
            <div className="flex items-center gap-4 text-sm font-mono font-semibold text-slate-900 dark:text-slate-100 tabular-nums pt-0.5">
              <span className="inline-flex items-center gap-1 text-emerald-700 dark:text-emerald-400">
                <ArrowDown className="w-3.5 h-3.5" />
                {formatBytes(summary.totalTransferRx)}
              </span>
              <span className="inline-flex items-center gap-1 text-slate-700 dark:text-slate-300">
                <ArrowUp className="w-3.5 h-3.5" />
                {formatBytes(summary.totalTransferTx)}
              </span>
            </div>
            <div className="text-xs text-slate-500 dark:text-slate-400">{t('status.cardTrafficMeta')}</div>
          </div>

          {/* Card 4: Users & IPv6 Subnets */}
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-2">
            <div className="flex items-center justify-between text-xs font-medium text-slate-500 dark:text-slate-400">
              <span>{t('status.cardUsers')}</span>
              <Users className="w-4 h-4 text-slate-400 dark:text-slate-500" />
            </div>
            <div className="flex items-baseline gap-1.5 tabular-nums">
              <span className="font-display text-2xl font-semibold text-slate-900 dark:text-slate-100">
                {summary.activeUsers}
              </span>
              <span className="text-sm text-slate-400 dark:text-slate-500 font-mono">/ {summary.totalUsers}</span>
            </div>
            <div className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
              {t('status.cardUsersMeta', {
                admins: summary.adminUsers,
                subnets: (summary.delegatedIpv4Subnets || 0) + summary.delegatedIpv6Subnets,
              })}
            </div>
          </div>
        </div>
      )}

      {/* Live Peers & Handshakes Table */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="p-4 border-b border-slate-200 dark:border-slate-800 flex flex-col md:flex-row md:items-center justify-between gap-3">
          <div>
            <h3 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
              {t('status.peersTitle')}
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">{t('status.peersDesc')}</p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <div className="inline-flex rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-800 p-0.5 text-xs">
              {(
                [
                  ['all', t('status.filterAll')],
                  ['online', t('status.filterOnline')],
                  ['idle', t('status.filterIdle')],
                  ['disabled', t('status.filterDisabled')],
                ] as const
              ).map(([key, label]) => (
                <button
                  key={key}
                  type="button"
                  onClick={() => setPeerFilter(key)}
                  className={`px-2.5 py-1 rounded-md font-medium transition-colors cursor-pointer ${
                    peerFilter === key
                      ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>

            <div className="relative w-full sm:w-64">
              <Search className="w-4 h-4 text-slate-400 dark:text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="search"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder={t('status.searchPeers')}
                className="w-full pl-9 pr-3 py-1.5 text-xs bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 border border-slate-200 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
              />
            </div>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-800/50 text-xs font-medium text-slate-500 dark:text-slate-400">
                <th className="py-2.5 px-4">{t('status.colPeer')}</th>
                <th className="py-2.5 px-4">{t('status.colState')}</th>
                <th className="py-2.5 px-4">{t('status.colTunnel')}</th>
                <th className="py-2.5 px-4">{t('status.colEndpoint')}</th>
                <th className="py-2.5 px-4">{t('status.colHandshake')}</th>
                <th className="py-2.5 px-4 text-right">{t('status.colTraffic')}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
              {filteredPeers.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-8 px-4 text-center text-slate-500 dark:text-slate-400">
                    {t('status.noPeers')}
                  </td>
                </tr>
              ) : (
                filteredPeers.map((row) => (
                  <tr key={row.client.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/50">
                    <td className="py-3 px-4">
                      <div className="font-medium text-slate-900 dark:text-slate-100">{row.client.name}</div>
                      <div className="text-[11px] text-slate-500 dark:text-slate-400">
                        {row.client.ownerName} ({row.client.ownerEmail})
                      </div>
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      <span
                        className={`inline-flex items-center gap-1.5 px-2 py-0.5 text-[11px] font-semibold rounded-md border ${
                          row.state === 'online'
                            ? 'bg-emerald-50 dark:bg-emerald-950/40 text-emerald-800 dark:text-emerald-300 border-emerald-200 dark:border-emerald-800/70'
                            : row.state === 'idle'
                              ? 'bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300 border-slate-200 dark:border-slate-700'
                              : 'bg-amber-50 dark:bg-amber-950/40 text-amber-800 dark:text-amber-300 border-amber-200 dark:border-amber-800/70'
                        }`}
                      >
                        <span
                          className={`w-1.5 h-1.5 rounded-full ${
                            row.state === 'online'
                              ? 'bg-emerald-600 dark:bg-emerald-400'
                              : row.state === 'idle'
                                ? 'bg-slate-400 dark:bg-slate-500'
                                : 'bg-amber-500 dark:bg-amber-400'
                          }`}
                        />
                        {row.state === 'online'
                          ? t('status.peerOnline')
                          : row.state === 'idle'
                            ? t('status.peerIdle')
                            : t('status.peerDisabled')}
                      </span>
                    </td>
                    <td className="py-3 px-4 font-mono text-[11px] text-slate-700 dark:text-slate-300">
                      <div>{row.client.ipv4Address}</div>
                      {row.client.ipv4RoutedSubnets && (
                        <div className="text-emerald-800 dark:text-emerald-400 font-medium">
                          {row.client.ipv4RoutedSubnets}
                        </div>
                      )}
                      {row.client.ipv6Address && (
                        <div className="text-slate-500 dark:text-slate-400">{row.client.ipv6Address}</div>
                      )}
                      {row.client.ipv6RoutedSubnets && (
                        <div className="text-emerald-800 dark:text-emerald-400 font-medium">
                          {row.client.ipv6RoutedSubnets}
                        </div>
                      )}
                    </td>
                    <td className="py-3 px-4 font-mono text-[11px] text-slate-600 dark:text-slate-400 whitespace-nowrap">
                      {row.endpoint || t('status.noEndpoint')}
                    </td>
                    <td className="py-3 px-4 text-slate-600 dark:text-slate-400 tabular-nums whitespace-nowrap">
                      {formatHandshake(row.latestHandshake)}
                    </td>
                    <td className="py-3 px-4 font-mono text-[11px] text-right tabular-nums whitespace-nowrap">
                      <span className="text-emerald-700 dark:text-emerald-400">↓ {formatBytes(row.transferRx)}</span>
                      <span className="text-slate-300 dark:text-slate-700 mx-1.5">/</span>
                      <span className="text-slate-700 dark:text-slate-300">↑ {formatBytes(row.transferTx)}</span>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Infrastructure & Runtime Details */}
      {status && wg && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          {/* Network, IPv6 & Authentication Health */}
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-4">
            <div className="flex items-center gap-2.5 pb-3 border-b border-slate-200 dark:border-slate-800">
              <ShieldCheck className="w-4 h-4 text-emerald-700 dark:text-emerald-400" />
              <h3 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
                {t('status.networkAuthTitle')}
              </h3>
            </div>

            <dl className="divide-y divide-slate-100 dark:divide-slate-800/80 text-xs">
              <div className="py-2.5 flex items-center justify-between gap-4">
                <dt className="text-slate-500 dark:text-slate-400">{t('status.labelEndpoint')}</dt>
                <dd className="font-mono text-slate-900 dark:text-slate-100 text-right truncate">
                  {wg.endpoint}:{wg.listenPort}
                </dd>
              </div>
              <div className="py-2.5 flex items-center justify-between gap-4">
                <dt className="text-slate-500 dark:text-slate-400">{t('status.labelIpv4')}</dt>
                <dd className="font-mono text-slate-900 dark:text-slate-100">{wg.ipv4Cidr}</dd>
              </div>
              {wg.ipv4DelegationPrefix && (
                <div className="py-2.5 flex items-center justify-between gap-4">
                  <dt className="text-slate-500 dark:text-slate-400">{t('status.labelIpv4Pool')}</dt>
                  <dd className="font-mono text-slate-900 dark:text-slate-100">
                    {wg.ipv4DelegationPrefix} (max /{wg.ipv4DelegationMaxSizePrefix || 24})
                  </dd>
                </div>
              )}
              <div className="py-2.5 flex items-center justify-between gap-4">
                <dt className="text-slate-500 dark:text-slate-400">{t('status.labelIpv6')}</dt>
                <dd className="font-mono text-slate-900 dark:text-slate-100">
                  {wg.ipv6Enabled ? wg.ipv6Cidr : t('status.disabled')}
                </dd>
              </div>
              {wg.ipv6Enabled && (
                <>
                  <div className="py-2.5 flex items-center justify-between gap-4">
                    <dt className="text-slate-500 dark:text-slate-400">{t('status.labelIpv6Pool')}</dt>
                    <dd className="font-mono text-slate-900 dark:text-slate-100">{wg.ipv6DelegationPrefix}</dd>
                  </div>
                  <div className="py-2.5 flex items-center justify-between gap-4">
                    <dt className="text-slate-500 dark:text-slate-400">{t('status.labelNat66')}</dt>
                    <dd className="font-medium text-slate-900 dark:text-slate-100">
                      {wg.ipv6Nat66Enabled ? t('status.enabled') : t('status.disabled')}
                    </dd>
                  </div>
                </>
              )}
              <div className="py-2.5 flex items-center justify-between gap-4">
                <dt className="text-slate-500 dark:text-slate-400">{t('status.labelWan')}</dt>
                <dd className="font-mono text-slate-900 dark:text-slate-100">{wg.wanInterface}</dd>
              </div>
              <div className="py-2.5 flex items-center justify-between gap-4">
                <dt className="text-slate-500 dark:text-slate-400">{t('status.labelWgConf')}</dt>
                <dd className="font-mono text-slate-900 dark:text-slate-100 text-right truncate">
                  {wg.configFileExists ? t('status.filePresent') : t('status.fileMissing')}{' '}
                  <span className="text-slate-400 dark:text-slate-500">({wg.configFilePath})</span>
                </dd>
              </div>
              <div className="py-2.5 flex items-center justify-between gap-4">
                <dt className="text-slate-500 dark:text-slate-400">{t('status.labelLocalAuth')}</dt>
                <dd className="font-medium text-slate-900 dark:text-slate-100">
                  {status.auth.localAuthEnabled ? t('status.enabled') : t('status.disabled')}
                </dd>
              </div>
              <div className="py-2.5 flex items-center justify-between gap-4">
                <dt className="text-slate-500 dark:text-slate-400">{t('status.labelSsoAuth')}</dt>
                <dd className="font-medium text-slate-900 dark:text-slate-100 text-right">
                  {status.auth.ssoEnabled
                    ? `${t('status.enabled')} (${status.auth.ssoProviderName})`
                    : status.auth.oidcConfigured
                      ? `${t('status.disabled')} (${t('status.configured')})`
                      : `${t('status.disabled')} (${t('status.notConfigured')})`}
                </dd>
              </div>
            </dl>
          </div>

          {/* Host & Runtime Environment */}
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-4">
            <div className="flex items-center gap-2.5 pb-3 border-b border-slate-200 dark:border-slate-800">
              <Cpu className="w-4 h-4 text-slate-700 dark:text-slate-300" />
              <h3 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
                {t('status.systemTitle')}
              </h3>
            </div>

            <dl className="divide-y divide-slate-100 dark:divide-slate-800/80 text-xs">
              <div className="py-2.5 flex items-center justify-between gap-4">
                <dt className="text-slate-500 dark:text-slate-400">{t('status.labelHostname')}</dt>
                <dd className="font-mono text-slate-900 dark:text-slate-100">{status.system.hostname}</dd>
              </div>
              <div className="py-2.5 flex items-center justify-between gap-4">
                <dt className="text-slate-500 dark:text-slate-400">{t('status.labelPlatform')}</dt>
                <dd className="font-mono text-slate-900 dark:text-slate-100 text-right">{status.system.platform}</dd>
              </div>
              <div className="py-2.5 flex items-center justify-between gap-4">
                <dt className="text-slate-500 dark:text-slate-400">{t('status.labelNode')}</dt>
                <dd className="font-mono text-slate-900 dark:text-slate-100">{status.system.nodeVersion}</dd>
              </div>
              <div className="py-2.5 flex items-center justify-between gap-4">
                <dt className="text-slate-500 dark:text-slate-400">{t('status.labelAppUptime')}</dt>
                <dd className="font-mono text-slate-900 dark:text-slate-100 tabular-nums">
                  {formatDuration(status.system.processUptimeSeconds)}
                </dd>
              </div>
              <div className="py-2.5 flex items-center justify-between gap-4">
                <dt className="text-slate-500 dark:text-slate-400">{t('status.labelHostUptime')}</dt>
                <dd className="font-mono text-slate-900 dark:text-slate-100 tabular-nums">
                  {formatDuration(status.system.hostUptimeSeconds)}
                </dd>
              </div>
              <div className="py-2.5 flex items-center justify-between gap-4">
                <dt className="text-slate-500 dark:text-slate-400">{t('status.labelLoadAvg')}</dt>
                <dd className="font-mono text-slate-900 dark:text-slate-100 tabular-nums">
                  {status.system.loadAvg.join(' / ')}
                </dd>
              </div>
              <div className="py-2.5 space-y-1.5">
                <div className="flex items-center justify-between gap-4">
                  <dt className="text-slate-500 dark:text-slate-400">{t('status.labelMemory')}</dt>
                  <dd className="font-mono text-slate-900 dark:text-slate-100 tabular-nums">
                    {t('status.memoryUsage', {
                      used: formatBytes(memUsed),
                      total: formatBytes(memTotal),
                      percent: memPercent,
                    })}
                  </dd>
                </div>
                <div className="w-full h-1.5 bg-slate-100 dark:bg-slate-800 rounded-full overflow-hidden">
                  <div
                    className={`h-full rounded-full transition-all ${
                      memPercent > 85 ? 'bg-amber-600 dark:bg-amber-500' : 'bg-emerald-600 dark:bg-emerald-500'
                    }`}
                    style={{ width: `${memPercent}%` }}
                  />
                </div>
              </div>
              <div className="py-2.5 flex items-center justify-between gap-4">
                <dt className="text-slate-500 dark:text-slate-400">{t('status.labelProcessMemory')}</dt>
                <dd className="font-mono text-slate-900 dark:text-slate-100 tabular-nums">
                  {formatBytes(status.system.processRssBytes)}
                </dd>
              </div>
              {status.system.database && (
                <div className="py-2.5 flex items-center justify-between gap-4">
                  <dt className="text-slate-500 dark:text-slate-400">{t('status.labelDatabase')}</dt>
                  <dd className="font-mono text-slate-900 dark:text-slate-100 text-right truncate">
                    {status.system.database.engine === 'mariadb'
                      ? `MariaDB (${status.system.database.mariadbHost}:${status.system.database.mariadbPort}/${status.system.database.mariadbDatabase})`
                      : `SQLite (${status.system.database.sqlitePath})`}
                  </dd>
                </div>
              )}
              <div className="py-2.5 flex items-center justify-between gap-4">
                <dt className="text-slate-500 dark:text-slate-400">{t('status.labelDataDir')}</dt>
                <dd className="font-mono text-slate-700 dark:text-slate-300 text-right truncate">
                  {status.system.dataDir}
                </dd>
              </div>
              <div className="py-2.5 flex items-center justify-between gap-4">
                <dt className="text-slate-500 dark:text-slate-400">{t('status.labelYamlPath')}</dt>
                <dd className="font-mono text-slate-700 dark:text-slate-300 text-right truncate">
                  {status.system.yamlPath}
                </dd>
              </div>
            </dl>
          </div>
        </div>
      )}
    </div>
  );
};
