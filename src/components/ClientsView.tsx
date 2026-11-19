import React, { useMemo, useState } from 'react';
import {
  Check,
  Copy,
  Download,
  Pencil,
  Plus,
  QrCode,
  Search,
  Trash2,
} from 'lucide-react';
import { useI18n } from '../lib/i18n';
import {
  buildClientConfig,
  sanitizeFilename,
  triggerFileDownload,
} from '../lib/wireguard';
import type { ServerSettings, UserProfile, WireGuardClient } from '../types/wireguard';

interface ClientsViewProps {
  mode: 'mine' | 'all';
  clients: WireGuardClient[];
  currentUser: UserProfile;
  allUsers: UserProfile[];
  server: ServerSettings;
  loading: boolean;
  onOpenCreate: () => void;
  onOpenQr: (client: WireGuardClient) => void;
  onOpenEdit: (client: WireGuardClient) => void;
  onToggleEnabled: (client: WireGuardClient, nextEnabled: boolean) => Promise<void>;
  onDelete: (client: WireGuardClient) => Promise<void>;
}

export const ClientsView: React.FC<ClientsViewProps> = ({
  mode,
  clients,
  currentUser,
  allUsers,
  server,
  loading,
  onOpenCreate,
  onOpenQr,
  onOpenEdit,
  onToggleEnabled,
  onDelete,
}) => {
  const { t, formatDate } = useI18n();
  const [searchQuery, setSearchQuery] = useState('');
  const [statusFilter, setStatusFilter] = useState<'all' | 'active' | 'disabled'>('all');
  const [ownerFilter, setOwnerFilter] = useState<string>('all');
  const [copiedKeyId, setCopiedKeyId] = useState<string | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  const filteredClients = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return clients.filter((c) => {
      if (statusFilter === 'active' && !c.enabled) return false;
      if (statusFilter === 'disabled' && c.enabled) return false;
      if (mode === 'all' && ownerFilter !== 'all' && c.ownerId !== ownerFilter) return false;
      if (!q) return true;
      return (
        c.name.toLowerCase().includes(q) ||
        c.ipv4Address.toLowerCase().includes(q) ||
        c.publicKey.toLowerCase().includes(q) ||
        c.ownerEmail.toLowerCase().includes(q) ||
        c.ownerName.toLowerCase().includes(q)
      );
    });
  }, [clients, searchQuery, statusFilter, ownerFilter, mode]);

  const activeCount = useMemo(
    () => clients.filter((c) => c.enabled).length,
    [clients]
  );

  const myActualCount =
    mode === 'mine' ? clients.length : currentUser.connectionCount;
  const quotaReached =
    currentUser.role !== 'admin' && myActualCount >= currentUser.maxConnections;

  const handleCopyKey = async (client: WireGuardClient) => {
    await navigator.clipboard.writeText(client.publicKey);
    setCopiedKeyId(client.id);
    setTimeout(() => setCopiedKeyId(null), 1600);
  };

  const handleDownloadConf = (client: WireGuardClient) => {
    const conf = buildClientConfig(client, server);
    triggerFileDownload(`${sanitizeFilename(client.name)}.conf`, conf);
  };

  const handleToggle = async (client: WireGuardClient) => {
    setBusyId(client.id);
    try {
      await onToggleEnabled(client, !client.enabled);
    } finally {
      setBusyId(null);
    }
  };

  const handleConfirmDelete = async (client: WireGuardClient) => {
    setBusyId(client.id);
    try {
      await onDelete(client);
      setConfirmDeleteId(null);
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="space-y-6">
      {/* 4-column flat summary strip */}
      <div className="bg-white border border-slate-200 rounded-xl grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x divide-slate-200">
        <div className="p-5">
          <div className="text-xs font-medium text-slate-500 mb-1">
            {mode === 'mine' ? t('clients.myQuota') : t('clients.totalClients')}
          </div>
          <div className="font-display text-2xl font-bold text-slate-900 tabular-nums">
            {mode === 'mine'
              ? `${myActualCount} / ${currentUser.maxConnections}`
              : clients.length}
          </div>
          {mode === 'mine' && (
            <div className="mt-2.5 w-full h-1.5 bg-slate-100 rounded-full overflow-hidden">
              <div
                className={`h-full transition-all duration-200 ${
                  quotaReached ? 'bg-amber-600' : 'bg-emerald-700'
                }`}
                style={{
                  width: `${Math.min(
                    100,
                    currentUser.maxConnections > 0
                      ? (myActualCount / currentUser.maxConnections) * 100
                      : 100
                  )}%`,
                }}
              />
            </div>
          )}
        </div>

        <div className="p-5">
          <div className="text-xs font-medium text-slate-500 mb-1">{t('clients.activeConfigs')}</div>
          <div className="font-display text-2xl font-bold text-slate-900 tabular-nums">
            {activeCount}
          </div>
          <div className="text-xs text-slate-500 mt-1 tabular-nums">
            {t('clients.disabledCount', { count: clients.length - activeCount })}
          </div>
        </div>

        <div className="p-5">
          <div className="text-xs font-medium text-slate-500 mb-1">{t('clients.serverEndpoint')}</div>
          <div className="font-mono text-sm font-semibold text-slate-900 truncate mt-1.5">
            {server.endpoint || '—'}:{server.listenPort}
          </div>
          <div className="text-xs text-slate-500 mt-1">
            {t('clients.interfaceMeta', { iface: server.interfaceName, mtu: server.mtu })}
          </div>
        </div>

        <div className="p-5">
          <div className="text-xs font-medium text-slate-500 mb-1">{t('clients.tunnelSubnets')}</div>
          <div className="font-mono text-sm font-semibold text-slate-900 tabular-nums mt-1.5">
            {server.ipv4Cidr}
          </div>
          <div className="text-xs text-slate-500 mt-1 font-mono truncate">
            {server.ipv6Enabled
              ? `${server.ipv6Cidr}${server.ipv6Nat66Enabled ? ' · NAT66' : ''}`
              : `DNS ${server.dns || '—'}`}
          </div>
        </div>
      </div>

      {mode === 'mine' && quotaReached && (
        <div className="bg-amber-50 border border-amber-200 rounded-xl px-5 py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <p className="text-sm text-amber-900">
            {t('clients.quotaReached', { limit: currentUser.maxConnections })}
          </p>
        </div>
      )}

      {/* Filter & Search Toolbar */}
      <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="p-4 border-b border-slate-200 flex flex-col md:flex-row md:items-center justify-between gap-3">
          <div className="flex flex-col sm:flex-row sm:items-center gap-3 flex-1">
            <div className="relative flex-1 max-w-sm">
              <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="search"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder={
                  mode === 'all' ? t('clients.searchAll') : t('clients.searchMine')
                }
                className="w-full pl-9 pr-3 py-1.5 text-sm border border-slate-200 rounded-lg focus:outline-none focus:border-emerald-700"
              />
            </div>

            <div className="inline-flex items-center gap-1 p-1 bg-slate-100 rounded-lg shrink-0">
              {(
                [
                  { id: 'all', label: t('clients.filterAll') },
                  { id: 'active', label: t('clients.filterActive') },
                  { id: 'disabled', label: t('clients.filterDisabled') },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setStatusFilter(tab.id)}
                  className={`px-3 py-1 text-xs font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
                    statusFilter === tab.id
                      ? 'bg-white text-slate-900 shadow-sm'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            {mode === 'all' && (
              <select
                value={ownerFilter}
                onChange={(e) => setOwnerFilter(e.target.value)}
                aria-label={t('clients.filterByOwner')}
                className="px-3 py-1.5 text-xs font-medium text-slate-700 border border-slate-200 rounded-lg bg-white focus:outline-none focus:border-emerald-700"
              >
                <option value="all">{t('clients.allUsers', { count: allUsers.length })}</option>
                {allUsers.map((u) => (
                  <option key={u.uid} value={u.uid}>
                    {u.displayName} ({u.email})
                  </option>
                ))}
              </select>
            )}
          </div>

          <button
            type="button"
            onClick={onOpenCreate}
            disabled={mode === 'mine' && quotaReached}
            className="inline-flex items-center justify-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-emerald-700 rounded-lg hover:bg-emerald-800 disabled:opacity-45 disabled:cursor-not-allowed transition-colors cursor-pointer whitespace-nowrap shrink-0"
          >
            <Plus className="w-4 h-4" />
            <span>{t('clients.newConnection')}</span>
          </button>
        </div>

        {/* Loading Skeleton */}
        {loading ? (
          <div className="divide-y divide-slate-200">
            {[1, 2, 3].map((row) => (
              <div key={row} className="p-4 flex items-center justify-between gap-4">
                <div className="space-y-2 flex-1">
                  <div className="h-4 w-48 bg-slate-100 rounded" />
                  <div className="h-3 w-72 bg-slate-100 rounded" />
                </div>
                <div className="h-8 w-36 bg-slate-100 rounded" />
              </div>
            ))}
          </div>
        ) : filteredClients.length === 0 ? (
          <div className="p-12 text-center">
            <h3 className="font-display text-base font-semibold text-slate-900 mb-1">
              {clients.length === 0 ? t('clients.emptyTitle') : t('clients.noMatchTitle')}
            </h3>
            <p className="text-sm text-slate-500 max-w-md mx-auto mb-5">
              {clients.length === 0
                ? t('clients.emptyDescription')
                : t('clients.noMatchDescription')}
            </p>
            {clients.length === 0 && !(mode === 'mine' && quotaReached) && (
              <button
                type="button"
                onClick={onOpenCreate}
                className="inline-flex items-center gap-2 px-4 py-2 text-sm font-semibold text-white bg-emerald-700 rounded-lg hover:bg-emerald-800 transition-colors cursor-pointer whitespace-nowrap"
              >
                <Plus className="w-4 h-4" />
                <span>{t('clients.createFirst')}</span>
              </button>
            )}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500">
                  <th className="py-3 px-4">{t('clients.colDevice')}</th>
                  {mode === 'all' && <th className="py-3 px-4">{t('clients.colUser')}</th>}
                  <th className="py-3 px-4">{t('clients.colTunnelIp')}</th>
                  <th className="py-3 px-4">{t('clients.colPublicKey')}</th>
                  <th className="py-3 px-4">{t('clients.colStatus')}</th>
                  <th className="py-3 px-4 text-right">{t('clients.colActions')}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 text-sm">
                {filteredClients.map((client) => {
                  const isBusy = busyId === client.id;
                  const isConfirmingDelete = confirmDeleteId === client.id;

                  return (
                    <tr key={client.id} className="hover:bg-slate-50/70 transition-colors">
                      <td className="py-3.5 px-4 align-middle">
                        <div className="font-medium text-slate-900">{client.name}</div>
                        <div className="text-xs text-slate-500 mt-0.5 flex items-center gap-1.5 flex-wrap">
                          <span>{t('clients.createdAt', { date: formatDate(client.createdAt) })}</span>
                          {client.notes && (
                            <>
                              <span aria-hidden="true">·</span>
                              <span className="truncate max-w-[220px]">{client.notes}</span>
                            </>
                          )}
                        </div>
                      </td>

                      {mode === 'all' && (
                        <td className="py-3.5 px-4 align-middle">
                          <div className="text-slate-900 font-medium">{client.ownerName}</div>
                          <div className="text-xs text-slate-500">{client.ownerEmail}</div>
                        </td>
                      )}

                      <td className="py-3.5 px-4 align-middle font-mono text-xs text-slate-900 tabular-nums whitespace-nowrap">
                        <div>{client.ipv4Address}</div>
                        {server.ipv6Enabled && client.ipv6Address && (
                          <div className="text-slate-500 mt-0.5">{client.ipv6Address}</div>
                        )}
                        {server.ipv6Enabled && client.ipv6RoutedSubnets && (
                          <div className="text-emerald-800 mt-0.5">
                            {t('clients.subnetPrefix', { subnets: client.ipv6RoutedSubnets })}
                          </div>
                        )}
                      </td>

                      <td className="py-3.5 px-4 align-middle">
                        <div className="inline-flex items-center gap-1.5 font-mono text-xs text-slate-600">
                          <span>{client.publicKey.slice(0, 12)}...{client.publicKey.slice(-4)}</span>
                          <button
                            type="button"
                            onClick={() => handleCopyKey(client)}
                            title={t('clients.copyPublicKey')}
                            aria-label={t('clients.copyPublicKey')}
                            className="p-1 text-slate-400 hover:text-slate-800 rounded transition-colors cursor-pointer"
                          >
                            {copiedKeyId === client.id ? (
                              <Check className="w-3.5 h-3.5 text-emerald-700" />
                            ) : (
                              <Copy className="w-3.5 h-3.5" />
                            )}
                          </button>
                        </div>
                      </td>

                      <td className="py-3.5 px-4 align-middle whitespace-nowrap">
                        <div className="inline-flex items-center gap-2.5">
                          <button
                            type="button"
                            role="switch"
                            aria-checked={client.enabled}
                            aria-label={
                              client.enabled
                                ? t('clients.disableAction', { name: client.name })
                                : t('clients.enableAction', { name: client.name })
                            }
                            disabled={isBusy}
                            onClick={() => handleToggle(client)}
                            className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full transition-colors cursor-pointer disabled:opacity-50 ${
                              client.enabled ? 'bg-emerald-700' : 'bg-slate-300'
                            }`}
                          >
                            <span
                              className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition-transform ${
                                client.enabled ? 'translate-x-4.5' : 'translate-x-1'
                              }`}
                            />
                          </button>
                          <span
                            className={`text-xs font-medium ${
                              client.enabled ? 'text-emerald-800' : 'text-slate-500'
                            }`}
                          >
                            {client.enabled ? t('clients.statusActive') : t('clients.statusDisabled')}
                          </span>
                        </div>
                      </td>

                      <td className="py-3.5 px-4 align-middle text-right whitespace-nowrap">
                        {isConfirmingDelete ? (
                          <div className="inline-flex items-center gap-2">
                            <span className="text-xs text-red-700 font-medium">{t('clients.confirmDelete')}</span>
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => handleConfirmDelete(client)}
                              className="px-2.5 py-1 text-xs font-semibold text-white bg-red-600 rounded hover:bg-red-700 cursor-pointer"
                            >
                              {t('clients.yes')}
                            </button>
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => setConfirmDeleteId(null)}
                              className="px-2.5 py-1 text-xs font-medium text-slate-700 bg-slate-100 rounded hover:bg-slate-200 cursor-pointer"
                            >
                              {t('clients.no')}
                            </button>
                          </div>
                        ) : (
                          <div className="inline-flex items-center gap-1">
                            <button
                              type="button"
                              onClick={() => onOpenQr(client)}
                              title={t('clients.showQrTitle')}
                              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:text-slate-900 hover:bg-slate-100 rounded-lg transition-colors cursor-pointer"
                            >
                              <QrCode className="w-3.5 h-3.5" />
                              <span className="hidden xl:inline">QR</span>
                            </button>
                            <button
                              type="button"
                              onClick={() => handleDownloadConf(client)}
                              title={t('clients.downloadConfTitle')}
                              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:text-slate-900 hover:bg-slate-100 rounded-lg transition-colors cursor-pointer"
                            >
                              <Download className="w-3.5 h-3.5" />
                              <span className="hidden xl:inline">.conf</span>
                            </button>
                            <button
                              type="button"
                              onClick={() => onOpenEdit(client)}
                              title={t('clients.editTitle')}
                              aria-label={t('clients.editTitle')}
                              className="p-1.5 text-slate-500 hover:text-slate-900 hover:bg-slate-100 rounded-lg transition-colors cursor-pointer"
                            >
                              <Pencil className="w-3.5 h-3.5" />
                            </button>
                            <button
                              type="button"
                              onClick={() => setConfirmDeleteId(client.id)}
                              title={t('clients.deleteTitle')}
                              aria-label={t('clients.deleteTitle')}
                              className="p-1.5 text-slate-500 hover:text-red-700 hover:bg-red-50 rounded-lg transition-colors cursor-pointer"
                            >
                              <Trash2 className="w-3.5 h-3.5" />
                            </button>
                          </div>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
