import React, { useCallback, useEffect, useState } from 'react';
import { QRCodeSVG } from 'qrcode.react';
import {
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  Download,
  Globe,
  Info,
  Pencil,
  Plus,
  QrCode,
  RefreshCw,
  RotateCw,
  ShieldCheck,
  Terminal,
  Trash2,
  X,
} from 'lucide-react';
import {
  adminApplyGateways,
  adminCreateGateway,
  adminDeleteGateway,
  adminFetchGateways,
  adminRotateGatewayKeys,
  adminUpdateGateway,
} from '../lib/api';
import { useI18n } from '../lib/i18n';
import { sanitizeFilename, triggerFileDownload } from '../lib/wireguard';
import type { InternetGateway, ServerSettings } from '../types/wireguard';

interface GatewaysViewProps {
  server: ServerSettings;
  onGatewaysChanged?: () => void | Promise<void>;
}

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let val = bytes;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx += 1;
  }
  return `${val >= 10 || idx === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[idx]}`;
}

export const GatewaysView: React.FC<GatewaysViewProps> = ({
  server,
  onGatewaysChanged,
}) => {
  const { t } = useI18n();
  const [gateways, setGateways] = useState<InternetGateway[]>([]);
  const [routingScript, setRoutingScript] = useState('');
  const [runtimeEnabled, setRuntimeEnabled] = useState(false);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Create form state
  const [newName, setNewName] = useState('');
  const [newDescription, setNewDescription] = useState('');
  const [newWanInterface, setNewWanInterface] = useState('eth0');
  const [newListenPort, setNewListenPort] = useState('');
  const [newMtu, setNewMtu] = useState(server.mtu || 1420);
  const [newKeepalive, setNewKeepalive] = useState(25);
  const [newIncludeMasquerade, setNewIncludeMasquerade] = useState(true);
  const [creating, setCreating] = useState(false);

  // Edit / confirm / modal state
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editName, setEditName] = useState('');
  const [editDescription, setEditDescription] = useState('');
  const [editWanInterface, setEditWanInterface] = useState('eth0');
  const [editListenPort, setEditListenPort] = useState(51821);
  const [editMtu, setEditMtu] = useState(1420);
  const [editKeepalive, setEditKeepalive] = useState(25);
  const [editIncludeMasquerade, setEditIncludeMasquerade] = useState(true);

  const [busyId, setBusyId] = useState<string | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [confirmRotateId, setConfirmRotateId] = useState<string | null>(null);
  const [configModalGw, setConfigModalGw] = useState<InternetGateway | null>(null);
  const [copiedModal, setCopiedModal] = useState(false);

  // Script preview / apply
  const [showScript, setShowScript] = useState(false);
  const [copiedScript, setCopiedScript] = useState(false);
  const [applying, setApplying] = useState(false);

  const loadGateways = useCallback(
    async (silent = false) => {
      if (silent) {
        setRefreshing(true);
      } else {
        setLoading(true);
      }
      setError(null);
      try {
        const res = await adminFetchGateways();
        setGateways(res.gateways);
        setRoutingScript(res.routingScript);
        setRuntimeEnabled(res.runtimeEnabled);
        setConfigModalGw((prev) =>
          prev ? res.gateways.find((g) => g.id === prev.id) || null : null
        );
      } catch (err) {
        setError(err instanceof Error ? err.message : t('gateways.errLoad'));
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [t]
  );

  useEffect(() => {
    void loadGateways(false);
  }, [loadGateways]);

  const notifyParent = async () => {
    if (onGatewaysChanged) {
      await onGatewaysChanged();
    }
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmedName = newName.trim();
    if (trimmedName.length < 2) {
      setError(t('gateways.errNameShort'));
      return;
    }
    setCreating(true);
    setError(null);
    setNotice(null);
    try {
      const parsedPort = newListenPort.trim() ? Number(newListenPort.trim()) : null;
      const res = await adminCreateGateway({
        name: trimmedName,
        description: newDescription.trim(),
        gatewayWanInterface: newWanInterface.trim() || 'eth0',
        listenPort: parsedPort && Number.isFinite(parsedPort) ? parsedPort : null,
        mtu: newMtu,
        persistentKeepalive: newKeepalive,
        includeMasqueradeHook: newIncludeMasquerade,
      });
      setRoutingScript(res.routingScript);
      setNewName('');
      setNewDescription('');
      setNewListenPort('');
      setNewWanInterface('eth0');
      setNewMtu(server.mtu || 1420);
      setNewKeepalive(25);
      setNewIncludeMasquerade(true);
      setNotice(t('gateways.noticeCreated', { name: res.gateway.name }));
      await loadGateways(true);
      setConfigModalGw(res.gateway);
      await notifyParent();
    } catch (err) {
      setError(err instanceof Error ? err.message : t('gateways.errCreate'));
    } finally {
      setCreating(false);
    }
  };

  const startEdit = (gw: InternetGateway) => {
    setEditingId(gw.id);
    setEditName(gw.name);
    setEditDescription(gw.description);
    setEditWanInterface(gw.gatewayWanInterface || 'eth0');
    setEditListenPort(gw.listenPort);
    setEditMtu(gw.mtu);
    setEditKeepalive(gw.persistentKeepalive);
    setEditIncludeMasquerade(gw.includeMasqueradeHook);
    setConfirmDeleteId(null);
    setConfirmRotateId(null);
    setError(null);
  };

  const handleSaveEdit = async (gw: InternetGateway) => {
    if (editName.trim().length < 2) {
      setError(t('gateways.errNameShort'));
      return;
    }
    setBusyId(gw.id);
    setError(null);
    setNotice(null);
    try {
      const res = await adminUpdateGateway(gw.id, {
        name: editName.trim(),
        description: editDescription.trim(),
        gatewayWanInterface: editWanInterface.trim() || 'eth0',
        listenPort: editListenPort,
        mtu: editMtu,
        persistentKeepalive: editKeepalive,
        includeMasqueradeHook: editIncludeMasquerade,
      });
      setRoutingScript(res.routingScript);
      setEditingId(null);
      setNotice(t('gateways.noticeUpdated', { name: res.gateway.name }));
      await loadGateways(true);
      await notifyParent();
    } catch (err) {
      setError(err instanceof Error ? err.message : t('gateways.errUpdate'));
    } finally {
      setBusyId(null);
    }
  };

  const handleToggleEnabled = async (gw: InternetGateway) => {
    setBusyId(gw.id);
    setError(null);
    setNotice(null);
    try {
      const res = await adminUpdateGateway(gw.id, { enabled: !gw.enabled });
      setRoutingScript(res.routingScript);
      setNotice(
        res.gateway.enabled
          ? t('gateways.noticeEnabled', { name: res.gateway.name })
          : t('gateways.noticeDisabled', { name: res.gateway.name })
      );
      await loadGateways(true);
      await notifyParent();
    } catch (err) {
      setError(err instanceof Error ? err.message : t('gateways.errUpdate'));
    } finally {
      setBusyId(null);
    }
  };

  const handleRotateKeys = async (gw: InternetGateway) => {
    setBusyId(gw.id);
    setError(null);
    setNotice(null);
    try {
      const res = await adminRotateGatewayKeys(gw.id);
      setRoutingScript(res.routingScript);
      setConfirmRotateId(null);
      setNotice(t('gateways.noticeKeysRotated', { name: res.gateway.name }));
      await loadGateways(true);
      setConfigModalGw(res.gateway);
    } catch (err) {
      setError(err instanceof Error ? err.message : t('gateways.errRotate'));
    } finally {
      setBusyId(null);
    }
  };

  const handleDelete = async (gw: InternetGateway) => {
    setBusyId(gw.id);
    setError(null);
    setNotice(null);
    try {
      const res = await adminDeleteGateway(gw.id);
      setRoutingScript(res.routingScript);
      setConfirmDeleteId(null);
      setNotice(t('gateways.noticeDeleted', { name: gw.name }));
      await loadGateways(true);
      await notifyParent();
    } catch (err) {
      setError(err instanceof Error ? err.message : t('gateways.errDelete'));
    } finally {
      setBusyId(null);
    }
  };

  const handleApplyAll = async () => {
    setApplying(true);
    setError(null);
    setNotice(null);
    try {
      const res = await adminApplyGateways();
      setRoutingScript(res.routingScript);
      setRuntimeEnabled(res.runtimeEnabled);
      if (res.applied) {
        setNotice(t('gateways.noticeApplied'));
      } else if (res.runtimeError) {
        setNotice(t('gateways.noticeControlPlane', { detail: res.runtimeError }));
      } else {
        setNotice(t('gateways.noticeControlPlaneSimple'));
      }
      await loadGateways(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : t('gateways.errApply'));
    } finally {
      setApplying(false);
    }
  };

  const handleDownloadConf = (gw: InternetGateway) => {
    triggerFileDownload(`${sanitizeFilename(gw.name)}-gateway.conf`, gw.configText);
  };

  const handleCopyModalConfig = async () => {
    if (!configModalGw) return;
    await navigator.clipboard.writeText(configModalGw.configText);
    setCopiedModal(true);
    setTimeout(() => setCopiedModal(false), 1800);
  };

  const handleCopyScript = async () => {
    await navigator.clipboard.writeText(routingScript);
    setCopiedScript(true);
    setTimeout(() => setCopiedScript(false), 1800);
  };

  const handleDownloadScript = () => {
    triggerFileDownload('wiregate-gateway-routing.sh', routingScript);
  };

  const enabledCount = gateways.filter((g) => g.enabled).length;
  const connectedCount = gateways.filter((g) => g.enabled && g.runtime?.connected).length;
  const totalEffectiveClients = gateways.reduce((acc, g) => acc + g.effectiveClientCount, 0);

  return (
    <div className="space-y-6">
      {/* 4-column flat summary strip */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x divide-slate-200 dark:divide-slate-800">
        <div className="p-5">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400 mb-1">
            {t('gateways.summaryTotal')}
          </div>
          <div className="font-display text-2xl font-bold text-slate-900 dark:text-slate-100 tabular-nums">
            {gateways.length}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 mt-1 tabular-nums">
            {t('gateways.summaryEnabledCount', { count: enabledCount })}
          </div>
        </div>

        <div className="p-5">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400 mb-1">
            {t('gateways.summaryConnected')}
          </div>
          <div className="font-display text-2xl font-bold text-slate-900 dark:text-slate-100 tabular-nums">
            {runtimeEnabled ? connectedCount : '—'}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            {runtimeEnabled ? t('gateways.runtimeActive') : t('gateways.runtimePreview')}
          </div>
        </div>

        <div className="p-5">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400 mb-1">
            {t('gateways.summaryAssignedClients')}
          </div>
          <div className="font-display text-2xl font-bold text-slate-900 dark:text-slate-100 tabular-nums">
            {totalEffectiveClients}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            {t('gateways.summaryAssignedHint')}
          </div>
        </div>

        <div className="p-5">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400 mb-1">
            {t('gateways.summaryRoutingMode')}
          </div>
          <div className="font-mono text-sm font-semibold text-emerald-700 dark:text-emerald-400 mt-1.5">
            {t('gateways.summaryRoutingValue')}
          </div>
          <div className="text-xs text-slate-500 dark:text-slate-400 mt-1">
            {t('gateways.summaryRoutingHint')}
          </div>
        </div>
      </div>

      {/* How it works info card */}
      <div className="bg-emerald-50/70 dark:bg-emerald-950/30 border border-emerald-200 dark:border-emerald-800/70 rounded-xl p-4 sm:p-5 flex items-start gap-3">
        <Info className="w-5 h-5 text-emerald-700 dark:text-emerald-400 shrink-0 mt-0.5" />
        <div className="space-y-1 text-xs sm:text-sm text-emerald-950 dark:text-emerald-200 leading-relaxed">
          <div className="font-semibold">{t('gateways.infoTitle')}</div>
          <p>{t('gateways.infoDesc')}</p>
          <p className="text-xs text-emerald-900/85 dark:text-emerald-300/85">
            {t('gateways.infoPrecedence')}
          </p>
        </div>
      </div>

      {error && (
        <div className="bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900/70 rounded-xl p-3.5 text-sm text-red-800 dark:text-red-200">
          {error}
        </div>
      )}
      {notice && (
        <div className="bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-800/70 rounded-xl p-3.5 text-sm text-emerald-900 dark:text-emerald-200">
          {notice}
        </div>
      )}

      {/* Create New Gateway Card */}
      <form
        onSubmit={handleCreate}
        className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 sm:p-6 space-y-4"
      >
        <div className="pb-3 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
              {t('gateways.createTitle')}
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              {t('gateways.createDesc')}
            </p>
          </div>
          <button
            type="button"
            onClick={() => void loadGateways(true)}
            disabled={refreshing}
            className="self-start sm:self-auto inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-lg hover:bg-slate-50 dark:hover:bg-slate-700 disabled:opacity-50 transition-colors cursor-pointer whitespace-nowrap"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${refreshing ? 'animate-spin' : ''}`} />
            <span>{t('gateways.refresh')}</span>
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
          <div className="md:col-span-4">
            <label
              htmlFor="gw-name"
              className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1"
            >
              {t('gateways.nameLabel')}
            </label>
            <input
              id="gw-name"
              type="text"
              required
              minLength={2}
              maxLength={64}
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
              placeholder={t('gateways.namePlaceholder')}
              className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
            />
          </div>

          <div className="md:col-span-5">
            <label
              htmlFor="gw-desc"
              className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1"
            >
              {t('gateways.descLabel')}
            </label>
            <input
              id="gw-desc"
              type="text"
              maxLength={240}
              value={newDescription}
              onChange={(e) => setNewDescription(e.target.value)}
              placeholder={t('gateways.descPlaceholder')}
              className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
            />
          </div>

          <div className="md:col-span-3">
            <label
              htmlFor="gw-wan"
              className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1"
            >
              {t('gateways.wanInterfaceLabel')}
            </label>
            <input
              id="gw-wan"
              type="text"
              maxLength={15}
              value={newWanInterface}
              onChange={(e) => setNewWanInterface(e.target.value)}
              placeholder="eth0"
              className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
            />
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          <div>
            <label
              htmlFor="gw-port"
              className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1"
            >
              {t('gateways.listenPortLabel')}
            </label>
            <input
              id="gw-port"
              type="number"
              min={1024}
              max={65535}
              value={newListenPort}
              onChange={(e) => setNewListenPort(e.target.value)}
              placeholder={t('gateways.listenPortAuto')}
              className="w-full px-3 py-2 text-sm font-mono tabular-nums bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
            />
          </div>

          <div>
            <label
              htmlFor="gw-mtu"
              className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1"
            >
              {t('gateways.mtuLabel')}
            </label>
            <input
              id="gw-mtu"
              type="number"
              min={1280}
              max={1500}
              value={newMtu}
              onChange={(e) => setNewMtu(Number(e.target.value))}
              className="w-full px-3 py-2 text-sm font-mono tabular-nums bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
            />
          </div>

          <div>
            <label
              htmlFor="gw-keepalive"
              className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1"
            >
              {t('gateways.keepaliveLabel')}
            </label>
            <input
              id="gw-keepalive"
              type="number"
              min={0}
              max={300}
              value={newKeepalive}
              onChange={(e) => setNewKeepalive(Number(e.target.value))}
              className="w-full px-3 py-2 text-sm font-mono tabular-nums bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
            />
          </div>
        </div>

        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pt-1">
          <label className="inline-flex items-start gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              checked={newIncludeMasquerade}
              onChange={(e) => setNewIncludeMasquerade(e.target.checked)}
              className="mt-0.5 w-4 h-4 rounded border-slate-300 dark:border-slate-600 text-emerald-700 dark:text-emerald-500 focus:ring-emerald-600"
            />
            <span>{t('gateways.includeMasqueradeLabel')}</span>
          </label>

          <button
            type="submit"
            disabled={creating}
            className="inline-flex items-center justify-center gap-2 px-4 py-2 text-sm font-semibold text-white bg-emerald-700 dark:bg-emerald-600 rounded-lg hover:bg-emerald-800 dark:hover:bg-emerald-500 disabled:opacity-50 transition-colors cursor-pointer whitespace-nowrap shrink-0"
          >
            <Plus className="w-4 h-4" />
            <span>{creating ? t('gateways.creating') : t('gateways.createButton')}</span>
          </button>
        </div>
      </form>

      {/* Configured Gateways List */}
      <div className="space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
              {t('gateways.listTitle', { count: gateways.length })}
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              {t('gateways.listDesc')}
            </p>
          </div>
          <button
            type="button"
            onClick={handleApplyAll}
            disabled={applying}
            className="self-start sm:self-auto inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-white bg-slate-900 dark:bg-slate-100 dark:text-slate-900 rounded-lg hover:bg-slate-800 dark:hover:bg-white disabled:opacity-50 transition-colors cursor-pointer whitespace-nowrap"
          >
            <ShieldCheck className="w-3.5 h-3.5" />
            <span>{applying ? t('gateways.applying') : t('gateways.applyNow')}</span>
          </button>
        </div>

        {loading ? (
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-8 text-center text-sm text-slate-500 dark:text-slate-400">
            {t('gateways.loading')}
          </div>
        ) : gateways.length === 0 ? (
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-10 text-center space-y-2">
            <Globe className="w-8 h-8 text-slate-300 dark:text-slate-700 mx-auto" />
            <h3 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
              {t('gateways.emptyTitle')}
            </h3>
            <p className="text-sm text-slate-500 dark:text-slate-400 max-w-lg mx-auto">
              {t('gateways.emptyDesc')}
            </p>
          </div>
        ) : (
          <div className="space-y-4">
            {gateways.map((gw) => {
              const isBusy = busyId === gw.id;
              const isEditing = editingId === gw.id;
              const isConfirmDelete = confirmDeleteId === gw.id;
              const isConfirmRotate = confirmRotateId === gw.id;
              const rt = gw.runtime;

              let statusBadgeClass =
                'bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-400 border-slate-200 dark:border-slate-700';
              let statusLabel = t('gateways.statusDisabled');
              if (gw.enabled) {
                if (rt?.connected) {
                  statusBadgeClass =
                    'bg-emerald-50 dark:bg-emerald-950/50 text-emerald-800 dark:text-emerald-300 border-emerald-200 dark:border-emerald-800/70';
                  statusLabel = t('gateways.statusConnected');
                } else if (rt?.interfaceUp) {
                  statusBadgeClass =
                    'bg-amber-50 dark:bg-amber-950/50 text-amber-800 dark:text-amber-300 border-amber-200 dark:border-amber-800/70';
                  statusLabel = t('gateways.statusWaiting');
                } else {
                  statusBadgeClass =
                    'bg-sky-50 dark:bg-sky-950/50 text-sky-800 dark:text-sky-300 border-sky-200 dark:border-sky-800/70';
                  statusLabel = runtimeEnabled
                    ? t('gateways.statusOffline')
                    : t('gateways.statusConfigured');
                }
              }

              return (
                <div
                  key={gw.id}
                  className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4"
                >
                  <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-4">
                    <div className="space-y-2 min-w-0">
                      <div className="flex flex-wrap items-center gap-2.5">
                        <Globe className="w-4 h-4 text-emerald-700 dark:text-emerald-400 shrink-0" />
                        <h3 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                          {gw.name}
                        </h3>
                        <span
                          className={`inline-flex items-center px-2 py-0.5 text-[11px] font-semibold border rounded-md ${statusBadgeClass}`}
                        >
                          {statusLabel}
                        </span>
                        <button
                          type="button"
                          role="switch"
                          aria-checked={gw.enabled}
                          aria-label={
                            gw.enabled
                              ? t('gateways.disableAria', { name: gw.name })
                              : t('gateways.enableAria', { name: gw.name })
                          }
                          disabled={isBusy}
                          onClick={() => void handleToggleEnabled(gw)}
                          className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full transition-colors cursor-pointer disabled:opacity-50 ${
                            gw.enabled
                              ? 'bg-emerald-700 dark:bg-emerald-600'
                              : 'bg-slate-300 dark:bg-slate-700'
                          }`}
                        >
                          <span
                            className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition-transform ${
                              gw.enabled ? 'translate-x-4.5' : 'translate-x-1'
                            }`}
                          />
                        </button>
                      </div>

                      {gw.description && !isEditing && (
                        <p className="text-xs text-slate-600 dark:text-slate-400">
                          {gw.description}
                        </p>
                      )}

                      {/* Technical Metadata */}
                      <div className="flex flex-wrap items-center gap-1.5 text-[11px] font-mono">
                        <span className="px-2 py-0.5 bg-slate-100 dark:bg-slate-800 text-slate-800 dark:text-slate-200 border border-slate-200 dark:border-slate-700 rounded-md">
                          {gw.interfaceName}
                        </span>
                        <span className="px-2 py-0.5 bg-slate-100 dark:bg-slate-800 text-slate-800 dark:text-slate-200 border border-slate-200 dark:border-slate-700 rounded-md tabular-nums">
                          UDP {gw.listenPort}
                        </span>
                        <span className="px-2 py-0.5 bg-slate-100 dark:bg-slate-800 text-slate-800 dark:text-slate-200 border border-slate-200 dark:border-slate-700 rounded-md tabular-nums">
                          {t('gateways.routingTableBadge', { table: gw.routingTable })}
                        </span>
                        <span className="px-2 py-0.5 bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300 border border-slate-200 dark:border-slate-700 rounded-md tabular-nums">
                          {gw.tunnelServerIpv4} ↔ {gw.tunnelClientIpv4}
                        </span>
                        {server.ipv6Enabled && (
                          <span className="px-2 py-0.5 bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300 border border-slate-200 dark:border-slate-700 rounded-md tabular-nums">
                            {gw.tunnelServerIpv6} ↔ {gw.tunnelClientIpv6}
                          </span>
                        )}
                        <span className="px-2 py-0.5 bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-400 border border-slate-200 dark:border-slate-700 rounded-md">
                          WAN: {gw.gatewayWanInterface}
                        </span>
                      </div>

                      {/* Assignment Counters & Live Runtime */}
                      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-600 dark:text-slate-400 pt-0.5">
                        <span className="tabular-nums">
                          {t('gateways.assignedSummary', {
                            groups: gw.assignedGroupCount,
                            users: gw.assignedUserCount,
                            clients: gw.assignedClientCount,
                            effective: gw.effectiveClientCount,
                          })}
                        </span>
                        {rt?.connected && rt.endpoint && (
                          <span className="font-mono text-emerald-800 dark:text-emerald-400 tabular-nums">
                            {rt.endpoint} · RX {formatBytes(rt.transferRx)} / TX{' '}
                            {formatBytes(rt.transferTx)}
                          </span>
                        )}
                      </div>
                    </div>

                    {/* Action Buttons */}
                    {!isEditing && (
                      <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                        {isConfirmDelete ? (
                          <div className="inline-flex flex-wrap items-center gap-2 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900/70 rounded-lg px-3 py-1.5">
                            <span className="text-xs text-red-800 dark:text-red-200 font-medium">
                              {t('gateways.confirmDeleteText')}
                            </span>
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => void handleDelete(gw)}
                              className="px-2 py-1 text-xs font-semibold text-white bg-red-600 hover:bg-red-700 rounded cursor-pointer"
                            >
                              {t('gateways.yesDelete')}
                            </button>
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => setConfirmDeleteId(null)}
                              className="px-2 py-1 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded cursor-pointer"
                            >
                              {t('gateways.cancel')}
                            </button>
                          </div>
                        ) : isConfirmRotate ? (
                          <div className="inline-flex flex-wrap items-center gap-2 bg-amber-50 dark:bg-amber-950/40 border border-amber-200 dark:border-amber-800/70 rounded-lg px-3 py-1.5">
                            <span className="text-xs text-amber-900 dark:text-amber-200 font-medium">
                              {t('gateways.confirmRotateText')}
                            </span>
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => void handleRotateKeys(gw)}
                              className="px-2 py-1 text-xs font-semibold text-white bg-amber-700 hover:bg-amber-800 rounded cursor-pointer"
                            >
                              {t('gateways.yesRotate')}
                            </button>
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => setConfirmRotateId(null)}
                              className="px-2 py-1 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded cursor-pointer"
                            >
                              {t('gateways.cancel')}
                            </button>
                          </div>
                        ) : (
                          <>
                            <button
                              type="button"
                              onClick={() => {
                                setConfigModalGw(gw);
                                setCopiedModal(false);
                              }}
                              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-semibold text-emerald-800 dark:text-emerald-300 bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-800/70 rounded-lg hover:bg-emerald-100 dark:hover:bg-emerald-900/50 transition-colors cursor-pointer whitespace-nowrap"
                            >
                              <QrCode className="w-3.5 h-3.5" />
                              <span>{t('gateways.showConfig')}</span>
                            </button>
                            <button
                              type="button"
                              onClick={() => handleDownloadConf(gw)}
                              title={t('gateways.downloadConf')}
                              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-lg hover:bg-slate-50 dark:hover:bg-slate-700 transition-colors cursor-pointer whitespace-nowrap"
                            >
                              <Download className="w-3.5 h-3.5" />
                              <span>.conf</span>
                            </button>
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => startEdit(gw)}
                              title={t('gateways.editButton')}
                              aria-label={t('gateways.editButton')}
                              className="p-1.5 text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-lg transition-colors cursor-pointer"
                            >
                              <Pencil className="w-4 h-4" />
                            </button>
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => {
                                setConfirmRotateId(gw.id);
                                setConfirmDeleteId(null);
                              }}
                              title={t('gateways.rotateKeysButton')}
                              aria-label={t('gateways.rotateKeysButton')}
                              className="p-1.5 text-slate-500 dark:text-slate-400 hover:text-amber-700 dark:hover:text-amber-400 hover:bg-amber-50 dark:hover:bg-amber-950/40 rounded-lg transition-colors cursor-pointer"
                            >
                              <RotateCw className="w-4 h-4" />
                            </button>
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => {
                                setConfirmDeleteId(gw.id);
                                setConfirmRotateId(null);
                              }}
                              title={t('gateways.deleteButton')}
                              aria-label={t('gateways.deleteButton')}
                              className="p-1.5 text-slate-400 dark:text-slate-500 hover:text-red-700 dark:hover:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40 rounded-lg transition-colors cursor-pointer"
                            >
                              <Trash2 className="w-4 h-4" />
                            </button>
                          </>
                        )}
                      </div>
                    )}
                  </div>

                  {/* Inline Edit Form */}
                  {isEditing && (
                    <div className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-3">
                      <div className="grid grid-cols-1 md:grid-cols-12 gap-3">
                        <div className="md:col-span-4">
                          <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                            {t('gateways.nameLabel')}
                          </label>
                          <input
                            type="text"
                            maxLength={64}
                            value={editName}
                            onChange={(e) => setEditName(e.target.value)}
                            className="w-full px-3 py-1.5 text-sm bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                          />
                        </div>
                        <div className="md:col-span-5">
                          <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                            {t('gateways.descLabel')}
                          </label>
                          <input
                            type="text"
                            maxLength={240}
                            value={editDescription}
                            onChange={(e) => setEditDescription(e.target.value)}
                            className="w-full px-3 py-1.5 text-sm bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                          />
                        </div>
                        <div className="md:col-span-3">
                          <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                            {t('gateways.wanInterfaceLabel')}
                          </label>
                          <input
                            type="text"
                            maxLength={15}
                            value={editWanInterface}
                            onChange={(e) => setEditWanInterface(e.target.value)}
                            className="w-full px-3 py-1.5 text-sm font-mono bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                          />
                        </div>
                      </div>

                      <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                        <div>
                          <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                            {t('gateways.listenPortLabel')}
                          </label>
                          <input
                            type="number"
                            min={1024}
                            max={65535}
                            value={editListenPort}
                            onChange={(e) => setEditListenPort(Number(e.target.value))}
                            className="w-full px-3 py-1.5 text-sm font-mono tabular-nums bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                          />
                        </div>
                        <div>
                          <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                            {t('gateways.mtuLabel')}
                          </label>
                          <input
                            type="number"
                            min={1280}
                            max={1500}
                            value={editMtu}
                            onChange={(e) => setEditMtu(Number(e.target.value))}
                            className="w-full px-3 py-1.5 text-sm font-mono tabular-nums bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                          />
                        </div>
                        <div>
                          <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                            {t('gateways.keepaliveLabel')}
                          </label>
                          <input
                            type="number"
                            min={0}
                            max={300}
                            value={editKeepalive}
                            onChange={(e) => setEditKeepalive(Number(e.target.value))}
                            className="w-full px-3 py-1.5 text-sm font-mono tabular-nums bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                          />
                        </div>
                      </div>

                      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pt-1">
                        <label className="inline-flex items-start gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                          <input
                            type="checkbox"
                            checked={editIncludeMasquerade}
                            onChange={(e) => setEditIncludeMasquerade(e.target.checked)}
                            className="mt-0.5 w-4 h-4 rounded border-slate-300 dark:border-slate-600 text-emerald-700 dark:text-emerald-500 focus:ring-emerald-600"
                          />
                          <span>{t('gateways.includeMasqueradeLabel')}</span>
                        </label>

                        <div className="flex items-center gap-2">
                          <button
                            type="button"
                            disabled={isBusy}
                            onClick={() => setEditingId(null)}
                            className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-lg hover:bg-slate-50 dark:hover:bg-slate-700 cursor-pointer"
                          >
                            <X className="w-3.5 h-3.5" />
                            <span>{t('gateways.cancel')}</span>
                          </button>
                          <button
                            type="button"
                            disabled={isBusy}
                            onClick={() => void handleSaveEdit(gw)}
                            className="inline-flex items-center gap-1 px-3.5 py-1.5 text-xs font-semibold text-white bg-emerald-700 dark:bg-emerald-600 rounded-lg hover:bg-emerald-800 dark:hover:bg-emerald-500 disabled:opacity-50 cursor-pointer"
                          >
                            <Check className="w-3.5 h-3.5" />
                            <span>{isBusy ? t('gateways.saving') : t('gateways.saveChanges')}</span>
                          </button>
                        </div>
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Collapsible Linux PBR / NAT Script Preview */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <button
          type="button"
          onClick={() => setShowScript((v) => !v)}
          className="w-full px-5 py-4 flex items-center justify-between gap-3 text-left hover:bg-slate-50 dark:hover:bg-slate-800/50 transition-colors cursor-pointer"
        >
          <div className="flex items-center gap-2.5 min-w-0">
            <Terminal className="w-4 h-4 text-emerald-700 dark:text-emerald-400 shrink-0" />
            <div className="min-w-0">
              <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                {t('gateways.scriptTitle')}
              </div>
              <div className="text-xs text-slate-500 dark:text-slate-400 truncate">
                {t('gateways.scriptDesc')}
              </div>
            </div>
          </div>
          {showScript ? (
            <ChevronUp className="w-4 h-4 text-slate-500 shrink-0" />
          ) : (
            <ChevronDown className="w-4 h-4 text-slate-500 shrink-0" />
          )}
        </button>

        {showScript && (
          <div className="px-5 pb-5 pt-2 border-t border-slate-200 dark:border-slate-800 space-y-3">
            <div className="flex flex-wrap items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => void handleCopyScript()}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-lg hover:bg-slate-50 dark:hover:bg-slate-700 cursor-pointer"
              >
                {copiedScript ? (
                  <Check className="w-3.5 h-3.5 text-emerald-700 dark:text-emerald-400" />
                ) : (
                  <Copy className="w-3.5 h-3.5" />
                )}
                <span>{copiedScript ? t('gateways.copied') : t('gateways.copy')}</span>
              </button>
              <button
                type="button"
                onClick={handleDownloadScript}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-lg hover:bg-slate-50 dark:hover:bg-slate-700 cursor-pointer"
              >
                <Download className="w-3.5 h-3.5" />
                <span>.sh</span>
              </button>
            </div>
            <pre className="bg-slate-900 dark:bg-slate-950 text-slate-100 border border-slate-800 rounded-lg p-4 text-xs font-mono overflow-x-auto leading-relaxed max-h-80">
              {routingScript}
            </pre>
          </div>
        )}
      </div>

      {/* Config & QR Modal */}
      {configModalGw && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/45 dark:bg-black/70 p-4"
          role="dialog"
          aria-modal="true"
          aria-labelledby="gw-config-modal-title"
        >
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl w-full max-w-2xl overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3">
              <div className="min-w-0">
                <h2
                  id="gw-config-modal-title"
                  className="font-display text-base font-semibold text-slate-900 dark:text-slate-100 truncate"
                >
                  {t('gateways.modalTitle', { name: configModalGw.name })}
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums mt-0.5 truncate">
                  {configModalGw.interfaceName} · {server.endpoint}:{configModalGw.listenPort} ·{' '}
                  {configModalGw.tunnelClientIpv4}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setConfigModalGw(null)}
                aria-label={t('gateways.close')}
                className="p-1.5 text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="p-6 space-y-5 max-h-[78vh] overflow-y-auto">
              <div className="bg-slate-50 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-700 rounded-lg px-4 py-3 text-xs text-slate-700 dark:text-slate-300 leading-relaxed">
                {t('gateways.modalSetupHint', {
                  port: configModalGw.listenPort,
                  wan: configModalGw.gatewayWanInterface,
                })}
              </div>

              <div className="grid grid-cols-1 md:grid-cols-12 gap-6 items-start">
                <div className="md:col-span-5 flex flex-col items-center">
                  <div className="p-4 bg-white border border-slate-200 dark:border-slate-700 rounded-xl">
                    <QRCodeSVG
                      value={configModalGw.configText}
                      size={196}
                      level="M"
                      includeMargin={false}
                    />
                  </div>
                  <p className="text-xs text-slate-500 dark:text-slate-400 text-center mt-3 leading-relaxed">
                    {t('gateways.modalQrHint')}
                  </p>
                </div>

                <div className="md:col-span-7 space-y-2.5">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                      {t('gateways.modalConfigLabel')}
                    </span>
                    <button
                      type="button"
                      onClick={() => void handleCopyModalConfig()}
                      className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-700 dark:text-slate-300 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer"
                    >
                      {copiedModal ? (
                        <Check className="w-3.5 h-3.5 text-emerald-700 dark:text-emerald-400" />
                      ) : (
                        <Copy className="w-3.5 h-3.5" />
                      )}
                      <span>{copiedModal ? t('gateways.copied') : t('gateways.copy')}</span>
                    </button>
                  </div>
                  <pre className="bg-slate-900 dark:bg-slate-950 text-slate-100 border border-slate-800 rounded-lg p-3.5 text-xs font-mono overflow-x-auto leading-relaxed max-h-64">
                    {configModalGw.configText}
                  </pre>
                </div>
              </div>
            </div>

            <div className="px-6 py-4 border-t border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-800/50 flex flex-wrap items-center justify-end gap-2.5">
              <button
                type="button"
                onClick={() => setConfigModalGw(null)}
                className="px-4 py-2 text-sm font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-700 transition-colors cursor-pointer"
              >
                {t('gateways.close')}
              </button>
              <button
                type="button"
                onClick={() => handleDownloadConf(configModalGw)}
                className="inline-flex items-center gap-2 px-4 py-2 text-sm font-semibold text-white bg-emerald-700 dark:bg-emerald-600 rounded-lg hover:bg-emerald-800 dark:hover:bg-emerald-500 transition-colors cursor-pointer"
              >
                <Download className="w-4 h-4" />
                <span>{t('gateways.downloadConf')}</span>
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
