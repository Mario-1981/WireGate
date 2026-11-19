import React, { useEffect, useState } from 'react';
import { QRCodeSVG } from 'qrcode.react';
import { Check, Copy, Download, RefreshCw, X } from 'lucide-react';
import { useI18n } from '../lib/i18n';
import {
  buildClientConfig,
  sanitizeFilename,
  suggestNextIpv6Subnet,
  triggerFileDownload,
} from '../lib/wireguard';
import type { ServerSettings, UserProfile, WireGuardClient } from '../types/wireguard';

interface CreateClientModalProps {
  isOpen: boolean;
  onClose: () => void;
  onCreate: (payload: {
    name: string;
    targetUser: UserProfile;
    allowedIPs: string;
    dns: string;
    persistentKeepalive: number;
    usePresharedKey: boolean;
    notes: string;
    ipv6RoutedSubnets?: string;
    assignIpv6Subnet?: boolean;
    ipv6SubnetPrefixLength?: number;
  }) => Promise<void>;
  currentUser: UserProfile;
  allUsers: UserProfile[];
  clients?: WireGuardClient[];
  server: ServerSettings;
  allowTargetUserSelect: boolean;
}

export const CreateClientModal: React.FC<CreateClientModalProps> = ({
  isOpen,
  onClose,
  onCreate,
  currentUser,
  allUsers,
  clients = [],
  server,
  allowTargetUserSelect,
}) => {
  const { t } = useI18n();
  const [name, setName] = useState('');
  const [targetUid, setTargetUid] = useState(currentUser.uid);
  const [allowedIPs, setAllowedIPs] = useState(server.defaultAllowedIPs);
  const [dns, setDns] = useState(server.dns);
  const [persistentKeepalive, setPersistentKeepalive] = useState(server.persistentKeepalive);
  const [usePresharedKey, setUsePresharedKey] = useState(true);
  const [assignIpv6Subnet, setAssignIpv6Subnet] = useState(false);
  const [subnetPrefixLen, setSubnetPrefixLen] = useState(64);
  const [ipv6RoutedSubnets, setIpv6RoutedSubnets] = useState('');
  const [notes, setNotes] = useState('');
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const isAdmin = currentUser.role === 'admin';

  useEffect(() => {
    if (isOpen) {
      setName('');
      setTargetUid(currentUser.uid);
      setAllowedIPs(server.defaultAllowedIPs);
      setDns(server.dns);
      setPersistentKeepalive(server.persistentKeepalive);
      setUsePresharedKey(true);
      setAssignIpv6Subnet(false);
      setSubnetPrefixLen(64);
      setIpv6RoutedSubnets('');
      setNotes('');
      setShowAdvanced(false);
      setError(null);
    }
  }, [isOpen, currentUser.uid, server]);

  if (!isOpen) return null;

  const selectedTarget =
    allUsers.find((u) => u.uid === targetUid) || currentUser;

  const handleToggleAssignSubnet = (checked: boolean) => {
    setAssignIpv6Subnet(checked);
    if (checked && !ipv6RoutedSubnets.trim()) {
      setIpv6RoutedSubnets(
        suggestNextIpv6Subnet(
          server.ipv6DelegationPrefix || 'fd00:8:1::/48',
          clients,
          subnetPrefixLen
        )
      );
    } else if (!checked) {
      setIpv6RoutedSubnets('');
    }
  };

  const handleCreateSubnetPrefixChange = (nextPrefix: number) => {
    setSubnetPrefixLen(nextPrefix);
    if (assignIpv6Subnet) {
      setIpv6RoutedSubnets(
        suggestNextIpv6Subnet(
          server.ipv6DelegationPrefix || 'fd00:8:1::/48',
          clients,
          nextPrefix
        )
      );
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim()) {
      setError(t('clientModals.errDeviceName'));
      return;
    }
    setSubmitting(true);
    setError(null);
    try {
      await onCreate({
        name: name.trim(),
        targetUser: selectedTarget,
        allowedIPs,
        dns,
        persistentKeepalive,
        usePresharedKey,
        notes,
        ...(isAdmin && server.ipv6Enabled
          ? {
              assignIpv6Subnet,
              ipv6SubnetPrefixLength: subnetPrefixLen,
              ipv6RoutedSubnets: ipv6RoutedSubnets.trim(),
            }
          : {}),
      });
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : t('clientModals.errCreateFailed'));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/45 p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="create-client-title"
    >
      <div className="bg-white border border-slate-200 rounded-xl w-full max-w-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between">
          <h2 id="create-client-title" className="font-display text-base font-semibold text-slate-900">
            {t('clientModals.createTitle')}
          </h2>
          <button
            type="button"
            onClick={onClose}
            aria-label={t('clientModals.closeModal')}
            className="p-1.5 text-slate-500 hover:text-slate-900 rounded-lg hover:bg-slate-100 transition-colors cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="p-6 space-y-4">
          {error && (
            <div className="bg-red-50 border border-red-200 rounded-lg p-3 text-sm text-red-800">
              {error}
            </div>
          )}

          <div>
            <label htmlFor="client-name" className="block text-sm font-medium text-slate-700 mb-1.5">
              {t('clientModals.deviceNameLabel')}
            </label>
            <input
              id="client-name"
              type="text"
              required
              maxLength={64}
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder={t('clientModals.deviceNamePlaceholder')}
              className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:ring-2 focus:ring-emerald-600/20 focus:border-emerald-700"
            />
          </div>

          {allowTargetUserSelect && allUsers.length > 0 && (
            <div>
              <label htmlFor="client-owner" className="block text-sm font-medium text-slate-700 mb-1.5">
                {t('clientModals.assignedUserLabel')}
              </label>
              <select
                id="client-owner"
                value={targetUid}
                onChange={(e) => setTargetUid(e.target.value)}
                className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg bg-white focus:outline-none focus:ring-2 focus:ring-emerald-600/20 focus:border-emerald-700"
              >
                {allUsers.map((u) => (
                  <option key={u.uid} value={u.uid}>
                    {t('clientModals.userQuotaOption', {
                      name: u.displayName,
                      email: u.email,
                      used: u.connectionCount,
                      max: u.maxConnections,
                    })}
                  </option>
                ))}
              </select>
            </div>
          )}

          <div className="flex items-center justify-between text-xs text-slate-600 bg-slate-50 border border-slate-200 rounded-lg px-3.5 py-2.5">
            <span>{t('clientModals.availableQuota', { name: selectedTarget.displayName })}</span>
            <span className="font-mono font-semibold tabular-nums text-slate-900">
              {t('clientModals.connectionsCount', {
                used: selectedTarget.connectionCount,
                max: selectedTarget.maxConnections,
              })}
            </span>
          </div>

          {isAdmin && server.ipv6Enabled && (
            <div className="bg-slate-50 border border-slate-200 rounded-lg p-3.5 space-y-2.5">
              <label className="inline-flex items-center gap-2 text-xs font-semibold text-slate-800 cursor-pointer">
                <input
                  type="checkbox"
                  checked={assignIpv6Subnet}
                  onChange={(e) => handleToggleAssignSubnet(e.target.checked)}
                  className="w-4 h-4 rounded border-slate-300 text-emerald-700 focus:ring-emerald-600"
                />
                <span>{t('clientModals.routeIpv6SubnetLabel')}</span>
              </label>

              {assignIpv6Subnet && (
                <div className="space-y-2">
                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                    <div>
                      <label
                        htmlFor="client-ipv6-prefix"
                        className="block text-xs font-medium text-slate-700 mb-1"
                      >
                        {t('clientModals.subnetSizeLabel')}
                      </label>
                      <select
                        id="client-ipv6-prefix"
                        value={subnetPrefixLen}
                        onChange={(e) => handleCreateSubnetPrefixChange(Number(e.target.value))}
                        className="w-full px-2.5 py-1.5 text-sm font-mono bg-white border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
                      >
                        <option value={64}>/64 (1 × /64)</option>
                        <option value={63}>/63 (2 × /64)</option>
                        <option value={62}>/62 (4 × /64)</option>
                        <option value={61}>/61 (8 × /64)</option>
                        <option value={60}>/60 (16 × /64)</option>
                        <option value={59}>/59 (32 × /64)</option>
                        <option value={58}>/58 (64 × /64)</option>
                        <option value={57}>/57 (128 × /64)</option>
                        <option value={56}>/56 (256 × /64)</option>
                      </select>
                    </div>
                    <div className="sm:col-span-2">
                      <label
                        htmlFor="client-ipv6-subnets"
                        className="block text-xs font-medium text-slate-700 mb-1"
                      >
                        {t('clientModals.routedIpv6SubnetsLabel')}
                      </label>
                      <input
                        id="client-ipv6-subnets"
                        type="text"
                        maxLength={200}
                        value={ipv6RoutedSubnets}
                        onChange={(e) => setIpv6RoutedSubnets(e.target.value)}
                        placeholder={t('clientModals.routedIpv6Placeholder')}
                        className="w-full px-3 py-1.5 text-sm font-mono bg-white border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
                      />
                    </div>
                  </div>
                  <p className="text-[11px] text-slate-500">
                    {t('clientModals.routedIpv6Hint')}
                  </p>
                </div>
              )}
            </div>
          )}

          <div className="flex items-center justify-between pt-1">
            <label className="inline-flex items-center gap-2 text-sm text-slate-700 cursor-pointer">
              <input
                type="checkbox"
                checked={usePresharedKey}
                onChange={(e) => setUsePresharedKey(e.target.checked)}
                className="w-4 h-4 rounded border-slate-300 text-emerald-700 focus:ring-emerald-600"
              />
              <span>{t('clientModals.generatePsk')}</span>
            </label>

            <button
              type="button"
              onClick={() => setShowAdvanced((v) => !v)}
              className="text-xs font-medium text-emerald-700 hover:text-emerald-800 cursor-pointer whitespace-nowrap"
            >
              {showAdvanced ? t('clientModals.hideAdvanced') : t('clientModals.showAdvanced')}
            </button>
          </div>

          {showAdvanced && (
            <div className="space-y-3 pt-2 border-t border-slate-200">
              <div>
                <label htmlFor="client-allowed-ips" className="block text-xs font-medium text-slate-700 mb-1">
                  {t('clientModals.allowedIpsLabel')}
                </label>
                <input
                  id="client-allowed-ips"
                  type="text"
                  maxLength={200}
                  value={allowedIPs}
                  onChange={(e) => setAllowedIPs(e.target.value)}
                  className="w-full px-3 py-1.5 text-sm font-mono border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label htmlFor="client-dns" className="block text-xs font-medium text-slate-700 mb-1">
                    {t('clientModals.dnsServerLabel')}
                  </label>
                  <input
                    id="client-dns"
                    type="text"
                    maxLength={120}
                    value={dns}
                    onChange={(e) => setDns(e.target.value)}
                    className="w-full px-3 py-1.5 text-sm font-mono border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
                  />
                </div>
                <div>
                  <label htmlFor="client-keepalive" className="block text-xs font-medium text-slate-700 mb-1">
                    {t('clientModals.keepaliveLabel')}
                  </label>
                  <input
                    id="client-keepalive"
                    type="number"
                    min={0}
                    max={300}
                    value={persistentKeepalive}
                    onChange={(e) => setPersistentKeepalive(Number(e.target.value))}
                    className="w-full px-3 py-1.5 text-sm font-mono tabular-nums border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
                  />
                </div>
              </div>
              <div>
                <label htmlFor="client-notes" className="block text-xs font-medium text-slate-700 mb-1">
                  {t('clientModals.notesOptionalLabel')}
                </label>
                <input
                  id="client-notes"
                  type="text"
                  maxLength={240}
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                  placeholder={t('clientModals.notesPlaceholder')}
                  className="w-full px-3 py-1.5 text-sm border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
                />
              </div>
            </div>
          )}

          <div className="pt-4 border-t border-slate-200 flex items-center justify-end gap-3">
            <button
              type="button"
              onClick={onClose}
              className="px-4 py-2 text-sm font-medium text-slate-700 bg-white border border-slate-200 rounded-lg hover:bg-slate-50 transition-colors cursor-pointer whitespace-nowrap"
            >
              {t('clientModals.cancel')}
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="px-4 py-2 text-sm font-semibold text-white bg-emerald-700 rounded-lg hover:bg-emerald-800 disabled:opacity-50 transition-colors cursor-pointer whitespace-nowrap"
            >
              {submitting ? t('clientModals.creatingButton') : t('clientModals.createButton')}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};

interface ClientConfigModalProps {
  client: WireGuardClient | null;
  server: ServerSettings;
  onClose: () => void;
}

export const ClientConfigModal: React.FC<ClientConfigModalProps> = ({
  client,
  server,
  onClose,
}) => {
  const { t } = useI18n();
  const [copied, setCopied] = useState(false);

  if (!client) return null;

  const configText = buildClientConfig(client, server);

  const handleCopy = async () => {
    await navigator.clipboard.writeText(configText);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  const handleDownload = () => {
    triggerFileDownload(`${sanitizeFilename(client.name)}.conf`, configText);
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/45 p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="qr-modal-title"
    >
      <div className="bg-white border border-slate-200 rounded-xl w-full max-w-2xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between">
          <div>
            <h2 id="qr-modal-title" className="font-display text-base font-semibold text-slate-900">
              {client.name}
            </h2>
            <p className="text-xs text-slate-500 font-mono tabular-nums mt-0.5">
              {client.ipv4Address}/32
              {server.ipv6Enabled && client.ipv6Address ? ` · ${client.ipv6Address}/128` : ''}
              {client.ipv6RoutedSubnets ? ` · ${t('clients.subnetPrefix', { subnets: client.ipv6RoutedSubnets })}` : ''}
              {` · ${server.endpoint}:${server.listenPort}`}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label={t('clientModals.closeModal')}
            className="p-1.5 text-slate-500 hover:text-slate-900 rounded-lg hover:bg-slate-100 transition-colors cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-6 grid grid-cols-1 md:grid-cols-12 gap-6 items-start">
          <div className="md:col-span-5 flex flex-col items-center">
            <div className="p-4 bg-white border border-slate-200 rounded-xl">
              <QRCodeSVG value={configText} size={196} level="M" includeMargin={false} />
            </div>
            <p className="text-xs text-slate-500 text-center mt-3 leading-relaxed">
              {t('clientModals.qrScanHint')}
            </p>
          </div>

          <div className="md:col-span-7 space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-slate-700">
                {t('clientModals.configFileLabel')}
              </span>
              <button
                type="button"
                onClick={handleCopy}
                className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-700 hover:text-slate-900 cursor-pointer"
              >
                {copied ? <Check className="w-3.5 h-3.5 text-emerald-700" /> : <Copy className="w-3.5 h-3.5" />}
                <span>{copied ? t('clientModals.copied') : t('clientModals.copy')}</span>
              </button>
            </div>
            <pre className="bg-slate-900 text-slate-100 rounded-lg p-3.5 text-xs font-mono overflow-x-auto leading-relaxed max-h-64">
              {configText}
            </pre>
          </div>
        </div>

        <div className="px-6 py-4 border-t border-slate-200 bg-slate-50 flex items-center justify-end gap-3">
          <button
            type="button"
            onClick={onClose}
            className="px-4 py-2 text-sm font-medium text-slate-700 bg-white border border-slate-200 rounded-lg hover:bg-slate-100 transition-colors cursor-pointer whitespace-nowrap"
          >
            {t('clientModals.close')}
          </button>
          <button
            type="button"
            onClick={handleDownload}
            className="inline-flex items-center gap-2 px-4 py-2 text-sm font-semibold text-white bg-emerald-700 rounded-lg hover:bg-emerald-800 transition-colors cursor-pointer whitespace-nowrap"
          >
            <Download className="w-4 h-4" />
            <span>{t('clientModals.downloadConf')}</span>
          </button>
        </div>
      </div>
    </div>
  );
};

interface EditClientModalProps {
  client: WireGuardClient | null;
  isAdmin: boolean;
  server: ServerSettings;
  clients?: WireGuardClient[];
  onClose: () => void;
  onSave: (
    client: WireGuardClient,
    updates: {
      name: string;
      allowedIPs: string;
      dns: string;
      persistentKeepalive: number;
      notes: string;
      regenerateKeys: boolean;
      ipv6RoutedSubnets?: string;
    }
  ) => Promise<void>;
}

export const EditClientModal: React.FC<EditClientModalProps> = ({
  client,
  isAdmin,
  server,
  clients = [],
  onClose,
  onSave,
}) => {
  const { t } = useI18n();
  const [name, setName] = useState('');
  const [allowedIPs, setAllowedIPs] = useState('');
  const [dns, setDns] = useState('');
  const [persistentKeepalive, setPersistentKeepalive] = useState(25);
  const [ipv6RoutedSubnets, setIpv6RoutedSubnets] = useState('');
  const [editSubnetPrefixLen, setEditSubnetPrefixLen] = useState(64);
  const [notes, setNotes] = useState('');
  const [regenerateKeys, setRegenerateKeys] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (client) {
      setName(client.name);
      setAllowedIPs(client.allowedIPs);
      setDns(client.dns);
      setPersistentKeepalive(client.persistentKeepalive);
      setIpv6RoutedSubnets(client.ipv6RoutedSubnets || '');
      setEditSubnetPrefixLen(64);
      setNotes(client.notes || '');
      setRegenerateKeys(false);
      setError(null);
    }
  }, [client]);

  if (!client) return null;

  const handleAssignNextSubnet = () => {
    const current = ipv6RoutedSubnets
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    const virtualClients = [
      ...clients.filter((c) => c.id !== client.id),
      { ipv6RoutedSubnets: current.join(', ') },
    ];
    const next = suggestNextIpv6Subnet(
      server.ipv6DelegationPrefix || 'fd00:8:1::/48',
      virtualClients,
      editSubnetPrefixLen
    );
    if (!current.includes(next)) {
      setIpv6RoutedSubnets([...current, next].join(', '));
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim()) {
      setError(t('clientModals.errNameRequired'));
      return;
    }
    setSaving(true);
    setError(null);
    try {
      await onSave(client, {
        name: name.trim(),
        allowedIPs,
        dns,
        persistentKeepalive,
        notes,
        regenerateKeys,
        ...(isAdmin && server.ipv6Enabled
          ? { ipv6RoutedSubnets: ipv6RoutedSubnets.trim() }
          : {}),
      });
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : t('clientModals.errSaveFailed'));
    } finally {
      setSaving(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/45 p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="edit-client-title"
    >
      <div className="bg-white border border-slate-200 rounded-xl w-full max-w-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between">
          <div>
            <h2 id="edit-client-title" className="font-display text-base font-semibold text-slate-900">
              {t('clientModals.editTitle')}
            </h2>
            <p className="text-xs text-slate-500 font-mono tabular-nums mt-0.5">
              {client.ipv4Address}
              {server.ipv6Enabled && client.ipv6Address ? ` · ${client.ipv6Address}` : ''}
              {` · PublicKey: ${client.publicKey.slice(0, 14)}...`}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label={t('clientModals.closeModal')}
            className="p-1.5 text-slate-500 hover:text-slate-900 rounded-lg hover:bg-slate-100 transition-colors cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="p-6 space-y-4">
          {error && (
            <div className="bg-red-50 border border-red-200 rounded-lg p-3 text-sm text-red-800">
              {error}
            </div>
          )}

          <div>
            <label htmlFor="edit-name" className="block text-sm font-medium text-slate-700 mb-1">
              {t('clientModals.nameLabel')}
            </label>
            <input
              id="edit-name"
              type="text"
              required
              maxLength={64}
              value={name}
              onChange={(e) => setName(e.target.value)}
              className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
            />
          </div>

          <div>
            <label htmlFor="edit-allowed" className="block text-sm font-medium text-slate-700 mb-1">
              {t('clientModals.allowedIpsShort')}
            </label>
            <input
              id="edit-allowed"
              type="text"
              required
              maxLength={200}
              value={allowedIPs}
              onChange={(e) => setAllowedIPs(e.target.value)}
              className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
            />
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label htmlFor="edit-dns" className="block text-sm font-medium text-slate-700 mb-1">
                {t('clientModals.dnsShort')}
              </label>
              <input
                id="edit-dns"
                type="text"
                maxLength={120}
                value={dns}
                onChange={(e) => setDns(e.target.value)}
                className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
              />
            </div>
            <div>
              <label htmlFor="edit-keepalive" className="block text-sm font-medium text-slate-700 mb-1">
                {t('clientModals.keepaliveLabel')}
              </label>
              <input
                id="edit-keepalive"
                type="number"
                min={0}
                max={300}
                value={persistentKeepalive}
                onChange={(e) => setPersistentKeepalive(Number(e.target.value))}
                className="w-full px-3 py-2 text-sm font-mono tabular-nums border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
              />
            </div>
          </div>

          {isAdmin && server.ipv6Enabled && (
            <div>
              <div className="flex flex-wrap items-center justify-between gap-2 mb-1">
                <label htmlFor="edit-ipv6-subnets" className="block text-sm font-medium text-slate-700">
                  {t('clientModals.routedIpv6EditLabel')}
                </label>
                <div className="inline-flex items-center gap-1.5">
                  <select
                    aria-label={t('clientModals.subnetPrefixAria')}
                    value={editSubnetPrefixLen}
                    onChange={(e) => setEditSubnetPrefixLen(Number(e.target.value))}
                    className="px-2 py-1 text-xs font-mono bg-white border border-slate-300 rounded-md focus:outline-none focus:border-emerald-700"
                  >
                    <option value={64}>/64</option>
                    <option value={63}>/63</option>
                    <option value={62}>/62</option>
                    <option value={61}>/61</option>
                    <option value={60}>/60</option>
                    <option value={59}>/59</option>
                    <option value={58}>/58</option>
                    <option value={57}>/57</option>
                    <option value={56}>/56</option>
                  </select>
                  <button
                    type="button"
                    onClick={handleAssignNextSubnet}
                    className="text-xs font-medium text-emerald-700 hover:text-emerald-800 cursor-pointer whitespace-nowrap"
                  >
                    {t('clientModals.assignNextSubnet', { prefix: editSubnetPrefixLen })}
                  </button>
                </div>
              </div>
              <input
                id="edit-ipv6-subnets"
                type="text"
                maxLength={200}
                value={ipv6RoutedSubnets}
                onChange={(e) => setIpv6RoutedSubnets(e.target.value)}
                placeholder="fd00:8:1:100::/56, fd00:8:1:1::/64"
                className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
              />
            </div>
          )}

          <div>
            <label htmlFor="edit-notes" className="block text-sm font-medium text-slate-700 mb-1">
              {t('clientModals.notesLabel')}
            </label>
            <input
              id="edit-notes"
              type="text"
              maxLength={240}
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
            />
          </div>

          <label className="flex items-start gap-2.5 p-3 bg-amber-50 border border-amber-200 rounded-lg cursor-pointer">
            <input
              type="checkbox"
              checked={regenerateKeys}
              onChange={(e) => setRegenerateKeys(e.target.checked)}
              className="mt-0.5 w-4 h-4 rounded border-amber-400 text-amber-700"
            />
            <span className="text-xs text-amber-900 leading-relaxed">
              <span className="font-semibold inline-flex items-center gap-1">
                <RefreshCw className="w-3 h-3" /> {t('clientModals.rotateKeysTitle')}
              </span>{' '}
              {t('clientModals.rotateKeysDesc')}
            </span>
          </label>

          <div className="pt-4 border-t border-slate-200 flex items-center justify-end gap-3">
            <button
              type="button"
              onClick={onClose}
              className="px-4 py-2 text-sm font-medium text-slate-700 bg-white border border-slate-200 rounded-lg hover:bg-slate-50 transition-colors cursor-pointer whitespace-nowrap"
            >
              {t('clientModals.cancel')}
            </button>
            <button
              type="submit"
              disabled={saving}
              className="px-4 py-2 text-sm font-semibold text-white bg-slate-900 rounded-lg hover:bg-slate-800 disabled:opacity-50 transition-colors cursor-pointer whitespace-nowrap"
            >
              {saving ? t('clientModals.saving') : t('clientModals.saveChanges')}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
