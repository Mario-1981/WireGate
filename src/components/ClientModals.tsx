import React, { useEffect, useState } from 'react';
import { QRCodeSVG } from 'qrcode.react';
import { Check, Copy, Download, Globe, RefreshCw, Router, X } from 'lucide-react';
import { useI18n } from '../lib/i18n';
import {
  buildClientConfig,
  ipv4UsableHostCount,
  parseIpv4CidrRange,
  parseIpv4SubnetList,
  parseIpv6SubnetList,
  sanitizeFilename,
  suggestNextIpv4Subnet,
  suggestNextIpv6Subnet,
  triggerFileDownload,
} from '../lib/wireguard';
import {
  GATEWAY_DIRECT_OVERRIDE,
  hasPermission,
  type InternetGatewaySummary,
  type ServerSettings,
  type UserProfile,
  type WireGuardClient,
} from '../types/wireguard';
import { FreeSubnetPicker } from './FreeSubnetPicker';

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
    ipv4RoutedSubnets?: string;
    assignIpv4Subnet?: boolean;
    ipv4SubnetPrefixLength?: number;
    ipv6RoutedSubnets?: string;
    assignIpv6Subnet?: boolean;
    ipv6SubnetPrefixLength?: number;
    internetGatewayId?: string | null;
  }) => Promise<void>;
  currentUser: UserProfile;
  allUsers: UserProfile[];
  clients?: WireGuardClient[];
  gateways?: InternetGatewaySummary[];
  canAssignGateway?: boolean;
  allowDirectGatewayOverride?: boolean;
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
  gateways = [],
  canAssignGateway = false,
  allowDirectGatewayOverride = true,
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
  const [assignIpv4Subnet, setAssignIpv4Subnet] = useState(false);
  const [ipv4PrefixLen, setIpv4PrefixLen] = useState(24);
  const [ipv4RoutedSubnets, setIpv4RoutedSubnets] = useState('');
  const [assignIpv6Subnet, setAssignIpv6Subnet] = useState(false);
  const [subnetPrefixLen, setSubnetPrefixLen] = useState(64);
  const [ipv6RoutedSubnets, setIpv6RoutedSubnets] = useState('');
  const [internetGatewayId, setInternetGatewayId] = useState('');
  const [notes, setNotes] = useState('');
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const isAdmin = hasPermission(currentUser, 'clients.manage_all');
  const selectedTarget =
    allUsers.find((u) => u.uid === targetUid) || currentUser;
  const ipv4PoolCidr = server.ipv4DelegationPrefix || '10.100.0.0/16';
  const parsedPool = parseIpv4CidrRange(ipv4PoolCidr);
  const poolMinIpv4Prefix = Math.max(16, parsedPool?.prefix ?? 16);
  const effectiveUserMaxIpv4Prefix = Math.max(
    poolMinIpv4Prefix,
    Math.min(30, selectedTarget.maxIpv4SubnetPrefix ?? server.ipv4DelegationMaxSizePrefix ?? 24)
  );
  const minIpv4Prefix = isAdmin ? poolMinIpv4Prefix : effectiveUserMaxIpv4Prefix;
  const defaultIpv4Prefix = Math.max(minIpv4Prefix, 24);
  const allowedIpv4Prefixes: number[] = [];
  for (let p = minIpv4Prefix; p <= 30; p++) {
    allowedIpv4Prefixes.push(p);
  }

  const effectiveUserMaxIpv6Prefix = Math.max(
    56,
    Math.min(64, selectedTarget.maxIpv6SubnetPrefix ?? server.ipv6DelegationMaxSizePrefix ?? 64)
  );
  const minIpv6Prefix = isAdmin ? 56 : effectiveUserMaxIpv6Prefix;
  const allowedIpv6Prefixes: number[] = [];
  for (let p = 64; p >= minIpv6Prefix; p--) {
    allowedIpv6Prefixes.push(p);
  }

  useEffect(() => {
    if (isOpen) {
      setName('');
      setTargetUid(currentUser.uid);
      setAllowedIPs(server.defaultAllowedIPs);
      setDns(server.dns);
      setPersistentKeepalive(server.persistentKeepalive);
      setUsePresharedKey(true);
      setAssignIpv4Subnet(false);
      setIpv4PrefixLen(defaultIpv4Prefix);
      setIpv4RoutedSubnets('');
      setAssignIpv6Subnet(false);
      setSubnetPrefixLen(64);
      setIpv6RoutedSubnets('');
      setInternetGatewayId('');
      setNotes('');
      setShowAdvanced(false);
      setError(null);
    }
  }, [isOpen, currentUser.uid, server, defaultIpv4Prefix]);

  if (!isOpen) return null;

  const canRequestIpv4 =
    isAdmin || hasPermission(selectedTarget, 'subnets.request_own');

  const handleToggleAssignIpv4 = (checked: boolean) => {
    setAssignIpv4Subnet(checked);
    if (checked && isAdmin && !ipv4RoutedSubnets.trim()) {
      setIpv4RoutedSubnets(
        suggestNextIpv4Subnet(ipv4PoolCidr, clients, ipv4PrefixLen, [server.ipv4Cidr])
      );
    } else if (!checked) {
      setIpv4RoutedSubnets('');
    }
  };

  const handleToggleAssignSubnet = (checked: boolean) => {
    setAssignIpv6Subnet(checked);
    if (checked && isAdmin && !ipv6RoutedSubnets.trim()) {
      setIpv6RoutedSubnets(
        suggestNextIpv6Subnet(
          server.ipv6DelegationPrefix || 'fd00:8:1::/48',
          clients,
          subnetPrefixLen,
          [server.ipv6Cidr]
        )
      );
    } else if (!checked) {
      setIpv6RoutedSubnets('');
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
        ...(canRequestIpv4 && assignIpv4Subnet
          ? isAdmin
            ? {
                assignIpv4Subnet: true,
                ipv4SubnetPrefixLength: ipv4PrefixLen,
                ipv4RoutedSubnets: ipv4RoutedSubnets.trim(),
              }
            : {
                assignIpv4Subnet: true,
                ipv4SubnetPrefixLength: ipv4PrefixLen,
              }
          : {}),
        ...(canRequestIpv4 && server.ipv6Enabled && assignIpv6Subnet
          ? isAdmin
            ? {
                assignIpv6Subnet: true,
                ipv6SubnetPrefixLength: subnetPrefixLen,
                ipv6RoutedSubnets: ipv6RoutedSubnets.trim(),
              }
            : {
                assignIpv6Subnet: true,
                ipv6SubnetPrefixLength: subnetPrefixLen,
              }
          : {}),
        ...(canAssignGateway ? { internetGatewayId: internetGatewayId || null } : {}),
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
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/45 dark:bg-black/70 p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="create-client-title"
    >
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl w-full max-w-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <h2 id="create-client-title" className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
            {t('clientModals.createTitle')}
          </h2>
          <button
            type="button"
            onClick={onClose}
            aria-label={t('clientModals.closeModal')}
            className="p-1.5 text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="p-6 space-y-4 max-h-[82vh] overflow-y-auto">
          {error && (
            <div className="bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900/70 rounded-lg p-3 text-sm text-red-800 dark:text-red-200">
              {error}
            </div>
          )}

          <div>
            <label htmlFor="client-name" className="block text-sm font-medium text-slate-700 dark:text-slate-300 mb-1.5">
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
              className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:ring-2 focus:ring-emerald-600/20 focus:border-emerald-700 dark:focus:border-emerald-500"
            />
          </div>

          {allowTargetUserSelect && allUsers.length > 0 && (
            <div>
              <label htmlFor="client-owner" className="block text-sm font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                {t('clientModals.assignedUserLabel')}
              </label>
              <select
                id="client-owner"
                value={targetUid}
                onChange={(e) => setTargetUid(e.target.value)}
                className="w-full px-3 py-2 text-sm border border-slate-300 dark:border-slate-700 rounded-lg bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-emerald-600/20 focus:border-emerald-700 dark:focus:border-emerald-500"
              >
                {allUsers.map((u) => (
                  <option key={u.uid} value={u.uid}>
                    {t('clientModals.userQuotaOption', {
                      name: u.displayName,
                      email: u.email,
                      used: u.connectionCount,
                      max:
                        hasPermission(u, 'clients.manage_all') || u.maxConnections === null
                          ? '∞'
                          : u.maxConnections,
                    })}
                  </option>
                ))}
              </select>
            </div>
          )}

          <div className="flex items-center justify-between text-xs text-slate-600 dark:text-slate-400 bg-slate-50 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-800 rounded-lg px-3.5 py-2.5">
            <span>{t('clientModals.availableQuota', { name: selectedTarget.displayName })}</span>
            <span className="font-mono font-semibold tabular-nums text-slate-900 dark:text-slate-100">
              {t('clientModals.connectionsCount', {
                used: selectedTarget.connectionCount,
                max:
                  hasPermission(selectedTarget, 'clients.manage_all') ||
                  selectedTarget.maxConnections === null
                    ? '∞'
                    : selectedTarget.maxConnections,
              })}
            </span>
          </div>

          {canRequestIpv4 && (
            <div className="bg-slate-50 dark:bg-slate-800/50 border border-slate-200 dark:border-slate-800 rounded-lg p-3.5 space-y-2.5">
              <label className="inline-flex items-center gap-2 text-xs font-semibold text-slate-800 dark:text-slate-200 cursor-pointer">
                <input
                  type="checkbox"
                  checked={assignIpv4Subnet}
                  onChange={(e) => handleToggleAssignIpv4(e.target.checked)}
                  className="w-4 h-4 rounded border-slate-300 dark:border-slate-600 text-emerald-700 dark:text-emerald-500 focus:ring-emerald-600"
                />
                <span>{t('clientModals.routeIpv4SubnetLabel')}</span>
              </label>

              {assignIpv4Subnet && (
                isAdmin ? (
                  <FreeSubnetPicker
                    family="ipv4"
                    poolCidr={ipv4PoolCidr}
                    tunnelCidr={server.ipv4Cidr}
                    prefixLength={ipv4PrefixLen}
                    onPrefixLengthChange={setIpv4PrefixLen}
                    allowedPrefixes={allowedIpv4Prefixes}
                    selectedSubnets={parseIpv4SubnetList(ipv4RoutedSubnets)}
                    onChange={(next) => setIpv4RoutedSubnets(next.join(', '))}
                    otherClients={clients}
                    label={t('clientModals.routedIpv4SubnetsLabel')}
                    hint={t('clientModals.routedIpv4HintAdmin', { pool: ipv4PoolCidr })}
                    idPrefix="create-ipv4"
                  />
                ) : (
                  <div className="space-y-2">
                    <div>
                      <label
                        htmlFor="client-ipv4-prefix"
                        className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1"
                      >
                        {t('clientModals.ipv4SubnetSizeLabel')}
                      </label>
                      <select
                        id="client-ipv4-prefix"
                        value={ipv4PrefixLen}
                        onChange={(e) => setIpv4PrefixLen(Number(e.target.value))}
                        className="w-full px-2.5 py-1.5 text-sm font-mono bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                      >
                        {allowedIpv4Prefixes.map((prefix) => (
                          <option key={prefix} value={prefix}>
                            /{prefix} ({ipv4UsableHostCount(prefix).toLocaleString()} {t('server.ipv4HostsUnit')})
                          </option>
                        ))}
                      </select>
                    </div>
                    <p className="text-[11px] text-slate-500 dark:text-slate-400">
                      {t('clientModals.routedIpv4HintUser', {
                        pool: ipv4PoolCidr,
                        prefix: ipv4PrefixLen,
                      })}
                    </p>
                  </div>
                )
              )}
            </div>
          )}

          {canRequestIpv4 && server.ipv6Enabled && (
            <div className="bg-slate-50 dark:bg-slate-800/50 border border-slate-200 dark:border-slate-800 rounded-lg p-3.5 space-y-2.5">
              <label className="inline-flex items-center gap-2 text-xs font-semibold text-slate-800 dark:text-slate-200 cursor-pointer">
                <input
                  type="checkbox"
                  checked={assignIpv6Subnet}
                  onChange={(e) => handleToggleAssignSubnet(e.target.checked)}
                  className="w-4 h-4 rounded border-slate-300 dark:border-slate-600 text-emerald-700 dark:text-emerald-500 focus:ring-emerald-600"
                />
                <span>{t('clientModals.routeIpv6SubnetLabel')}</span>
              </label>

              {assignIpv6Subnet && (
                isAdmin ? (
                  <FreeSubnetPicker
                    family="ipv6"
                    poolCidr={server.ipv6DelegationPrefix || 'fd00:8:1::/48'}
                    tunnelCidr={server.ipv6Cidr}
                    prefixLength={subnetPrefixLen}
                    onPrefixLengthChange={setSubnetPrefixLen}
                    allowedPrefixes={allowedIpv6Prefixes}
                    selectedSubnets={parseIpv6SubnetList(ipv6RoutedSubnets)}
                    onChange={(next) => setIpv6RoutedSubnets(next.join(', '))}
                    otherClients={clients}
                    label={t('clientModals.routedIpv6SubnetsLabel')}
                    hint={t('clientModals.routedIpv6Hint')}
                    idPrefix="create-ipv6"
                  />
                ) : (
                  <div className="space-y-2">
                    <div>
                      <label
                        htmlFor="client-ipv6-prefix"
                        className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1"
                      >
                        {t('clientModals.subnetSizeLabel')}
                      </label>
                      <select
                        id="client-ipv6-prefix"
                        value={subnetPrefixLen}
                        onChange={(e) => setSubnetPrefixLen(Number(e.target.value))}
                        className="w-full px-2.5 py-1.5 text-sm font-mono bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                      >
                        {allowedIpv6Prefixes.map((prefix) => (
                          <option key={prefix} value={prefix}>
                            /{prefix} ({Math.pow(2, 64 - prefix)} × /64)
                          </option>
                        ))}
                      </select>
                    </div>
                    <p className="text-[11px] text-slate-500 dark:text-slate-400">
                      {t('clientModals.routedIpv6HintUser', {
                        pool: server.ipv6DelegationPrefix || 'fd00:8:1::/48',
                        prefix: subnetPrefixLen,
                      })}
                    </p>
                  </div>
                )
              )}
            </div>
          )}

          <div className="flex items-center justify-between pt-1">
            <label className="inline-flex items-center gap-2 text-sm text-slate-700 dark:text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={usePresharedKey}
                onChange={(e) => setUsePresharedKey(e.target.checked)}
                className="w-4 h-4 rounded border-slate-300 dark:border-slate-600 text-emerald-700 dark:text-emerald-500 focus:ring-emerald-600"
              />
              <span>{t('clientModals.generatePsk')}</span>
            </label>

            <button
              type="button"
              onClick={() => setShowAdvanced((v) => !v)}
              className="text-xs font-medium text-emerald-700 dark:text-emerald-400 hover:text-emerald-800 dark:hover:text-emerald-300 cursor-pointer whitespace-nowrap"
            >
              {showAdvanced ? t('clientModals.hideAdvanced') : t('clientModals.showAdvanced')}
            </button>
          </div>

          {showAdvanced && (
            <div className="space-y-3 pt-2 border-t border-slate-200 dark:border-slate-800">
              <div>
                <label htmlFor="client-allowed-ips" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  {t('clientModals.allowedIpsLabel')}
                </label>
                <input
                  id="client-allowed-ips"
                  type="text"
                  maxLength={200}
                  value={allowedIPs}
                  onChange={(e) => setAllowedIPs(e.target.value)}
                  className="w-full px-3 py-1.5 text-sm font-mono bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                />
              </div>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label htmlFor="client-dns" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                    {t('clientModals.dnsServerLabel')}
                  </label>
                  <input
                    id="client-dns"
                    type="text"
                    maxLength={120}
                    value={dns}
                    onChange={(e) => setDns(e.target.value)}
                    className="w-full px-3 py-1.5 text-sm font-mono bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                  />
                </div>
                <div>
                  <label htmlFor="client-keepalive" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                    {t('clientModals.keepaliveLabel')}
                  </label>
                  <input
                    id="client-keepalive"
                    type="number"
                    min={0}
                    max={300}
                    value={persistentKeepalive}
                    onChange={(e) => setPersistentKeepalive(Number(e.target.value))}
                    className="w-full px-3 py-1.5 text-sm font-mono tabular-nums bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                  />
                </div>
              </div>
              <div>
                <label htmlFor="client-notes" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  {t('clientModals.notesOptionalLabel')}
                </label>
                <input
                  id="client-notes"
                  type="text"
                  maxLength={240}
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                  placeholder={t('clientModals.notesPlaceholder')}
                  className="w-full px-3 py-1.5 text-sm bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                />
              </div>
            </div>
          )}

          {canAssignGateway && gateways.length > 0 && (
            <div className="bg-slate-50 dark:bg-slate-800/50 border border-slate-200 dark:border-slate-800 rounded-lg p-3.5 space-y-1.5">
              <label
                htmlFor="client-gateway"
                className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-800 dark:text-slate-200"
              >
                <Globe className="w-3.5 h-3.5 text-emerald-700 dark:text-emerald-400" />
                <span>{t('clientModals.gatewayLabel')}</span>
              </label>
              <select
                id="client-gateway"
                value={internetGatewayId}
                onChange={(e) => setInternetGatewayId(e.target.value)}
                className="w-full px-3 py-1.5 text-xs bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
              >
                <option value="">{t('clientModals.gatewayInherit')}</option>
                {allowDirectGatewayOverride && (
                  <option value={GATEWAY_DIRECT_OVERRIDE}>
                    {t('clientModals.gatewayDirectServer')}
                  </option>
                )}
                {gateways.map((gw) => (
                  <option key={gw.id} value={gw.id}>
                    {gw.name} ({gw.interfaceName})
                    {!gw.enabled ? ` — ${t('gateways.statusDisabled')}` : ''}
                  </option>
                ))}
              </select>
              <p className="text-[11px] text-slate-500 dark:text-slate-400">
                {allowDirectGatewayOverride
                  ? t('clientModals.gatewayHint')
                  : t('clientModals.gatewayMemberHint')}
              </p>
            </div>
          )}

          <div className="pt-4 border-t border-slate-200 dark:border-slate-800 flex items-center justify-end gap-3">
            <button
              type="button"
              onClick={onClose}
              className="px-4 py-2 text-sm font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-lg hover:bg-slate-50 dark:hover:bg-slate-700 transition-colors cursor-pointer whitespace-nowrap"
            >
              {t('clientModals.cancel')}
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="px-4 py-2 text-sm font-semibold text-white bg-emerald-700 dark:bg-emerald-600 rounded-lg hover:bg-emerald-800 dark:hover:bg-emerald-500 disabled:opacity-50 transition-colors cursor-pointer whitespace-nowrap"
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
  const [profile, setProfile] = useState<'standard' | 'fritzbox'>('standard');

  useEffect(() => {
    setProfile('standard');
    setCopied(false);
  }, [client?.id]);

  if (!client) return null;

  const configText = buildClientConfig(client, server, { profile });

  const handleCopy = async () => {
    await navigator.clipboard.writeText(configText);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  const handleDownloadStandard = () => {
    triggerFileDownload(
      `${sanitizeFilename(client.name)}.conf`,
      buildClientConfig(client, server, { profile: 'standard' })
    );
  };

  const handleDownloadFritzBox = () => {
    triggerFileDownload(
      `${sanitizeFilename(client.name)}-fritzbox.conf`,
      buildClientConfig(client, server, { profile: 'fritzbox' })
    );
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/45 dark:bg-black/70 p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="qr-modal-title"
    >
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl w-full max-w-2xl overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <div>
            <h2 id="qr-modal-title" className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
              {client.name}
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums mt-0.5">
              {client.ipv4Address}/32
              {client.ipv4RoutedSubnets ? ` · IPv4: ${client.ipv4RoutedSubnets}` : ''}
              {server.ipv6Enabled && client.ipv6Address ? ` · ${client.ipv6Address}/128` : ''}
              {client.ipv6RoutedSubnets ? ` · ${t('clients.subnetPrefix', { subnets: client.ipv6RoutedSubnets })}` : ''}
              {` · ${server.endpoint}:${server.listenPort}`}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label={t('clientModals.closeModal')}
            className="p-1.5 text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {!client.privateKey && (
          <div className="mx-6 mt-5 bg-amber-50 dark:bg-amber-950/40 border border-amber-200 dark:border-amber-800/70 rounded-lg px-4 py-3 text-xs text-amber-950 dark:text-amber-200 leading-relaxed">
            {t('clientModals.importedPeerNoPrivateKey')}
          </div>
        )}

        <div className="px-6 pt-5 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div className="inline-flex rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-800/70 p-0.5 self-start">
            <button
              type="button"
              onClick={() => setProfile('standard')}
              className={`px-3 py-1 text-xs font-medium rounded-md transition-colors cursor-pointer ${
                profile === 'standard'
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
              }`}
            >
              {t('clientModals.profileStandard')}
            </button>
            <button
              type="button"
              onClick={() => setProfile('fritzbox')}
              className={`inline-flex items-center gap-1.5 px-3 py-1 text-xs font-medium rounded-md transition-colors cursor-pointer ${
                profile === 'fritzbox'
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
              }`}
            >
              <Router className="w-3.5 h-3.5 text-emerald-700 dark:text-emerald-400" />
              <span>{t('clientModals.profileFritzBox')}</span>
            </button>
          </div>
          {profile === 'fritzbox' && (
            <span className="text-xs text-emerald-800 dark:text-emerald-300">{t('clientModals.fritzBoxHint')}</span>
          )}
        </div>

        <div className="p-6 grid grid-cols-1 md:grid-cols-12 gap-6 items-start">
          <div className="md:col-span-5 flex flex-col items-center">
            <div className="p-4 bg-white border border-slate-200 dark:border-slate-700 rounded-xl">
              <QRCodeSVG value={configText} size={196} level="M" includeMargin={false} />
            </div>
            <p className="text-xs text-slate-500 dark:text-slate-400 text-center mt-3 leading-relaxed">
              {t('clientModals.qrScanHint')}
            </p>
          </div>

          <div className="md:col-span-7 space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                {profile === 'fritzbox'
                  ? t('clientModals.configFileFritzBoxLabel')
                  : t('clientModals.configFileLabel')}
              </span>
              <button
                type="button"
                onClick={handleCopy}
                className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-700 dark:text-slate-300 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer"
              >
                {copied ? <Check className="w-3.5 h-3.5 text-emerald-700 dark:text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                <span>{copied ? t('clientModals.copied') : t('clientModals.copy')}</span>
              </button>
            </div>
            <pre className="bg-slate-900 dark:bg-slate-950 text-slate-100 dark:border dark:border-slate-800 rounded-lg p-3.5 text-xs font-mono overflow-x-auto leading-relaxed max-h-64">
              {configText}
            </pre>
          </div>
        </div>

        <div className="px-6 py-4 border-t border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-800/50 flex flex-wrap items-center justify-end gap-2.5">
          <button
            type="button"
            onClick={onClose}
            className="px-4 py-2 text-sm font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-700 transition-colors cursor-pointer whitespace-nowrap"
          >
            {t('clientModals.close')}
          </button>
          <button
            type="button"
            onClick={handleDownloadFritzBox}
            className="inline-flex items-center gap-2 px-4 py-2 text-sm font-semibold text-slate-900 dark:text-slate-100 bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-700 transition-colors cursor-pointer whitespace-nowrap"
          >
            <Router className="w-4 h-4 text-emerald-700 dark:text-emerald-400" />
            <span>{t('clientModals.downloadFritzBoxConf')}</span>
          </button>
          <button
            type="button"
            onClick={handleDownloadStandard}
            className="inline-flex items-center gap-2 px-4 py-2 text-sm font-semibold text-white bg-emerald-700 dark:bg-emerald-600 rounded-lg hover:bg-emerald-800 dark:hover:bg-emerald-500 transition-colors cursor-pointer whitespace-nowrap"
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
  allUsers?: UserProfile[];
  gateways?: InternetGatewaySummary[];
  canAssignGateway?: boolean;
  allowDirectGatewayOverride?: boolean;
  canRequestIpv4Subnets?: boolean;
  maxIpv4SubnetPrefix?: number | null;
  maxIpv6SubnetPrefix?: number | null;
  server: ServerSettings;
  clients?: WireGuardClient[];
  onClose: () => void;
  onSave: (
    client: WireGuardClient,
    updates: {
      name: string;
      ownerId?: string;
      allowedIPs: string;
      dns: string;
      persistentKeepalive: number;
      notes: string;
      regenerateKeys: boolean;
      ipv4RoutedSubnets?: string;
      assignIpv4Subnet?: boolean;
      ipv4SubnetPrefixLength?: number;
      clearIpv4Subnets?: boolean;
      ipv6RoutedSubnets?: string;
      assignIpv6Subnet?: boolean;
      ipv6SubnetPrefixLength?: number;
      clearIpv6Subnets?: boolean;
      internetGatewayId?: string | null;
    }
  ) => Promise<void>;
}

export const EditClientModal: React.FC<EditClientModalProps> = ({
  client,
  isAdmin,
  allUsers = [],
  gateways = [],
  canAssignGateway = false,
  allowDirectGatewayOverride = true,
  canRequestIpv4Subnets = false,
  maxIpv4SubnetPrefix = null,
  maxIpv6SubnetPrefix = null,
  server,
  clients = [],
  onClose,
  onSave,
}) => {
  const { t } = useI18n();
  const [name, setName] = useState('');
  const [ownerId, setOwnerId] = useState('');
  const [allowedIPs, setAllowedIPs] = useState('');
  const [dns, setDns] = useState('');
  const [persistentKeepalive, setPersistentKeepalive] = useState(25);
  const [ipv4RoutedSubnets, setIpv4RoutedSubnets] = useState('');
  const [editIpv4PrefixLen, setEditIpv4PrefixLen] = useState(24);
  const [userIpv4Action, setUserIpv4Action] = useState<'keep' | 'assign' | 'clear'>('keep');
  const [ipv6RoutedSubnets, setIpv6RoutedSubnets] = useState('');
  const [editSubnetPrefixLen, setEditSubnetPrefixLen] = useState(64);
  const [userIpv6Action, setUserIpv6Action] = useState<'keep' | 'assign' | 'clear'>('keep');
  const [internetGatewayId, setInternetGatewayId] = useState('');
  const [notes, setNotes] = useState('');
  const [regenerateKeys, setRegenerateKeys] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const ipv4PoolCidr = server.ipv4DelegationPrefix || '10.100.0.0/16';
  const parsedPool = parseIpv4CidrRange(ipv4PoolCidr);
  const poolMinIpv4Prefix = Math.max(16, parsedPool?.prefix ?? 16);
  const effectiveUserMaxIpv4Prefix = Math.max(
    poolMinIpv4Prefix,
    Math.min(30, maxIpv4SubnetPrefix ?? server.ipv4DelegationMaxSizePrefix ?? 24)
  );
  const minIpv4Prefix = isAdmin ? poolMinIpv4Prefix : effectiveUserMaxIpv4Prefix;
  const defaultIpv4Prefix = Math.max(minIpv4Prefix, 24);
  const allowedIpv4Prefixes: number[] = [];
  for (let p = minIpv4Prefix; p <= 30; p++) {
    allowedIpv4Prefixes.push(p);
  }

  const effectiveUserMaxIpv6Prefix = Math.max(
    56,
    Math.min(64, maxIpv6SubnetPrefix ?? server.ipv6DelegationMaxSizePrefix ?? 64)
  );
  const minIpv6Prefix = isAdmin ? 56 : effectiveUserMaxIpv6Prefix;
  const allowedIpv6Prefixes: number[] = [];
  for (let p = 64; p >= minIpv6Prefix; p--) {
    allowedIpv6Prefixes.push(p);
  }

  useEffect(() => {
    if (client) {
      setName(client.name);
      setOwnerId(client.ownerId);
      setAllowedIPs(client.allowedIPs);
      setDns(client.dns);
      setPersistentKeepalive(client.persistentKeepalive);
      setIpv4RoutedSubnets(client.ipv4RoutedSubnets || '');
      setEditIpv4PrefixLen(defaultIpv4Prefix);
      setUserIpv4Action('keep');
      setIpv6RoutedSubnets(client.ipv6RoutedSubnets || '');
      setEditSubnetPrefixLen(64);
      setUserIpv6Action('keep');
      setInternetGatewayId(client.internetGatewayId || '');
      setNotes(client.notes || '');
      setRegenerateKeys(false);
      setError(null);
    }
  }, [client, defaultIpv4Prefix]);

  if (!client) return null;

  const otherClients = clients.filter((c) => c.id !== client.id);
  const selectedNewOwner =
    isAdmin && ownerId && ownerId !== client.ownerId
      ? allUsers.find((u) => u.uid === ownerId) || null
      : null;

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
        ...(isAdmin && ownerId && ownerId !== client.ownerId ? { ownerId } : {}),
        allowedIPs,
        dns,
        persistentKeepalive,
        notes,
        regenerateKeys,
        ...(isAdmin
          ? { ipv4RoutedSubnets: ipv4RoutedSubnets.trim() }
          : userIpv4Action === 'clear'
            ? { clearIpv4Subnets: true }
            : userIpv4Action === 'assign' && canRequestIpv4Subnets
              ? { assignIpv4Subnet: true, ipv4SubnetPrefixLength: editIpv4PrefixLen }
              : {}),
        ...(server.ipv6Enabled
          ? isAdmin
            ? { ipv6RoutedSubnets: ipv6RoutedSubnets.trim() }
            : userIpv6Action === 'clear'
              ? { clearIpv6Subnets: true }
              : userIpv6Action === 'assign' && canRequestIpv4Subnets
                ? { assignIpv6Subnet: true, ipv6SubnetPrefixLength: editSubnetPrefixLen }
                : {}
          : {}),
        ...(canAssignGateway ? { internetGatewayId: internetGatewayId || null } : {}),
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
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/45 dark:bg-black/70 p-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="edit-client-title"
    >
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl w-full max-w-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <div>
            <h2 id="edit-client-title" className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
              {t('clientModals.editTitle')}
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 font-mono tabular-nums mt-0.5">
              {client.ipv4Address}
              {server.ipv6Enabled && client.ipv6Address ? ` · ${client.ipv6Address}` : ''}
              {` · PublicKey: ${client.publicKey.slice(0, 14)}...`}
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label={t('clientModals.closeModal')}
            className="p-1.5 text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="p-6 space-y-4 max-h-[82vh] overflow-y-auto">
          {error && (
            <div className="bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900/70 rounded-lg p-3 text-sm text-red-800 dark:text-red-200">
              {error}
            </div>
          )}

          <div>
            <label htmlFor="edit-name" className="block text-sm font-medium text-slate-700 dark:text-slate-300 mb-1">
              {t('clientModals.nameLabel')}
            </label>
            <input
              id="edit-name"
              type="text"
              required
              maxLength={64}
              value={name}
              onChange={(e) => setName(e.target.value)}
              className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
            />
          </div>

          {isAdmin && allUsers.length > 0 && (
            <div className="space-y-2">
              <label htmlFor="edit-owner" className="block text-sm font-medium text-slate-700 dark:text-slate-300">
                {t('clientModals.assignedUserLabel')}
              </label>
              <select
                id="edit-owner"
                value={ownerId}
                onChange={(e) => setOwnerId(e.target.value)}
                className="w-full px-3 py-2 text-sm border border-slate-300 dark:border-slate-700 rounded-lg bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-emerald-600/20 focus:border-emerald-700 dark:focus:border-emerald-500"
              >
                {allUsers.map((u) => {
                  const isSuspendedOther = u.status !== 'active' && u.uid !== client.ownerId;
                  return (
                    <option key={u.uid} value={u.uid} disabled={isSuspendedOther}>
                      {t('clientModals.userQuotaOption', {
                        name: u.displayName,
                        email: u.email,
                        used: u.connectionCount,
                        max:
                          hasPermission(u, 'clients.manage_all') || u.maxConnections === null
                            ? '∞'
                            : u.maxConnections,
                      })}
                      {u.status !== 'active' ? ` (${t('clientModals.userSuspendedSuffix')})` : ''}
                    </option>
                  );
                })}
              </select>

              {selectedNewOwner && (
                <div className="bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-800/70 rounded-lg px-3.5 py-2.5 text-xs text-emerald-950 dark:text-emerald-200 space-y-1">
                  <div className="font-semibold">
                    {t('clientModals.reassignPreviewTitle', {
                      from: `${client.ownerName} (${client.ownerEmail})`,
                      to: `${selectedNewOwner.displayName} (${selectedNewOwner.email})`,
                    })}
                  </div>
                  <p className="text-emerald-900/90 dark:text-emerald-300/90 leading-relaxed">
                    {t('clientModals.reassignPreviewDesc')}
                  </p>
                </div>
              )}
            </div>
          )}

          <div>
            <label htmlFor="edit-allowed" className="block text-sm font-medium text-slate-700 dark:text-slate-300 mb-1">
              {t('clientModals.allowedIpsShort')}
            </label>
            <input
              id="edit-allowed"
              type="text"
              required
              maxLength={200}
              value={allowedIPs}
              onChange={(e) => setAllowedIPs(e.target.value)}
              className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
            />
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label htmlFor="edit-dns" className="block text-sm font-medium text-slate-700 dark:text-slate-300 mb-1">
                {t('clientModals.dnsShort')}
              </label>
              <input
                id="edit-dns"
                type="text"
                maxLength={120}
                value={dns}
                onChange={(e) => setDns(e.target.value)}
                className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
              />
            </div>
            <div>
              <label htmlFor="edit-keepalive" className="block text-sm font-medium text-slate-700 dark:text-slate-300 mb-1">
                {t('clientModals.keepaliveLabel')}
              </label>
              <input
                id="edit-keepalive"
                type="number"
                min={0}
                max={300}
                value={persistentKeepalive}
                onChange={(e) => setPersistentKeepalive(Number(e.target.value))}
                className="w-full px-3 py-2 text-sm font-mono tabular-nums bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
              />
            </div>
          </div>

          {/* IPv4 Routed Subnets (Networks behind VPN client) */}
          {isAdmin ? (
            <div className="bg-slate-50 dark:bg-slate-800/50 border border-slate-200 dark:border-slate-800 rounded-lg p-3.5">
              <FreeSubnetPicker
                family="ipv4"
                poolCidr={ipv4PoolCidr}
                tunnelCidr={server.ipv4Cidr}
                prefixLength={editIpv4PrefixLen}
                onPrefixLengthChange={setEditIpv4PrefixLen}
                allowedPrefixes={allowedIpv4Prefixes}
                selectedSubnets={parseIpv4SubnetList(ipv4RoutedSubnets)}
                onChange={(next) => setIpv4RoutedSubnets(next.join(', '))}
                otherClients={otherClients}
                label={t('clientModals.routedIpv4EditLabel')}
                hint={t('clientModals.routedIpv4HintAdmin', { pool: ipv4PoolCidr })}
                idPrefix="edit-ipv4"
              />
            </div>
          ) : canRequestIpv4Subnets ? (
            <div className="bg-slate-50 dark:bg-slate-800/50 border border-slate-200 dark:border-slate-800 rounded-lg p-3.5 space-y-2.5">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                  {t('clientModals.routedIpv4EditLabel')}
                </span>
                {client.ipv4RoutedSubnets && userIpv4Action !== 'clear' && (
                  <button
                    type="button"
                    onClick={() => setUserIpv4Action('clear')}
                    className="text-xs font-medium text-red-700 dark:text-red-400 hover:text-red-800 dark:hover:text-red-300 cursor-pointer"
                  >
                    {t('clientModals.releaseIpv4Subnet')}
                  </button>
                )}
              </div>

              {client.ipv4RoutedSubnets && userIpv4Action === 'keep' && (
                <div className="flex items-center justify-between gap-2 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-md px-3 py-2">
                  <span className="text-xs font-mono font-semibold text-emerald-800 dark:text-emerald-300">
                    {client.ipv4RoutedSubnets}
                  </span>
                  <button
                    type="button"
                    onClick={() => setUserIpv4Action('assign')}
                    className="text-xs font-medium text-slate-700 dark:text-slate-300 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer"
                  >
                    {t('clientModals.changeIpv4SubnetSize')}
                  </button>
                </div>
              )}

              {userIpv4Action === 'clear' && (
                <div className="flex items-center justify-between gap-2 text-xs text-amber-900 dark:text-amber-200 bg-amber-50 dark:bg-amber-950/40 border border-amber-200 dark:border-amber-800/70 rounded-md px-3 py-2">
                  <span>{t('clientModals.ipv4SubnetWillBeReleased')}</span>
                  <button
                    type="button"
                    onClick={() => setUserIpv4Action('keep')}
                    className="font-medium underline cursor-pointer"
                  >
                    {t('clientModals.undo')}
                  </button>
                </div>
              )}

              {((!client.ipv4RoutedSubnets && userIpv4Action !== 'clear') || userIpv4Action === 'assign') && (
                <div className="space-y-2">
                  <label className="inline-flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={userIpv4Action === 'assign'}
                      onChange={(e) => setUserIpv4Action(e.target.checked ? 'assign' : 'keep')}
                      className="w-4 h-4 rounded border-slate-300 dark:border-slate-600 text-emerald-700 dark:text-emerald-500 focus:ring-emerald-600"
                    />
                    <span>{t('clientModals.assignNewIpv4SubnetCheckbox')}</span>
                  </label>

                  {userIpv4Action === 'assign' && (
                    <div className="space-y-1.5">
                      <select
                        aria-label={t('clientModals.ipv4SubnetSizeLabel')}
                        value={editIpv4PrefixLen}
                        onChange={(e) => setEditIpv4PrefixLen(Number(e.target.value))}
                        className="w-full px-2.5 py-1.5 text-sm font-mono bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                      >
                        {allowedIpv4Prefixes.map((prefix) => (
                          <option key={prefix} value={prefix}>
                            /{prefix} ({ipv4UsableHostCount(prefix).toLocaleString()} Hosts)
                          </option>
                        ))}
                      </select>
                      <p className="text-[11px] text-slate-500 dark:text-slate-400">
                        {t('clientModals.routedIpv4HintUser', {
                          pool: ipv4PoolCidr,
                          prefix: editIpv4PrefixLen,
                        })}
                      </p>
                    </div>
                  )}
                </div>
              )}
            </div>
          ) : client.ipv4RoutedSubnets ? (
            <div className="bg-slate-50 dark:bg-slate-800/50 border border-slate-200 dark:border-slate-800 rounded-lg px-3.5 py-2.5">
              <div className="text-xs font-medium text-slate-600 dark:text-slate-400">
                {t('clientModals.routedIpv4EditLabel')}
              </div>
              <div className="text-xs font-mono font-semibold text-emerald-800 dark:text-emerald-300 mt-0.5">
                {client.ipv4RoutedSubnets}
              </div>
            </div>
          ) : null}

          {server.ipv6Enabled &&
            (isAdmin ? (
              <div className="bg-slate-50 dark:bg-slate-800/50 border border-slate-200 dark:border-slate-800 rounded-lg p-3.5">
                <FreeSubnetPicker
                  family="ipv6"
                  poolCidr={server.ipv6DelegationPrefix || 'fd00:8:1::/48'}
                  tunnelCidr={server.ipv6Cidr}
                  prefixLength={editSubnetPrefixLen}
                  onPrefixLengthChange={setEditSubnetPrefixLen}
                  allowedPrefixes={allowedIpv6Prefixes}
                  selectedSubnets={parseIpv6SubnetList(ipv6RoutedSubnets)}
                  onChange={(next) => setIpv6RoutedSubnets(next.join(', '))}
                  otherClients={otherClients}
                  label={t('clientModals.routedIpv6EditLabel')}
                  hint={t('clientModals.routedIpv6Hint')}
                  idPrefix="edit-ipv6"
                />
              </div>
            ) : canRequestIpv4Subnets ? (
              <div className="bg-slate-50 dark:bg-slate-800/50 border border-slate-200 dark:border-slate-800 rounded-lg p-3.5 space-y-2.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                    {t('clientModals.routedIpv6EditLabel')}
                  </span>
                  {client.ipv6RoutedSubnets && userIpv6Action !== 'clear' && (
                    <button
                      type="button"
                      onClick={() => setUserIpv6Action('clear')}
                      className="text-xs font-medium text-red-700 dark:text-red-400 hover:text-red-800 dark:hover:text-red-300 cursor-pointer"
                    >
                      {t('clientModals.releaseIpv6Subnet')}
                    </button>
                  )}
                </div>

                {client.ipv6RoutedSubnets && userIpv6Action === 'keep' && (
                  <div className="flex items-center justify-between gap-2 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-md px-3 py-2">
                    <span className="text-xs font-mono font-semibold text-emerald-800 dark:text-emerald-300">
                      {client.ipv6RoutedSubnets}
                    </span>
                    <button
                      type="button"
                      onClick={() => setUserIpv6Action('assign')}
                      className="text-xs font-medium text-slate-700 dark:text-slate-300 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer"
                    >
                      {t('clientModals.changeIpv4SubnetSize')}
                    </button>
                  </div>
                )}

                {userIpv6Action === 'clear' && (
                  <div className="flex items-center justify-between gap-2 text-xs text-amber-900 dark:text-amber-200 bg-amber-50 dark:bg-amber-950/40 border border-amber-200 dark:border-amber-800/70 rounded-md px-3 py-2">
                    <span>{t('clientModals.ipv6SubnetWillBeReleased')}</span>
                    <button
                      type="button"
                      onClick={() => setUserIpv6Action('keep')}
                      className="font-medium underline cursor-pointer"
                    >
                      {t('clientModals.undo')}
                    </button>
                  </div>
                )}

                {((!client.ipv6RoutedSubnets && userIpv6Action !== 'clear') ||
                  userIpv6Action === 'assign') && (
                  <div className="space-y-2">
                    <label className="inline-flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                      <input
                        type="checkbox"
                        checked={userIpv6Action === 'assign'}
                        onChange={(e) => setUserIpv6Action(e.target.checked ? 'assign' : 'keep')}
                        className="w-4 h-4 rounded border-slate-300 dark:border-slate-600 text-emerald-700 dark:text-emerald-500 focus:ring-emerald-600"
                      />
                      <span>{t('clientModals.assignNewIpv6SubnetCheckbox')}</span>
                    </label>

                    {userIpv6Action === 'assign' && (
                      <div className="space-y-1.5">
                        <select
                          aria-label={t('clientModals.subnetPrefixAria')}
                          value={editSubnetPrefixLen}
                          onChange={(e) => setEditSubnetPrefixLen(Number(e.target.value))}
                          className="w-full px-2.5 py-1.5 text-sm font-mono bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                        >
                          {allowedIpv6Prefixes.map((prefix) => (
                            <option key={prefix} value={prefix}>
                              /{prefix} ({Math.pow(2, 64 - prefix)} × /64)
                            </option>
                          ))}
                        </select>
                        <p className="text-[11px] text-slate-500 dark:text-slate-400">
                          {t('clientModals.routedIpv6HintUser', {
                            pool: server.ipv6DelegationPrefix || 'fd00:8:1::/48',
                            prefix: editSubnetPrefixLen,
                          })}
                        </p>
                      </div>
                    )}
                  </div>
                )}
              </div>
            ) : client.ipv6RoutedSubnets ? (
              <div className="bg-slate-50 dark:bg-slate-800/50 border border-slate-200 dark:border-slate-800 rounded-lg px-3.5 py-2.5">
                <div className="text-xs font-medium text-slate-600 dark:text-slate-400">
                  {t('clientModals.routedIpv6EditLabel')}
                </div>
                <div className="text-xs font-mono font-semibold text-emerald-800 dark:text-emerald-300 mt-0.5">
                  {client.ipv6RoutedSubnets}
                </div>
              </div>
            ) : null)}

          {canAssignGateway && gateways.length > 0 && (
            <div className="bg-slate-50 dark:bg-slate-800/50 border border-slate-200 dark:border-slate-800 rounded-lg p-3.5 space-y-1.5">
              <label
                htmlFor="edit-gateway"
                className="inline-flex items-center gap-1.5 text-xs font-semibold text-slate-800 dark:text-slate-200"
              >
                <Globe className="w-3.5 h-3.5 text-emerald-700 dark:text-emerald-400" />
                <span>{t('clientModals.gatewayLabel')}</span>
              </label>
              <select
                id="edit-gateway"
                value={internetGatewayId}
                onChange={(e) => setInternetGatewayId(e.target.value)}
                className="w-full px-3 py-1.5 text-xs bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
              >
                <option value="">{t('clientModals.gatewayInherit')}</option>
                {allowDirectGatewayOverride && (
                  <option value={GATEWAY_DIRECT_OVERRIDE}>
                    {t('clientModals.gatewayDirectServer')}
                  </option>
                )}
                {internetGatewayId &&
                  (internetGatewayId === GATEWAY_DIRECT_OVERRIDE
                    ? !allowDirectGatewayOverride
                    : !gateways.some((gw) => gw.id === internetGatewayId)) && (
                    <option value={internetGatewayId}>
                      {internetGatewayId === GATEWAY_DIRECT_OVERRIDE
                        ? t('clientModals.gatewayDirectServer')
                        : `${client.effectiveInternetGatewayName || internetGatewayId} (${t('clientModals.gatewayCurrentAssigned')})`}
                    </option>
                  )}
                {gateways.map((gw) => (
                  <option key={gw.id} value={gw.id}>
                    {gw.name} ({gw.interfaceName})
                    {!gw.enabled ? ` — ${t('gateways.statusDisabled')}` : ''}
                  </option>
                ))}
              </select>
              <p className="text-[11px] text-slate-500 dark:text-slate-400">
                {client.effectiveInternetGatewayName
                  ? t('clientModals.gatewayEffectiveHint', {
                      name: client.effectiveInternetGatewayName,
                      source: t(`clients.gatewaySource.${client.effectiveInternetGatewaySource || 'default'}`),
                    })
                  : allowDirectGatewayOverride
                    ? t('clientModals.gatewayHint')
                    : t('clientModals.gatewayMemberHint')}
              </p>
            </div>
          )}

          <div>
            <label htmlFor="edit-notes" className="block text-sm font-medium text-slate-700 dark:text-slate-300 mb-1">
              {t('clientModals.notesLabel')}
            </label>
            <input
              id="edit-notes"
              type="text"
              maxLength={240}
              value={notes}
              onChange={(e) => setNotes(e.target.value)}
              className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
            />
          </div>

          <label className="flex items-start gap-2.5 p-3 bg-amber-50 dark:bg-amber-950/40 border border-amber-200 dark:border-amber-800/70 rounded-lg cursor-pointer">
            <input
              type="checkbox"
              checked={regenerateKeys}
              onChange={(e) => setRegenerateKeys(e.target.checked)}
              className="mt-0.5 w-4 h-4 rounded border-amber-400 dark:border-amber-600 text-amber-700"
            />
            <span className="text-xs text-amber-900 dark:text-amber-200 leading-relaxed">
              <span className="font-semibold inline-flex items-center gap-1">
                <RefreshCw className="w-3 h-3" /> {t('clientModals.rotateKeysTitle')}
              </span>{' '}
              {t('clientModals.rotateKeysDesc')}
            </span>
          </label>

          <div className="pt-4 border-t border-slate-200 dark:border-slate-800 flex items-center justify-end gap-3">
            <button
              type="button"
              onClick={onClose}
              className="px-4 py-2 text-sm font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-lg hover:bg-slate-50 dark:hover:bg-slate-700 transition-colors cursor-pointer whitespace-nowrap"
            >
              {t('clientModals.cancel')}
            </button>
            <button
              type="submit"
              disabled={saving}
              className="px-4 py-2 text-sm font-semibold text-white bg-slate-900 dark:bg-slate-100 dark:text-slate-900 rounded-lg hover:bg-slate-800 dark:hover:bg-white disabled:opacity-50 transition-colors cursor-pointer whitespace-nowrap"
            >
              {saving ? t('clientModals.saving') : t('clientModals.saveChanges')}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
