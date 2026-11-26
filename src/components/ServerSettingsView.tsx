import React, { useEffect, useState } from 'react';
import { Check, Copy, Download, Eye, EyeOff, RefreshCw, Save } from 'lucide-react';
import { useI18n } from '../lib/i18n';
import {
  buildNatHooks,
  buildServerConfig,
  generateWireGuardKeypair,
  ipv4UsableHostCount,
  parseIpv4CidrRange,
  triggerFileDownload,
} from '../lib/wireguard';
import type {
  ServerSecrets,
  ServerSettings,
  UserProfile,
  WireGuardClient,
} from '../types/wireguard';
import { WireGuardServiceControl } from './WireGuardServiceControl';

interface ServerSettingsViewProps {
  server: ServerSettings;
  secrets: ServerSecrets | null;
  clients: WireGuardClient[];
  users: UserProfile[];
  canControlServer?: boolean;
  onSave: (
    nextSettings: Omit<ServerSettings, 'updatedAt' | 'updatedBy'>,
    nextSecrets: Omit<ServerSecrets, 'updatedAt' | 'updatedBy'>
  ) => Promise<void>;
  onApplyDefaultLimitToAll: (limit: number) => Promise<void>;
}

export const ServerSettingsView: React.FC<ServerSettingsViewProps> = ({
  server,
  secrets,
  clients,
  users,
  canControlServer = true,
  onSave,
  onApplyDefaultLimitToAll,
}) => {
  const { t } = useI18n();
  const [interfaceName, setInterfaceName] = useState(server.interfaceName);
  const [endpoint, setEndpoint] = useState(server.endpoint);
  const [listenPort, setListenPort] = useState(server.listenPort);
  const [serverPublicKey, setServerPublicKey] = useState(server.serverPublicKey);
  const [serverPrivateKey, setServerPrivateKey] = useState(secrets?.serverPrivateKey || '');
  const [ipv4Cidr, setIpv4Cidr] = useState(server.ipv4Cidr);
  const [ipv4DelegationPrefix, setIpv4DelegationPrefix] = useState(
    server.ipv4DelegationPrefix || '10.100.0.0/16'
  );
  const [ipv4DelegationMaxSizePrefix, setIpv4DelegationMaxSizePrefix] = useState(
    server.ipv4DelegationMaxSizePrefix || 24
  );
  const [ipv6Cidr, setIpv6Cidr] = useState(server.ipv6Cidr);
  const [ipv6Enabled, setIpv6Enabled] = useState(server.ipv6Enabled);
  const [ipv6DelegationPrefix, setIpv6DelegationPrefix] = useState(
    server.ipv6DelegationPrefix || 'fd00:8:1::/48'
  );
  const [ipv6DelegationMaxSizePrefix, setIpv6DelegationMaxSizePrefix] = useState(
    server.ipv6DelegationMaxSizePrefix || 64
  );
  const [ipv6Nat66Enabled, setIpv6Nat66Enabled] = useState(server.ipv6Nat66Enabled ?? true);
  const [wanInterface, setWanInterface] = useState(server.wanInterface || 'eth0');
  const [dns, setDns] = useState(server.dns);
  const [mtu, setMtu] = useState(server.mtu);
  const [persistentKeepalive, setPersistentKeepalive] = useState(server.persistentKeepalive);
  const [defaultAllowedIPs, setDefaultAllowedIPs] = useState(server.defaultAllowedIPs);
  const [defaultConnectionLimit, setDefaultConnectionLimit] = useState(server.defaultConnectionLimit);
  const [postUp, setPostUp] = useState(secrets?.postUp || '');
  const [postDown, setPostDown] = useState(secrets?.postDown || '');

  const [showPrivateKey, setShowPrivateKey] = useState(false);
  const [confirmRotate, setConfirmRotate] = useState(false);
  const [saving, setSaving] = useState(false);
  const [applyingLimit, setApplyingLimit] = useState(false);
  const [savedNotice, setSavedNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [copiedConf, setCopiedConf] = useState(false);

  useEffect(() => {
    setInterfaceName(server.interfaceName);
    setEndpoint(server.endpoint);
    setListenPort(server.listenPort);
    setServerPublicKey(server.serverPublicKey);
    setIpv4Cidr(server.ipv4Cidr);
    setIpv4DelegationPrefix(server.ipv4DelegationPrefix || '10.100.0.0/16');
    setIpv4DelegationMaxSizePrefix(server.ipv4DelegationMaxSizePrefix || 24);
    setIpv6Cidr(server.ipv6Cidr);
    setIpv6Enabled(server.ipv6Enabled);
    setIpv6DelegationPrefix(server.ipv6DelegationPrefix || 'fd00:8:1::/48');
    setIpv6DelegationMaxSizePrefix(server.ipv6DelegationMaxSizePrefix || 64);
    setIpv6Nat66Enabled(server.ipv6Nat66Enabled ?? true);
    setWanInterface(server.wanInterface || 'eth0');
    setDns(server.dns);
    setMtu(server.mtu);
    setPersistentKeepalive(server.persistentKeepalive);
    setDefaultAllowedIPs(server.defaultAllowedIPs);
    setDefaultConnectionLimit(server.defaultConnectionLimit);
  }, [server]);

  useEffect(() => {
    if (secrets) {
      setServerPrivateKey(secrets.serverPrivateKey);
      setPostUp(secrets.postUp);
      setPostDown(secrets.postDown);
    }
  }, [secrets]);

  const handleRotateKeys = () => {
    const next = generateWireGuardKeypair();
    setServerPublicKey(next.publicKey);
    setServerPrivateKey(next.privateKey);
    setConfirmRotate(false);
    setSavedNotice(t('server.noticeKeysRotated'));
  };

  const handleGenerateNatHooks = () => {
    const generated = buildNatHooks({
      ipv4Cidr,
      ipv4DelegationPrefix,
      ipv6Enabled,
      ipv6Cidr,
      ipv6DelegationPrefix,
      ipv6Nat66Enabled,
      wanInterface,
    });
    setPostUp(generated.postUp);
    setPostDown(generated.postDown);
    setSavedNotice(t('server.noticeHooksUpdated'));
  };

  const parsedIpv4Pool = parseIpv4CidrRange(ipv4DelegationPrefix);
  const validIpv4Pool =
    parsedIpv4Pool && parsedIpv4Pool.prefix >= 8 && parsedIpv4Pool.prefix <= 16 && parsedIpv4Pool.isAligned
      ? parsedIpv4Pool
      : null;
  const maxSubnetsAtLimit =
    validIpv4Pool && ipv4DelegationMaxSizePrefix >= validIpv4Pool.prefix
      ? Math.pow(2, ipv4DelegationMaxSizePrefix - validIpv4Pool.prefix)
      : null;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setError(null);
    setSavedNotice(null);
    try {
      await onSave(
        {
          interfaceName: interfaceName.trim() || 'wg0',
          endpoint: endpoint.trim(),
          listenPort: Number(listenPort),
          serverPublicKey,
          ipv4Cidr: ipv4Cidr.trim(),
          ipv4DelegationPrefix: ipv4DelegationPrefix.trim() || '10.100.0.0/16',
          ipv4DelegationMaxSizePrefix: Number(ipv4DelegationMaxSizePrefix) || 24,
          ipv6Cidr: ipv6Cidr.trim(),
          ipv6Enabled,
          ipv6DelegationPrefix: ipv6DelegationPrefix.trim() || 'fd00:8:1::/48',
          ipv6DelegationMaxSizePrefix: Number(ipv6DelegationMaxSizePrefix) || 64,
          ipv6Nat66Enabled,
          wanInterface: wanInterface.trim() || 'eth0',
          dns: dns.trim(),
          mtu: Number(mtu),
          persistentKeepalive: Number(persistentKeepalive),
          defaultAllowedIPs: defaultAllowedIPs.trim(),
          defaultConnectionLimit: Math.max(0, Math.min(100, Number(defaultConnectionLimit))),
          ssoAllowedDomains: server.ssoAllowedDomains,
          ssoAutoProvision: server.ssoAutoProvision,
        },
        {
          serverPrivateKey,
          postUp,
          postDown,
          ssoClientSecret: secrets?.ssoClientSecret || '',
        }
      );
      setSavedNotice(t('server.noticeSaved'));
    } catch (err) {
      setError(err instanceof Error ? err.message : t('server.errSave'));
    } finally {
      setSaving(false);
    }
  };

  const handleApplyToExisting = async () => {
    setApplyingLimit(true);
    setError(null);
    try {
      await onApplyDefaultLimitToAll(defaultConnectionLimit);
      setSavedNotice(
        t('server.noticeLimitApplied', {
          limit: defaultConnectionLimit,
        })
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : t('server.errApplyLimit'));
    } finally {
      setApplyingLimit(false);
    }
  };

  const liveServerConfig = buildServerConfig(
    {
      ...server,
      interfaceName,
      endpoint,
      listenPort: Number(listenPort) || 51820,
      serverPublicKey,
      ipv4Cidr,
      ipv4DelegationPrefix,
      ipv4DelegationMaxSizePrefix: Number(ipv4DelegationMaxSizePrefix) || 24,
      ipv6Cidr,
      ipv6Enabled,
      ipv6DelegationPrefix,
      ipv6DelegationMaxSizePrefix: Number(ipv6DelegationMaxSizePrefix) || 64,
      ipv6Nat66Enabled,
      wanInterface,
      mtu: Number(mtu) || 1420,
    },
    {
      serverPrivateKey,
      postUp,
      postDown,
      ssoClientSecret: secrets?.ssoClientSecret || '',
      updatedBy: server.updatedBy,
      updatedAt: server.updatedAt,
    },
    clients
  );

  return (
    <div className="space-y-6">
      {canControlServer && (
        <WireGuardServiceControl fallbackInterfaceName={interfaceName || 'wg0'} />
      )}
      <form onSubmit={handleSubmit} className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-6">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-200 dark:border-slate-800">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
              {t('server.title')}
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              {t('server.description')}
            </p>
          </div>
          <button
            type="submit"
            disabled={saving}
            className="inline-flex items-center justify-center gap-2 px-4 py-2 text-sm font-semibold text-white bg-emerald-700 dark:bg-emerald-600 rounded-lg hover:bg-emerald-800 dark:hover:bg-emerald-500 disabled:opacity-50 transition-colors cursor-pointer whitespace-nowrap shrink-0"
          >
            <Save className="w-4 h-4" />
            <span>{saving ? t('server.saving') : t('server.saveButton')}</span>
          </button>
        </div>

        {error && (
          <div className="bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900/70 rounded-lg p-3.5 text-sm text-red-800 dark:text-red-200">
            {error}
          </div>
        )}
        {savedNotice && (
          <div className="bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-800/70 rounded-lg p-3.5 text-sm text-emerald-900 dark:text-emerald-200">
            {savedNotice}
          </div>
        )}

        {/* Network & Endpoint */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div>
            <label htmlFor="wg-interface" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              {t('server.interfaceLabel')}
            </label>
            <input
              id="wg-interface"
              type="text"
              required
              maxLength={32}
              value={interfaceName}
              onChange={(e) => setInterfaceName(e.target.value)}
              className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
            />
          </div>
          <div>
            <label htmlFor="wg-endpoint" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              {t('server.endpointLabel')}
            </label>
            <input
              id="wg-endpoint"
              type="text"
              required
              maxLength={253}
              value={endpoint}
              onChange={(e) => setEndpoint(e.target.value)}
              placeholder={t('server.endpointPlaceholder')}
              className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
            />
          </div>
          <div>
            <label htmlFor="wg-port" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              {t('server.listenPortLabel')}
            </label>
            <input
              id="wg-port"
              type="number"
              required
              min={1}
              max={65535}
              value={listenPort}
              onChange={(e) => setListenPort(Number(e.target.value))}
              className="w-full px-3 py-2 text-sm font-mono tabular-nums bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
            />
          </div>
        </div>

        {/* Subnets & Client Defaults */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div>
            <label htmlFor="wg-ipv4" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              {t('server.ipv4SubnetLabel')}
            </label>
            <input
              id="wg-ipv4"
              type="text"
              required
              value={ipv4Cidr}
              onChange={(e) => setIpv4Cidr(e.target.value)}
              className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
            />
          </div>
          <div>
            <label htmlFor="wg-dns" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              {t('server.defaultDnsLabel')}
            </label>
            <input
              id="wg-dns"
              type="text"
              maxLength={120}
              value={dns}
              onChange={(e) => setDns(e.target.value)}
              className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
            />
          </div>
          <div>
            <label htmlFor="wg-allowed" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              {t('server.defaultAllowedIpsLabel')}
            </label>
            <input
              id="wg-allowed"
              type="text"
              required
              maxLength={200}
              value={defaultAllowedIPs}
              onChange={(e) => setDefaultAllowedIPs(e.target.value)}
              className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
            />
          </div>
        </div>

        {/* MTU, Keepalive, Default Connection Limit */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 pt-2 border-t border-slate-200 dark:border-slate-800">
          <div>
            <label htmlFor="wg-mtu" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              {t('server.mtuLabel')}
            </label>
            <input
              id="wg-mtu"
              type="number"
              min={1200}
              max={9000}
              value={mtu}
              onChange={(e) => setMtu(Number(e.target.value))}
              className="w-full px-3 py-2 text-sm font-mono tabular-nums bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
            />
          </div>
          <div>
            <label htmlFor="wg-keepalive" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              {t('server.keepaliveLabel')}
            </label>
            <input
              id="wg-keepalive"
              type="number"
              min={0}
              max={300}
              value={persistentKeepalive}
              onChange={(e) => setPersistentKeepalive(Number(e.target.value))}
              className="w-full px-3 py-2 text-sm font-mono tabular-nums bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
            />
          </div>
          <div>
            <label htmlFor="wg-default-limit" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              {t('server.defaultLimitLabel')}
            </label>
            <div className="flex items-center gap-2">
              <input
                id="wg-default-limit"
                type="number"
                min={0}
                max={100}
                value={defaultConnectionLimit}
                onChange={(e) => setDefaultConnectionLimit(Number(e.target.value))}
                className="w-24 px-3 py-2 text-sm font-mono tabular-nums bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
              />
              <button
                type="button"
                disabled={applyingLimit}
                onClick={handleApplyToExisting}
                className="px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-lg hover:bg-slate-200 dark:hover:bg-slate-700 transition-colors cursor-pointer whitespace-nowrap"
              >
                {applyingLimit ? t('server.applying') : t('server.applyToAllUsers')}
              </button>
            </div>
          </div>
        </div>

        {/* IPv4 Routed Subnets Delegation Pool (Networks behind VPN clients) */}
        <div className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-4">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              {t('server.ipv4DelegationTitle')}
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              {t('server.ipv4DelegationDesc')}
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label htmlFor="wg-ipv4-pool" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                {t('server.ipv4PoolLabel')}
              </label>
              <input
                id="wg-ipv4-pool"
                type="text"
                required
                maxLength={64}
                value={ipv4DelegationPrefix}
                onChange={(e) => setIpv4DelegationPrefix(e.target.value)}
                placeholder="10.100.0.0/16"
                className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
              />
              <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-1">
                {validIpv4Pool && maxSubnetsAtLimit !== null
                  ? t('server.ipv4PoolCapacity', {
                      count: maxSubnetsAtLimit.toLocaleString(),
                      prefix: ipv4DelegationMaxSizePrefix,
                    })
                  : t('server.ipv4PoolHint')}
              </p>
            </div>

            <div>
              <label htmlFor="wg-ipv4-max-size" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                {t('server.ipv4MaxSizeLabel')}
              </label>
              <select
                id="wg-ipv4-max-size"
                value={ipv4DelegationMaxSizePrefix}
                onChange={(e) => setIpv4DelegationMaxSizePrefix(Number(e.target.value))}
                className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
              >
                {[16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30].map((prefix) => (
                  <option key={prefix} value={prefix}>
                    /{prefix} ({ipv4UsableHostCount(prefix).toLocaleString()} {t('server.ipv4HostsUnit')})
                    {prefix === 24 ? ` — ${t('server.ipv4DefaultTag')}` : ''}
                  </option>
                ))}
              </select>
              <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-1">
                {t('server.ipv4MaxSizeHint')}
              </p>
            </div>
          </div>
        </div>

        {/* IPv6 ULA & NAT66 Section */}
        <div className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                {t('server.ipv6SectionTitle')}
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                {t('server.ipv6SectionDesc')}
              </p>
            </div>
            <button
              type="button"
              onClick={handleGenerateNatHooks}
              className="px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-lg hover:bg-slate-200 dark:hover:bg-slate-700 transition-colors cursor-pointer whitespace-nowrap shrink-0"
            >
              {t('server.generateNatHooks')}
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-6">
            <label className="inline-flex items-center gap-2.5 text-sm text-slate-800 dark:text-slate-200 cursor-pointer">
              <input
                type="checkbox"
                checked={ipv6Enabled}
                onChange={(e) => setIpv6Enabled(e.target.checked)}
                className="w-4 h-4 rounded border-slate-300 dark:border-slate-600 text-emerald-700 dark:text-emerald-500"
              />
              <span>{t('server.enableIpv6')}</span>
            </label>

            {ipv6Enabled && (
              <label className="inline-flex items-center gap-2.5 text-sm text-slate-800 dark:text-slate-200 cursor-pointer">
                <input
                  type="checkbox"
                  checked={ipv6Nat66Enabled}
                  onChange={(e) => setIpv6Nat66Enabled(e.target.checked)}
                  className="w-4 h-4 rounded border-slate-300 dark:border-slate-600 text-emerald-700 dark:text-emerald-500"
                />
                <span>{t('server.enableNat66')}</span>
              </label>
            )}
          </div>

          {ipv6Enabled && (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <label htmlFor="wg-ipv6" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  {t('server.ipv6TunnelLabel')}
                </label>
                <input
                  id="wg-ipv6"
                  type="text"
                  required
                  maxLength={64}
                  value={ipv6Cidr}
                  onChange={(e) => setIpv6Cidr(e.target.value)}
                  placeholder="fd00:8::/64"
                  className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                />
              </div>
              <div>
                <label htmlFor="wg-wan" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  {t('server.wanInterfaceLabel')}
                </label>
                <input
                  id="wg-wan"
                  type="text"
                  maxLength={32}
                  value={wanInterface}
                  onChange={(e) => setWanInterface(e.target.value)}
                  placeholder="eth0"
                  className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                />
              </div>
              <div>
                <label htmlFor="wg-ipv6-pool" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  {t('server.ipv6PoolLabel')}
                </label>
                <input
                  id="wg-ipv6-pool"
                  type="text"
                  maxLength={64}
                  value={ipv6DelegationPrefix}
                  onChange={(e) => setIpv6DelegationPrefix(e.target.value)}
                  placeholder="fd00:8:1::/48"
                  className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                />
              </div>
              <div>
                <label htmlFor="wg-ipv6-max-size" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  {t('server.ipv6MaxSizeLabel')}
                </label>
                <select
                  id="wg-ipv6-max-size"
                  value={ipv6DelegationMaxSizePrefix}
                  onChange={(e) => setIpv6DelegationMaxSizePrefix(Number(e.target.value))}
                  className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                >
                  {[56, 57, 58, 59, 60, 61, 62, 63, 64].map((prefix) => (
                    <option key={prefix} value={prefix}>
                      /{prefix} ({Math.pow(2, 64 - prefix)} × /64)
                      {prefix === 64 ? ` — ${t('server.ipv4DefaultTag')}` : ''}
                    </option>
                  ))}
                </select>
                <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-1">
                  {t('server.ipv6MaxSizeHint')}
                </p>
              </div>
            </div>
          )}
        </div>

        {/* Server Keys */}
        <div className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">{t('server.keysTitle')}</h3>
            {confirmRotate ? (
              <div className="inline-flex items-center gap-2">
                <span className="text-xs text-amber-800 dark:text-amber-300 font-medium">{t('server.rotateWarning')}</span>
                <button
                  type="button"
                  onClick={handleRotateKeys}
                  className="px-2.5 py-1 text-xs font-semibold text-white bg-amber-700 dark:bg-amber-600 rounded hover:bg-amber-800 dark:hover:bg-amber-500 cursor-pointer"
                >
                  {t('server.rotateNow')}
                </button>
                <button
                  type="button"
                  onClick={() => setConfirmRotate(false)}
                  className="px-2.5 py-1 text-xs font-medium text-slate-700 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 rounded hover:bg-slate-200 dark:hover:bg-slate-700 cursor-pointer"
                >
                  {t('server.cancel')}
                </button>
              </div>
            ) : (
              <button
                type="button"
                onClick={() => setConfirmRotate(true)}
                className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-700 dark:text-slate-300 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                <span>{t('server.rotateButton')}</span>
              </button>
            )}
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label htmlFor="wg-pub" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                {t('server.publicKeyLabel')}
              </label>
              <input
                id="wg-pub"
                type="text"
                readOnly
                value={serverPublicKey}
                className="w-full px-3 py-2 text-xs font-mono bg-slate-50 dark:bg-slate-800/70 border border-slate-200 dark:border-slate-700 rounded-lg text-slate-800 dark:text-slate-200"
              />
            </div>
            <div>
              <label htmlFor="wg-priv" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                {t('server.privateKeyLabel')}
              </label>
              <div className="relative">
                <input
                  id="wg-priv"
                  type={showPrivateKey ? 'text' : 'password'}
                  readOnly
                  value={serverPrivateKey}
                  className="w-full pl-3 pr-10 py-2 text-xs font-mono bg-slate-50 dark:bg-slate-800/70 border border-slate-200 dark:border-slate-700 rounded-lg text-slate-800 dark:text-slate-200"
                />
                <button
                  type="button"
                  onClick={() => setShowPrivateKey((v) => !v)}
                  aria-label={showPrivateKey ? t('server.hidePrivateKey') : t('server.showPrivateKey')}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-500 dark:text-slate-400 hover:text-slate-800 dark:hover:text-slate-200 cursor-pointer"
                >
                  {showPrivateKey ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
            </div>
          </div>
        </div>

        {/* PostUp / PostDown */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-2 border-t border-slate-200 dark:border-slate-800">
          <div>
            <label htmlFor="wg-postup" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              {t('server.postUpLabel')}
            </label>
            <textarea
              id="wg-postup"
              rows={3}
              maxLength={800}
              value={postUp}
              onChange={(e) => setPostUp(e.target.value)}
              className="w-full px-3 py-2 text-xs font-mono bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
            />
          </div>
          <div>
            <label htmlFor="wg-postdown" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              {t('server.postDownLabel')}
            </label>
            <textarea
              id="wg-postdown"
              rows={3}
              maxLength={800}
              value={postDown}
              onChange={(e) => setPostDown(e.target.value)}
              className="w-full px-3 py-2 text-xs font-mono bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
            />
          </div>
        </div>
      </form>

      {/* Live wg0.conf Export */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
              {t('server.exportTitle', { iface: interfaceName || 'wg0' })}
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 tabular-nums">
              {t('server.exportDesc', {
                active: clients.filter((c) => c.enabled).length,
                total: clients.length,
              })}
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={async () => {
                await navigator.clipboard.writeText(liveServerConfig);
                setCopiedConf(true);
                setTimeout(() => setCopiedConf(false), 1800);
              }}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-lg hover:bg-slate-50 dark:hover:bg-slate-700 cursor-pointer whitespace-nowrap"
            >
              {copiedConf ? <Check className="w-3.5 h-3.5 text-emerald-700 dark:text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copiedConf ? t('server.copied') : t('server.copy')}</span>
            </button>
            <button
              type="button"
              onClick={() => triggerFileDownload(`${interfaceName || 'wg0'}.conf`, liveServerConfig)}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-semibold text-white bg-slate-900 dark:bg-slate-100 dark:text-slate-900 rounded-lg hover:bg-slate-800 dark:hover:bg-white cursor-pointer whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" />
              <span>{t('server.downloadConf', { iface: interfaceName || 'wg0' })}</span>
            </button>
          </div>
        </div>

        <pre className="bg-slate-900 dark:bg-slate-950 text-slate-100 dark:border dark:border-slate-800 rounded-lg p-4 text-xs font-mono overflow-x-auto leading-relaxed max-h-80">
          {liveServerConfig}
        </pre>
      </div>
    </div>
  );
};
