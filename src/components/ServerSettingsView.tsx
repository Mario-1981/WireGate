import React, { useEffect, useState } from 'react';
import { Check, Copy, Download, Eye, EyeOff, RefreshCw, Save } from 'lucide-react';
import {
  buildNatHooks,
  buildServerConfig,
  generateWireGuardKeypair,
  triggerFileDownload,
} from '../lib/wireguard';
import type {
  ServerSecrets,
  ServerSettings,
  UserProfile,
  WireGuardClient,
} from '../types/wireguard';

interface ServerSettingsViewProps {
  server: ServerSettings;
  secrets: ServerSecrets | null;
  clients: WireGuardClient[];
  users: UserProfile[];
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
  onSave,
  onApplyDefaultLimitToAll,
}) => {
  const [interfaceName, setInterfaceName] = useState(server.interfaceName);
  const [endpoint, setEndpoint] = useState(server.endpoint);
  const [listenPort, setListenPort] = useState(server.listenPort);
  const [serverPublicKey, setServerPublicKey] = useState(server.serverPublicKey);
  const [serverPrivateKey, setServerPrivateKey] = useState(secrets?.serverPrivateKey || '');
  const [ipv4Cidr, setIpv4Cidr] = useState(server.ipv4Cidr);
  const [ipv6Cidr, setIpv6Cidr] = useState(server.ipv6Cidr);
  const [ipv6Enabled, setIpv6Enabled] = useState(server.ipv6Enabled);
  const [ipv6DelegationPrefix, setIpv6DelegationPrefix] = useState(
    server.ipv6DelegationPrefix || 'fd00:8:1::/48'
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
    setIpv6Cidr(server.ipv6Cidr);
    setIpv6Enabled(server.ipv6Enabled);
    setIpv6DelegationPrefix(server.ipv6DelegationPrefix || 'fd00:8:1::/48');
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
    setSavedNotice('Neues Server-Schlüsselpaar generiert. Bitte Änderungen speichern.');
  };

  const handleGenerateNatHooks = () => {
    const generated = buildNatHooks({
      ipv4Cidr,
      ipv6Enabled,
      ipv6Cidr,
      ipv6DelegationPrefix,
      ipv6Nat66Enabled,
      wanInterface,
    });
    setPostUp(generated.postUp);
    setPostDown(generated.postDown);
    setSavedNotice(
      'NAT44/NAT66 PostUp- und PostDown-Regeln aktualisiert. Bitte Konfiguration speichern.'
    );
  };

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
          ipv6Cidr: ipv6Cidr.trim(),
          ipv6Enabled,
          ipv6DelegationPrefix: ipv6DelegationPrefix.trim() || 'fd00:8:1::/48',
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
      setSavedNotice('WireGuard-Serverkonfiguration gespeichert.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Speichern fehlgeschlagen.');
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
        `Standard-Limit (${defaultConnectionLimit}) wurde auf alle ${
          users.filter((u) => u.role === 'user').length
        } Benutzer der User-Gruppe angewendet.`
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Limit konnte nicht übertragen werden.');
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
      ipv6Cidr,
      ipv6Enabled,
      ipv6DelegationPrefix,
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
      <form onSubmit={handleSubmit} className="bg-white border border-slate-200 rounded-xl p-6 space-y-6">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-200">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-900">
              WireGuard Server-Konfiguration
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Globale Netzwerk-, Schlüssel- und Standard-Kontingentparameter für alle generierten Client-Profile.
            </p>
          </div>
          <button
            type="submit"
            disabled={saving}
            className="inline-flex items-center justify-center gap-2 px-4 py-2 text-sm font-semibold text-white bg-emerald-700 rounded-lg hover:bg-emerald-800 disabled:opacity-50 transition-colors cursor-pointer whitespace-nowrap shrink-0"
          >
            <Save className="w-4 h-4" />
            <span>{saving ? 'Speichert...' : 'Konfiguration speichern'}</span>
          </button>
        </div>

        {error && (
          <div className="bg-red-50 border border-red-200 rounded-lg p-3.5 text-sm text-red-800">
            {error}
          </div>
        )}
        {savedNotice && (
          <div className="bg-emerald-50 border border-emerald-200 rounded-lg p-3.5 text-sm text-emerald-900">
            {savedNotice}
          </div>
        )}

        {/* Network & Endpoint */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div>
            <label htmlFor="wg-interface" className="block text-xs font-medium text-slate-700 mb-1">
              Interface-Name
            </label>
            <input
              id="wg-interface"
              type="text"
              required
              maxLength={32}
              value={interfaceName}
              onChange={(e) => setInterfaceName(e.target.value)}
              className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
            />
          </div>
          <div>
            <label htmlFor="wg-endpoint" className="block text-xs font-medium text-slate-700 mb-1">
              Öffentlicher Endpunkt (Host / IP)
            </label>
            <input
              id="wg-endpoint"
              type="text"
              required
              maxLength={253}
              value={endpoint}
              onChange={(e) => setEndpoint(e.target.value)}
              placeholder="vpn.beispiel.de"
              className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
            />
          </div>
          <div>
            <label htmlFor="wg-port" className="block text-xs font-medium text-slate-700 mb-1">
              ListenPort (UDP)
            </label>
            <input
              id="wg-port"
              type="number"
              required
              min={1}
              max={65535}
              value={listenPort}
              onChange={(e) => setListenPort(Number(e.target.value))}
              className="w-full px-3 py-2 text-sm font-mono tabular-nums border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
            />
          </div>
        </div>

        {/* Subnets & Client Defaults */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div>
            <label htmlFor="wg-ipv4" className="block text-xs font-medium text-slate-700 mb-1">
              IPv4 Tunnel-Subnetz (CIDR)
            </label>
            <input
              id="wg-ipv4"
              type="text"
              required
              value={ipv4Cidr}
              onChange={(e) => setIpv4Cidr(e.target.value)}
              className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
            />
          </div>
          <div>
            <label htmlFor="wg-dns" className="block text-xs font-medium text-slate-700 mb-1">
              Standard-DNS für Clients
            </label>
            <input
              id="wg-dns"
              type="text"
              maxLength={120}
              value={dns}
              onChange={(e) => setDns(e.target.value)}
              className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
            />
          </div>
          <div>
            <label htmlFor="wg-allowed" className="block text-xs font-medium text-slate-700 mb-1">
              Standard-AllowedIPs
            </label>
            <input
              id="wg-allowed"
              type="text"
              required
              maxLength={200}
              value={defaultAllowedIPs}
              onChange={(e) => setDefaultAllowedIPs(e.target.value)}
              className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
            />
          </div>
        </div>

        {/* MTU, Keepalive, Default Connection Limit */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 pt-2 border-t border-slate-200">
          <div>
            <label htmlFor="wg-mtu" className="block text-xs font-medium text-slate-700 mb-1">
              MTU
            </label>
            <input
              id="wg-mtu"
              type="number"
              min={1200}
              max={9000}
              value={mtu}
              onChange={(e) => setMtu(Number(e.target.value))}
              className="w-full px-3 py-2 text-sm font-mono tabular-nums border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
            />
          </div>
          <div>
            <label htmlFor="wg-keepalive" className="block text-xs font-medium text-slate-700 mb-1">
              PersistentKeepalive (Sek.)
            </label>
            <input
              id="wg-keepalive"
              type="number"
              min={0}
              max={300}
              value={persistentKeepalive}
              onChange={(e) => setPersistentKeepalive(Number(e.target.value))}
              className="w-full px-3 py-2 text-sm font-mono tabular-nums border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
            />
          </div>
          <div>
            <label htmlFor="wg-default-limit" className="block text-xs font-medium text-slate-700 mb-1">
              Standard-Verbindungslimit (User-Gruppe)
            </label>
            <div className="flex items-center gap-2">
              <input
                id="wg-default-limit"
                type="number"
                min={0}
                max={100}
                value={defaultConnectionLimit}
                onChange={(e) => setDefaultConnectionLimit(Number(e.target.value))}
                className="w-24 px-3 py-2 text-sm font-mono tabular-nums border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
              />
              <button
                type="button"
                disabled={applyingLimit}
                onClick={handleApplyToExisting}
                className="px-3 py-2 text-xs font-medium text-slate-700 bg-slate-100 border border-slate-200 rounded-lg hover:bg-slate-200 transition-colors cursor-pointer whitespace-nowrap"
              >
                {applyingLimit ? 'Wird angewendet...' : 'Auf alle User anwenden'}
              </button>
            </div>
          </div>
        </div>

        {/* IPv6 ULA & NAT66 Section */}
        <div className="pt-4 border-t border-slate-200 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div>
              <h3 className="text-sm font-semibold text-slate-900">
                IPv6 ULA (fd...) &amp; NAT66 Internet-Routing
              </h3>
              <p className="text-xs text-slate-500 mt-0.5">
                Standardmäßig erhält jeder Client eine IPv6-Adresse aus dem Tunnel-Präfix. Admins können Clients zusätzlich ganze IPv6-Subnetze von /64 bis /56 zuweisen, die per NAT66 über das WAN-Interface geroutet werden.
              </p>
            </div>
            <button
              type="button"
              onClick={handleGenerateNatHooks}
              className="px-3 py-1.5 text-xs font-medium text-slate-700 bg-slate-100 border border-slate-200 rounded-lg hover:bg-slate-200 transition-colors cursor-pointer whitespace-nowrap shrink-0"
            >
              NAT44/NAT66 Hooks generieren
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-6">
            <label className="inline-flex items-center gap-2.5 text-sm text-slate-800 cursor-pointer">
              <input
                type="checkbox"
                checked={ipv6Enabled}
                onChange={(e) => setIpv6Enabled(e.target.checked)}
                className="w-4 h-4 rounded border-slate-300 text-emerald-700"
              />
              <span>IPv6 Dual-Stack aktivieren (Standard-IPv6 je Client)</span>
            </label>

            {ipv6Enabled && (
              <label className="inline-flex items-center gap-2.5 text-sm text-slate-800 cursor-pointer">
                <input
                  type="checkbox"
                  checked={ipv6Nat66Enabled}
                  onChange={(e) => setIpv6Nat66Enabled(e.target.checked)}
                  className="w-4 h-4 rounded border-slate-300 text-emerald-700"
                />
                <span>NAT66 Masquerading ins IPv6-Internet aktivieren</span>
              </label>
            )}
          </div>

          {ipv6Enabled && (
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              <div>
                <label htmlFor="wg-ipv6" className="block text-xs font-medium text-slate-700 mb-1">
                  IPv6 Tunnel-Subnetz (ULA fd...)
                </label>
                <input
                  id="wg-ipv6"
                  type="text"
                  required
                  maxLength={64}
                  value={ipv6Cidr}
                  onChange={(e) => setIpv6Cidr(e.target.value)}
                  placeholder="fd00:8::/64"
                  className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
                />
              </div>
              <div>
                <label htmlFor="wg-ipv6-pool" className="block text-xs font-medium text-slate-700 mb-1">
                  Delegations-Pool für Client-Subnetze (fd...)
                </label>
                <input
                  id="wg-ipv6-pool"
                  type="text"
                  maxLength={64}
                  value={ipv6DelegationPrefix}
                  onChange={(e) => setIpv6DelegationPrefix(e.target.value)}
                  placeholder="fd00:8:1::/48"
                  className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
                />
              </div>
              <div>
                <label htmlFor="wg-wan" className="block text-xs font-medium text-slate-700 mb-1">
                  WAN-Ausgangs-Interface (NAT / NAT66)
                </label>
                <input
                  id="wg-wan"
                  type="text"
                  maxLength={32}
                  value={wanInterface}
                  onChange={(e) => setWanInterface(e.target.value)}
                  placeholder="eth0"
                  className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
                />
              </div>
            </div>
          )}
        </div>

        {/* Server Keys */}
        <div className="pt-4 border-t border-slate-200 space-y-4">
          <div className="flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-900">Server-Schlüsselpaar (Curve25519)</h3>
            {confirmRotate ? (
              <div className="inline-flex items-center gap-2">
                <span className="text-xs text-amber-800 font-medium">Alle Clients benötigen danach neue Configs!</span>
                <button
                  type="button"
                  onClick={handleRotateKeys}
                  className="px-2.5 py-1 text-xs font-semibold text-white bg-amber-700 rounded hover:bg-amber-800 cursor-pointer"
                >
                  Jetzt rotieren
                </button>
                <button
                  type="button"
                  onClick={() => setConfirmRotate(false)}
                  className="px-2.5 py-1 text-xs font-medium text-slate-700 bg-slate-100 rounded hover:bg-slate-200 cursor-pointer"
                >
                  Abbrechen
                </button>
              </div>
            ) : (
              <button
                type="button"
                onClick={() => setConfirmRotate(true)}
                className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-700 hover:text-slate-900 cursor-pointer"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                <span>Schlüsselpaar rotieren</span>
              </button>
            )}
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div>
              <label htmlFor="wg-pub" className="block text-xs font-medium text-slate-700 mb-1">
                Server PublicKey
              </label>
              <input
                id="wg-pub"
                type="text"
                readOnly
                value={serverPublicKey}
                className="w-full px-3 py-2 text-xs font-mono bg-slate-50 border border-slate-200 rounded-lg text-slate-800"
              />
            </div>
            <div>
              <label htmlFor="wg-priv" className="block text-xs font-medium text-slate-700 mb-1">
                Server PrivateKey (nur für Admins sichtbar)
              </label>
              <div className="relative">
                <input
                  id="wg-priv"
                  type={showPrivateKey ? 'text' : 'password'}
                  readOnly
                  value={serverPrivateKey}
                  className="w-full pl-3 pr-10 py-2 text-xs font-mono bg-slate-50 border border-slate-200 rounded-lg text-slate-800"
                />
                <button
                  type="button"
                  onClick={() => setShowPrivateKey((v) => !v)}
                  aria-label={showPrivateKey ? 'PrivateKey verbergen' : 'PrivateKey anzeigen'}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-500 hover:text-slate-800 cursor-pointer"
                >
                  {showPrivateKey ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
            </div>
          </div>
        </div>

        {/* PostUp / PostDown */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-2 border-t border-slate-200">
          <div>
            <label htmlFor="wg-postup" className="block text-xs font-medium text-slate-700 mb-1">
              PostUp Hook (inkl. NAT44 + NAT66 Regeln)
            </label>
            <textarea
              id="wg-postup"
              rows={3}
              maxLength={800}
              value={postUp}
              onChange={(e) => setPostUp(e.target.value)}
              className="w-full px-3 py-2 text-xs font-mono border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
            />
          </div>
          <div>
            <label htmlFor="wg-postdown" className="block text-xs font-medium text-slate-700 mb-1">
              PostDown Hook
            </label>
            <textarea
              id="wg-postdown"
              rows={3}
              maxLength={800}
              value={postDown}
              onChange={(e) => setPostDown(e.target.value)}
              className="w-full px-3 py-2 text-xs font-mono border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
            />
          </div>
        </div>
      </form>

      {/* Live wg0.conf Export */}
      <div className="bg-white border border-slate-200 rounded-xl p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-900">
              Export: {interfaceName || 'wg0'}.conf (inkl. aller aktiven Peers)
            </h2>
            <p className="text-xs text-slate-500 mt-0.5 tabular-nums">
              Enthält {clients.filter((c) => c.enabled).length} aktive Client-Peers von insgesamt {clients.length} Verbindungen.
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
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-lg hover:bg-slate-50 cursor-pointer whitespace-nowrap"
            >
              {copiedConf ? <Check className="w-3.5 h-3.5 text-emerald-700" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copiedConf ? 'Kopiert' : 'Kopieren'}</span>
            </button>
            <button
              type="button"
              onClick={() => triggerFileDownload(`${interfaceName || 'wg0'}.conf`, liveServerConfig)}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-semibold text-white bg-slate-900 rounded-lg hover:bg-slate-800 cursor-pointer whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" />
              <span>{interfaceName || 'wg0'}.conf laden</span>
            </button>
          </div>
        </div>

        <pre className="bg-slate-900 text-slate-100 rounded-lg p-4 text-xs font-mono overflow-x-auto leading-relaxed max-h-80">
          {liveServerConfig}
        </pre>
      </div>
    </div>
  );
};
