import React, { useEffect, useState } from 'react';
import { Check, Copy, Download, ExternalLink, RefreshCw, Save, Search } from 'lucide-react';
import { formatGermanDate, triggerFileDownload } from '../lib/wireguard';
import type {
  AuditLog,
  AuthPublicConfig,
  ServerSecrets,
  ServerSettings,
} from '../types/wireguard';

interface SsoAuditViewProps {
  authConfig: AuthPublicConfig;
  server: ServerSettings;
  secrets: ServerSecrets | null;
  auditLogs: AuditLog[];
  configYaml?: { path: string; yaml: string } | null;
  onReloadConfigYaml?: () => Promise<void>;
  onSaveAuthSettings: (payload: {
    authConfig: Omit<AuthPublicConfig, 'updatedAt' | 'updatedBy' | 'showDefaultHint'>;
    ssoAllowedDomains: string;
    ssoAutoProvision: boolean;
    ssoClientSecret: string;
  }) => Promise<void>;
}

export const SsoAuditView: React.FC<SsoAuditViewProps> = ({
  authConfig,
  server,
  secrets,
  auditLogs,
  configYaml,
  onReloadConfigYaml,
  onSaveAuthSettings,
}) => {
  // SSO settings
  const [ssoEnabled, setSsoEnabled] = useState(authConfig.ssoEnabled);
  const [googleSsoEnabled, setGoogleSsoEnabled] = useState(authConfig.googleSsoEnabled);
  const [oidcEnabled, setOidcEnabled] = useState(authConfig.oidcEnabled);
  const [ssoProviderName, setSsoProviderName] = useState(authConfig.ssoProviderName);
  const [ssoIssuerUrl, setSsoIssuerUrl] = useState(authConfig.ssoIssuerUrl);
  const [ssoClientId, setSsoClientId] = useState(authConfig.ssoClientId);
  const [ssoClientSecret, setSsoClientSecret] = useState(secrets?.ssoClientSecret || '');
  const [ssoAllowedDomains, setSsoAllowedDomains] = useState(server.ssoAllowedDomains);
  const [ssoAutoProvision, setSsoAutoProvision] = useState(server.ssoAutoProvision);

  // Local auth settings
  const [localAuthEnabled, setLocalAuthEnabled] = useState(authConfig.localAuthEnabled);
  const [localSelfRegisterEnabled, setLocalSelfRegisterEnabled] = useState(
    authConfig.localSelfRegisterEnabled
  );
  const [localMinPasswordLength, setLocalMinPasswordLength] = useState(
    authConfig.localMinPasswordLength
  );

  const [saving, setSaving] = useState(false);
  const [reloadingYaml, setReloadingYaml] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [copiedRedirect, setCopiedRedirect] = useState(false);
  const [copiedYaml, setCopiedYaml] = useState(false);
  const [logSearch, setLogSearch] = useState('');

  const redirectUri =
    typeof window !== 'undefined'
      ? `${window.location.origin}/auth/oidc/callback`
      : '/auth/oidc/callback';

  useEffect(() => {
    setSsoEnabled(authConfig.ssoEnabled);
    setGoogleSsoEnabled(authConfig.googleSsoEnabled);
    setOidcEnabled(authConfig.oidcEnabled);
    setSsoProviderName(authConfig.ssoProviderName);
    setSsoIssuerUrl(authConfig.ssoIssuerUrl);
    setSsoClientId(authConfig.ssoClientId);
    setLocalAuthEnabled(authConfig.localAuthEnabled);
    setLocalSelfRegisterEnabled(authConfig.localSelfRegisterEnabled);
    setLocalMinPasswordLength(authConfig.localMinPasswordLength);
  }, [authConfig]);

  useEffect(() => {
    setSsoAllowedDomains(server.ssoAllowedDomains);
    setSsoAutoProvision(server.ssoAutoProvision);
  }, [server]);

  useEffect(() => {
    if (secrets) {
      setSsoClientSecret(secrets.ssoClientSecret);
    }
  }, [secrets]);

  const handleToggleSso = (checked: boolean) => {
    if (!checked && !localAuthEnabled) {
      setError('Mindestens eine Anmeldemethode (SSO oder Lokal) muss aktiviert bleiben.');
      return;
    }
    setError(null);
    setSsoEnabled(checked);
  };

  const handleToggleLocal = (checked: boolean) => {
    if (!checked && !ssoEnabled) {
      setError('Mindestens eine Anmeldemethode (SSO oder Lokal) muss aktiviert bleiben.');
      return;
    }
    setError(null);
    setLocalAuthEnabled(checked);
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);

    if (!ssoEnabled && !localAuthEnabled) {
      setError('Mindestens eine Anmeldemethode (SSO oder Lokal) muss aktiviert bleiben.');
      return;
    }
    if (ssoEnabled && !googleSsoEnabled && !oidcEnabled) {
      setError('Wenn SSO aktiviert ist, muss mindestens Google SSO oder externes OIDC aktiv sein.');
      return;
    }

    setSaving(true);
    try {
      await onSaveAuthSettings({
        authConfig: {
          ssoEnabled,
          googleSsoEnabled,
          oidcEnabled,
          ssoProviderName: ssoProviderName.trim(),
          ssoIssuerUrl: ssoIssuerUrl.trim(),
          ssoClientId: ssoClientId.trim(),
          localAuthEnabled,
          localSelfRegisterEnabled,
          localMinPasswordLength: Number(localMinPasswordLength),
        },
        ssoAllowedDomains: ssoAllowedDomains.trim(),
        ssoAutoProvision,
        ssoClientSecret: ssoClientSecret.trim(),
      });
      setNotice('Authentifizierungs-Einstellungen (SSO & Lokal) gespeichert.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Speichern fehlgeschlagen.');
    } finally {
      setSaving(false);
    }
  };

  const handleTestOidcPopup = async () => {
    setError(null);
    if (!ssoIssuerUrl.trim() || !ssoClientId.trim()) {
      setError('Bitte zuerst OIDC Issuer-URL und Client-ID hinterlegen.');
      return;
    }
    try {
      const response = await fetch('/api/oidc/auth-url', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          issuerUrl: ssoIssuerUrl.trim(),
          clientId: ssoClientId.trim(),
          redirectUri,
        }),
      });
      const data = (await response.json()) as { url?: string; error?: string };
      if (!response.ok || !data.url) {
        throw new Error(data.error || 'OIDC Authorization-URL konnte nicht erstellt werden.');
      }
      window.open(data.url, 'oidc_sso_popup', 'width=600,height=700');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'OIDC Test fehlgeschlagen.');
    }
  };

  const filteredLogs = auditLogs.filter((log) => {
    const q = logSearch.trim().toLowerCase();
    if (!q) return true;
    return (
      log.actorEmail.toLowerCase().includes(q) ||
      log.action.toLowerCase().includes(q) ||
      log.detail.toLowerCase().includes(q)
    );
  });

  return (
    <div className="space-y-6">
      <form onSubmit={handleSave} className="space-y-6">
        {error && (
          <div className="bg-red-50 border border-red-200 rounded-xl p-4 text-sm text-red-800">
            {error}
          </div>
        )}
        {notice && (
          <div className="bg-emerald-50 border border-emerald-200 rounded-xl p-4 text-sm text-emerald-900">
            {notice}
          </div>
        )}

        {/* Section 1: Local User Management Settings */}
        <div className="bg-white border border-slate-200 rounded-xl p-6 space-y-5">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-200">
            <div>
              <h2 className="font-display text-base font-semibold text-slate-900">
                Lokale Benutzerverwaltung (E-Mail &amp; Passwort)
              </h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Steuere, ob die lokale Passwort-Anmeldung auf der Login-Seite aktiv ist und ob Benutzer sich selbst registrieren dürfen.
              </p>
            </div>

            <label className="inline-flex items-center gap-2.5 cursor-pointer shrink-0">
              <button
                type="button"
                role="switch"
                aria-checked={localAuthEnabled}
                onClick={() => handleToggleLocal(!localAuthEnabled)}
                className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full transition-colors cursor-pointer ${
                  localAuthEnabled ? 'bg-emerald-700' : 'bg-slate-300'
                }`}
              >
                <span
                  className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition-transform ${
                    localAuthEnabled ? 'translate-x-4.5' : 'translate-x-1'
                  }`}
                />
              </button>
              <span className="text-xs font-semibold text-slate-800 whitespace-nowrap">
                {localAuthEnabled ? 'Aktiviert' : 'Abgeschaltet'}
              </span>
            </label>
          </div>

          <div className={`grid grid-cols-1 md:grid-cols-2 gap-4 items-center ${!localAuthEnabled ? 'opacity-50 pointer-events-none' : ''}`}>
            <label className="inline-flex items-center gap-2.5 text-sm text-slate-800 cursor-pointer">
              <input
                type="checkbox"
                checked={localSelfRegisterEnabled}
                onChange={(e) => setLocalSelfRegisterEnabled(e.target.checked)}
                className="w-4 h-4 rounded border-slate-300 text-emerald-700"
              />
              <span>Selbstregistrierung auf Login-Seite erlauben (Standard: nur Admin-Anlage)</span>
            </label>

            <div>
              <label htmlFor="local-min-pw" className="block text-xs font-medium text-slate-700 mb-1">
                Minimale Passwortlänge (Zeichen)
              </label>
              <input
                id="local-min-pw"
                type="number"
                min={6}
                max={32}
                value={localMinPasswordLength}
                onChange={(e) => setLocalMinPasswordLength(Number(e.target.value))}
                className="w-32 px-3 py-1.5 text-sm font-mono tabular-nums border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
              />
            </div>
          </div>
        </div>

        {/* Section 2: SSO & OIDC Configuration */}
        <div className="bg-white border border-slate-200 rounded-xl p-6 space-y-5">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-200">
            <div>
              <h2 className="font-display text-base font-semibold text-slate-900">
                SSO &amp; OIDC-Konfiguration
              </h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Aktiviere oder deaktiviere SSO-Login (Google SSO und optionale externe OIDC-Provider wie Keycloak, Authentik, Entra ID).
              </p>
            </div>

            <label className="inline-flex items-center gap-2.5 cursor-pointer shrink-0">
              <button
                type="button"
                role="switch"
                aria-checked={ssoEnabled}
                onClick={() => handleToggleSso(!ssoEnabled)}
                className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-full transition-colors cursor-pointer ${
                  ssoEnabled ? 'bg-emerald-700' : 'bg-slate-300'
                }`}
              >
                <span
                  className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition-transform ${
                    ssoEnabled ? 'translate-x-4.5' : 'translate-x-1'
                  }`}
                />
              </button>
              <span className="text-xs font-semibold text-slate-800 whitespace-nowrap">
                {ssoEnabled ? 'Aktiviert' : 'Abgeschaltet'}
              </span>
            </label>
          </div>

          <div className={`space-y-5 ${!ssoEnabled ? 'opacity-50 pointer-events-none' : ''}`}>
            <div className="flex flex-wrap items-center gap-6">
              <label className="inline-flex items-center gap-2 text-sm text-slate-800 cursor-pointer">
                <input
                  type="checkbox"
                  checked={googleSsoEnabled}
                  onChange={(e) => setGoogleSsoEnabled(e.target.checked)}
                  className="w-4 h-4 rounded border-slate-300 text-emerald-700"
                />
                <span>Google SSO anzeigen</span>
              </label>
              <label className="inline-flex items-center gap-2 text-sm text-slate-800 cursor-pointer">
                <input
                  type="checkbox"
                  checked={oidcEnabled}
                  onChange={(e) => setOidcEnabled(e.target.checked)}
                  className="w-4 h-4 rounded border-slate-300 text-emerald-700"
                />
                <span>Externen OIDC-Provider anzeigen</span>
              </label>
              <label className="inline-flex items-center gap-2 text-sm text-slate-800 cursor-pointer">
                <input
                  type="checkbox"
                  checked={ssoAutoProvision}
                  onChange={(e) => setSsoAutoProvision(e.target.checked)}
                  className="w-4 h-4 rounded border-slate-300 text-emerald-700"
                />
                <span>Neue SSO-Nutzer automatisch der User-Gruppe zuweisen (Limit: {server.defaultConnectionLimit})</span>
              </label>
            </div>

            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 bg-slate-50 border border-slate-200 rounded-lg p-4">
              <div className="space-y-1 min-w-0">
                <div className="text-xs font-semibold text-slate-700">OIDC Callback / Redirect URI</div>
                <div className="font-mono text-xs text-slate-900 truncate">{redirectUri}</div>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <button
                  type="button"
                  onClick={async () => {
                    await navigator.clipboard.writeText(redirectUri);
                    setCopiedRedirect(true);
                    setTimeout(() => setCopiedRedirect(false), 1800);
                  }}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-lg hover:bg-slate-100 cursor-pointer whitespace-nowrap"
                >
                  {copiedRedirect ? <Check className="w-3.5 h-3.5 text-emerald-700" /> : <Copy className="w-3.5 h-3.5" />}
                  <span>{copiedRedirect ? 'Kopiert' : 'URI kopieren'}</span>
                </button>
                <button
                  type="button"
                  onClick={handleTestOidcPopup}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-lg hover:bg-slate-100 cursor-pointer whitespace-nowrap"
                >
                  <ExternalLink className="w-3.5 h-3.5" />
                  <span>OIDC testen</span>
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <label htmlFor="sso-provider-name" className="block text-xs font-medium text-slate-700 mb-1">
                  Anzeigename des OIDC-Providers
                </label>
                <input
                  id="sso-provider-name"
                  type="text"
                  maxLength={64}
                  value={ssoProviderName}
                  onChange={(e) => setSsoProviderName(e.target.value)}
                  placeholder="z. B. Authentik / Keycloak"
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
                />
              </div>

              <div>
                <label htmlFor="sso-domains" className="block text-xs font-medium text-slate-700 mb-1">
                  Erlaubte E-Mail-Domains (kommagetrennt, leer = alle)
                </label>
                <input
                  id="sso-domains"
                  type="text"
                  maxLength={300}
                  value={ssoAllowedDomains}
                  onChange={(e) => setSsoAllowedDomains(e.target.value)}
                  placeholder="z. B. firma.de, tochter.de"
                  className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
                />
              </div>

              <div>
                <label htmlFor="sso-issuer" className="block text-xs font-medium text-slate-700 mb-1">
                  OIDC Issuer URL
                </label>
                <input
                  id="sso-issuer"
                  type="url"
                  maxLength={300}
                  value={ssoIssuerUrl}
                  onChange={(e) => setSsoIssuerUrl(e.target.value)}
                  placeholder="https://auth.firma.de/application/o/wiregate"
                  className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
                />
              </div>

              <div>
                <label htmlFor="sso-client-id" className="block text-xs font-medium text-slate-700 mb-1">
                  OIDC Client ID
                </label>
                <input
                  id="sso-client-id"
                  type="text"
                  maxLength={200}
                  value={ssoClientId}
                  onChange={(e) => setSsoClientId(e.target.value)}
                  className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
                />
              </div>

              <div className="md:col-span-2">
                <label htmlFor="sso-client-secret" className="block text-xs font-medium text-slate-700 mb-1">
                  OIDC Client Secret (gesichert in settings_private)
                </label>
                <input
                  id="sso-client-secret"
                  type="password"
                  maxLength={256}
                  value={ssoClientSecret}
                  onChange={(e) => setSsoClientSecret(e.target.value)}
                  placeholder="••••••••••••••••"
                  className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
                />
              </div>
            </div>
          </div>

          <div className="pt-4 border-t border-slate-200 flex justify-end">
            <button
              type="submit"
              disabled={saving}
              className="inline-flex items-center justify-center gap-2 px-4 py-2 text-sm font-semibold text-white bg-emerald-700 rounded-lg hover:bg-emerald-800 disabled:opacity-50 transition-colors cursor-pointer whitespace-nowrap"
            >
              <Save className="w-4 h-4" />
              <span>{saving ? 'Speichert...' : 'Auth-Einstellungen speichern'}</span>
            </button>
          </div>
        </div>
      </form>

      {/* YAML Configuration & Linux Console Recovery */}
      {configYaml && (
        <div className="bg-white border border-slate-200 rounded-xl p-6 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="min-w-0">
              <h2 className="font-display text-base font-semibold text-slate-900">
                YAML-Konfiguration &amp; Konsolen-Wiederherstellung
              </h2>
              <p className="text-xs text-slate-500 mt-0.5 break-all">
                Pfad: <span className="font-mono text-slate-800">{configYaml.path}</span> — Änderungen über die Linux-Konsole werden automatisch übernommen. Setze <span className="font-mono text-slate-800">recovery.resetAdminToDefault: true</span>, um <span className="font-mono text-slate-800">admin</span> / <span className="font-mono text-slate-800">Admin!2026</span> wiederherzustellen.
              </p>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={async () => {
                  await navigator.clipboard.writeText(configYaml.yaml);
                  setCopiedYaml(true);
                  setTimeout(() => setCopiedYaml(false), 1800);
                }}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-lg hover:bg-slate-50 cursor-pointer whitespace-nowrap"
              >
                {copiedYaml ? <Check className="w-3.5 h-3.5 text-emerald-700" /> : <Copy className="w-3.5 h-3.5" />}
                <span>{copiedYaml ? 'Kopiert' : 'Kopieren'}</span>
              </button>
              <button
                type="button"
                onClick={() => triggerFileDownload('wiregate.yaml', configYaml.yaml)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-lg hover:bg-slate-50 cursor-pointer whitespace-nowrap"
              >
                <Download className="w-3.5 h-3.5" />
                <span>wiregate.yaml</span>
              </button>
              {onReloadConfigYaml && (
                <button
                  type="button"
                  disabled={reloadingYaml}
                  onClick={async () => {
                    setReloadingYaml(true);
                    setError(null);
                    try {
                      await onReloadConfigYaml();
                      setNotice('YAML-Konfiguration von Festplatte neu eingelesen.');
                    } catch (err) {
                      setError(err instanceof Error ? err.message : 'YAML-Reload fehlgeschlagen.');
                    } finally {
                      setReloadingYaml(false);
                    }
                  }}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-white bg-slate-900 rounded-lg hover:bg-slate-800 disabled:opacity-50 cursor-pointer whitespace-nowrap"
                >
                  <RefreshCw className="w-3.5 h-3.5" />
                  <span>{reloadingYaml ? 'Lädt...' : 'Neu laden'}</span>
                </button>
              )}
            </div>
          </div>

          <pre className="bg-slate-900 text-slate-100 rounded-lg p-4 text-xs font-mono overflow-x-auto leading-relaxed max-h-72">
            {configYaml.yaml}
          </pre>
        </div>
      )}

      {/* Immutable Audit Log */}
      <div className="bg-white border border-slate-200 rounded-xl overflow-hidden">
        <div className="p-4 border-b border-slate-200 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-900">
              Sicherheits- &amp; Audit-Protokoll
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Unveränderliche Aufzeichnung aller Anmeldungen, Client-Aktionen und Gruppenänderungen.
            </p>
          </div>
          <div className="relative w-full sm:w-72">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="search"
              value={logSearch}
              onChange={(e) => setLogSearch(e.target.value)}
              placeholder="Protokoll filtern..."
              className="w-full pl-9 pr-3 py-1.5 text-sm border border-slate-200 rounded-lg focus:outline-none focus:border-emerald-700"
            />
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500">
                <th className="py-2.5 px-4">Zeitpunkt</th>
                <th className="py-2.5 px-4">Akteur</th>
                <th className="py-2.5 px-4">Ereignis</th>
                <th className="py-2.5 px-4">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 text-xs">
              {filteredLogs.length === 0 ? (
                <tr>
                  <td colSpan={4} className="py-8 px-4 text-center text-slate-500">
                    Keine Protokolleinträge vorhanden.
                  </td>
                </tr>
              ) : (
                filteredLogs.map((log) => (
                  <tr key={log.id} className="hover:bg-slate-50/70">
                    <td className="py-2.5 px-4 text-slate-500 tabular-nums whitespace-nowrap">
                      {formatGermanDate(log.createdAt)}
                    </td>
                    <td className="py-2.5 px-4 font-medium text-slate-900 whitespace-nowrap">
                      {log.actorEmail}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-slate-700 whitespace-nowrap">
                      {log.action}
                    </td>
                    <td className="py-2.5 px-4 text-slate-600">{log.detail}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
