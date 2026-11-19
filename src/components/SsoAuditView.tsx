import React, { useEffect, useState } from 'react';
import { Check, Copy, Download, ExternalLink, Globe, RefreshCw, Save, Search } from 'lucide-react';
import { triggerFileDownload } from '../lib/wireguard';
import { useI18n } from '../lib/i18n';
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
  const {
    t,
    formatDate,
    languageSetting,
    resolvedLanguage,
    detectedBrowserLanguage,
    availableLocales,
    customLocalesDir,
    setLanguage,
    reloadLocales,
    getRawLocaleJson,
  } = useI18n();

  // SSO settings (pure self-hosted OpenID Connect)
  const [ssoEnabled, setSsoEnabled] = useState(authConfig.ssoEnabled);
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
  const [reloadingLocales, setReloadingLocales] = useState(false);
  const [localeNotice, setLocaleNotice] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [copiedRedirect, setCopiedRedirect] = useState(false);
  const [copiedYaml, setCopiedYaml] = useState(false);
  const [logSearch, setLogSearch] = useState('');

  const redirectUri =
    typeof window !== 'undefined'
      ? `${window.location.origin}/auth/oidc/callback`
      : '/auth/oidc/callback';

  const detectedLocaleMeta = availableLocales.find((l) => l.code === detectedBrowserLanguage);
  const detectedLabel = detectedLocaleMeta
    ? `${detectedLocaleMeta.nativeName} (${detectedLocaleMeta.code})`
    : detectedBrowserLanguage.toUpperCase();

  useEffect(() => {
    setSsoEnabled(authConfig.ssoEnabled);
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
      setError(t('authAudit.errAtLeastOneMethod'));
      return;
    }
    setError(null);
    setSsoEnabled(checked);
  };

  const handleToggleLocal = (checked: boolean) => {
    if (!checked && !ssoEnabled) {
      setError(t('authAudit.errAtLeastOneMethod'));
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
      setError(t('authAudit.errAtLeastOneMethod'));
      return;
    }
    if (ssoEnabled && (!oidcEnabled || !ssoIssuerUrl.trim() || !ssoClientId.trim())) {
      setError(t('authAudit.errOidcRequiredFields'));
      return;
    }

    setSaving(true);
    try {
      await onSaveAuthSettings({
        authConfig: {
          ssoEnabled,
          oidcEnabled,
          ssoProviderName: ssoProviderName.trim() || 'OpenID Connect (OIDC)',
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
      setNotice(t('authAudit.noticeAuthSaved'));
    } catch (err) {
      setError(err instanceof Error ? err.message : t('authAudit.errSave'));
    } finally {
      setSaving(false);
    }
  };

  const handleTestOidcPopup = async () => {
    setError(null);
    if (!ssoIssuerUrl.trim() || !ssoClientId.trim()) {
      setError(t('authAudit.errTestMissingFields'));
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
        throw new Error(data.error || t('login.errOidcUrl'));
      }
      window.open(data.url, 'oidc_sso_popup', 'width=600,height=700');
    } catch (err) {
      setError(err instanceof Error ? err.message : t('authAudit.errOidcTestFailed'));
    }
  };

  const handleReloadLocales = async () => {
    setReloadingLocales(true);
    setLocaleNotice(null);
    try {
      const count = await reloadLocales();
      setLocaleNotice(t('language.reloadedNotice', { count }));
    } finally {
      setReloadingLocales(false);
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
      {/* Section 0: Language & JSON Locale Files */}
      <div className="bg-white border border-slate-200 rounded-xl p-6 space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-200">
          <div className="flex items-start gap-3">
            <div className="w-9 h-9 rounded-lg bg-slate-100 border border-slate-200 flex items-center justify-center shrink-0 mt-0.5">
              <Globe className="w-4 h-4 text-slate-700" />
            </div>
            <div>
              <h2 className="font-display text-base font-semibold text-slate-900">
                {t('language.sectionTitle')}
              </h2>
              <p className="text-xs text-slate-500 mt-0.5">
                {t('language.sectionDescription')}
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() =>
                triggerFileDownload(`${resolvedLanguage}.json`, getRawLocaleJson(resolvedLanguage))
              }
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-lg hover:bg-slate-50 cursor-pointer whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" />
              <span>{t('language.downloadTemplate', { code: resolvedLanguage })}</span>
            </button>
            <button
              type="button"
              disabled={reloadingLocales}
              onClick={handleReloadLocales}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-white bg-slate-900 rounded-lg hover:bg-slate-800 disabled:opacity-50 cursor-pointer whitespace-nowrap"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              <span>{reloadingLocales ? t('language.reloading') : t('language.reloadLocales')}</span>
            </button>
          </div>
        </div>

        {localeNotice && (
          <div className="bg-emerald-50 border border-emerald-200 rounded-lg p-3 text-xs text-emerald-900">
            {localeNotice}
          </div>
        )}

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 items-start">
          <div>
            <label htmlFor="settings-language" className="block text-xs font-medium text-slate-700 mb-1">
              {t('language.selectLabel')}
            </label>
            <select
              id="settings-language"
              value={languageSetting}
              onChange={(e) => setLanguage(e.target.value)}
              className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg bg-white text-slate-900 focus:outline-none focus:border-emerald-700 cursor-pointer"
            >
              <option value="auto">{t('language.auto', { detected: detectedLabel })}</option>
              {availableLocales.map((loc) => (
                <option key={loc.code} value={loc.code}>
                  {loc.nativeName} ({loc.code.toUpperCase()})
                </option>
              ))}
            </select>
            <p className="text-xs text-slate-500 mt-1.5">
              {t('language.detectedHint', { language: detectedLabel })}
            </p>
          </div>

          <div className="bg-slate-50 border border-slate-200 rounded-lg p-3.5 space-y-2">
            <div className="text-xs font-semibold text-slate-700">
              {t('language.availableLocales', { count: availableLocales.length })}
            </div>
            <div className="flex flex-wrap gap-2">
              {availableLocales.map((loc) => (
                <button
                  key={loc.code}
                  type="button"
                  onClick={() => setLanguage(loc.code)}
                  className={`px-2.5 py-1 text-xs rounded-md border transition-colors cursor-pointer ${
                    resolvedLanguage === loc.code
                      ? 'bg-emerald-50 border-emerald-300 text-emerald-900 font-semibold'
                      : 'bg-white border-slate-200 text-slate-700 hover:bg-slate-100'
                  }`}
                >
                  {loc.nativeName} <span className="font-mono text-[11px] opacity-75">({loc.code}.json)</span>
                </button>
              ))}
            </div>
            <p className="text-[11px] text-slate-500 leading-relaxed pt-1">
              {t('language.customPathHint', { path: customLocalesDir })}
            </p>
          </div>
        </div>
      </div>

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
                {t('authAudit.localTitle')}
              </h2>
              <p className="text-xs text-slate-500 mt-0.5">
                {t('authAudit.localDesc')}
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
                {localAuthEnabled ? t('authAudit.enabled') : t('authAudit.disabled')}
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
              <span>{t('authAudit.allowSelfRegister')}</span>
            </label>

            <div>
              <label htmlFor="local-min-pw" className="block text-xs font-medium text-slate-700 mb-1">
                {t('authAudit.minPasswordLength')}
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
                {t('authAudit.oidcTitle')}
              </h2>
              <p className="text-xs text-slate-500 mt-0.5">
                {t('authAudit.oidcDesc')}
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
                {ssoEnabled ? t('authAudit.enabled') : t('authAudit.disabled')}
              </span>
            </label>
          </div>

          <div className={`space-y-5 ${!ssoEnabled ? 'opacity-50 pointer-events-none' : ''}`}>
            <div className="flex flex-wrap items-center gap-6">
              <label className="inline-flex items-center gap-2 text-sm text-slate-800 cursor-pointer">
                <input
                  type="checkbox"
                  checked={oidcEnabled}
                  onChange={(e) => setOidcEnabled(e.target.checked)}
                  className="w-4 h-4 rounded border-slate-300 text-emerald-700"
                />
                <span>{t('authAudit.showOidcLogin')}</span>
              </label>
              <label className="inline-flex items-center gap-2 text-sm text-slate-800 cursor-pointer">
                <input
                  type="checkbox"
                  checked={ssoAutoProvision}
                  onChange={(e) => setSsoAutoProvision(e.target.checked)}
                  className="w-4 h-4 rounded border-slate-300 text-emerald-700"
                />
                <span>{t('authAudit.autoProvision', { limit: server.defaultConnectionLimit })}</span>
              </label>
            </div>

            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 bg-slate-50 border border-slate-200 rounded-lg p-4">
              <div className="space-y-1 min-w-0">
                <div className="text-xs font-semibold text-slate-700">{t('authAudit.redirectUriLabel')}</div>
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
                  <span>{copiedRedirect ? t('authAudit.copied') : t('authAudit.copyUri')}</span>
                </button>
                <button
                  type="button"
                  onClick={handleTestOidcPopup}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-lg hover:bg-slate-100 cursor-pointer whitespace-nowrap"
                >
                  <ExternalLink className="w-3.5 h-3.5" />
                  <span>{t('authAudit.testOidc')}</span>
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <label htmlFor="sso-provider-name" className="block text-xs font-medium text-slate-700 mb-1">
                  {t('authAudit.providerNameLabel')}
                </label>
                <input
                  id="sso-provider-name"
                  type="text"
                  maxLength={64}
                  value={ssoProviderName}
                  onChange={(e) => setSsoProviderName(e.target.value)}
                  placeholder={t('authAudit.providerNamePlaceholder')}
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
                />
              </div>

              <div>
                <label htmlFor="sso-domains" className="block text-xs font-medium text-slate-700 mb-1">
                  {t('authAudit.allowedDomainsLabel')}
                </label>
                <input
                  id="sso-domains"
                  type="text"
                  maxLength={300}
                  value={ssoAllowedDomains}
                  onChange={(e) => setSsoAllowedDomains(e.target.value)}
                  placeholder={t('authAudit.allowedDomainsPlaceholder')}
                  className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
                />
              </div>

              <div>
                <label htmlFor="sso-issuer" className="block text-xs font-medium text-slate-700 mb-1">
                  {t('authAudit.issuerUrlLabel')}
                </label>
                <input
                  id="sso-issuer"
                  type="url"
                  maxLength={300}
                  value={ssoIssuerUrl}
                  onChange={(e) => setSsoIssuerUrl(e.target.value)}
                  placeholder={t('authAudit.issuerUrlPlaceholder')}
                  className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
                />
              </div>

              <div>
                <label htmlFor="sso-client-id" className="block text-xs font-medium text-slate-700 mb-1">
                  {t('authAudit.clientIdLabel')}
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
                  {t('authAudit.clientSecretLabel')}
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
              <span>{saving ? t('authAudit.saving') : t('authAudit.saveAuthSettings')}</span>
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
                {t('authAudit.yamlTitle')}
              </h2>
              <p className="text-xs text-slate-500 mt-0.5 break-all">
                {t('authAudit.yamlDesc', { path: configYaml.path })}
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
                <span>{copiedYaml ? t('authAudit.copied') : t('authAudit.copy')}</span>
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
                      setNotice(t('authAudit.noticeYamlReloaded'));
                    } catch (err) {
                      setError(err instanceof Error ? err.message : t('authAudit.errYamlReload'));
                    } finally {
                      setReloadingYaml(false);
                    }
                  }}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-white bg-slate-900 rounded-lg hover:bg-slate-800 disabled:opacity-50 cursor-pointer whitespace-nowrap"
                >
                  <RefreshCw className="w-3.5 h-3.5" />
                  <span>{reloadingYaml ? t('authAudit.reloading') : t('authAudit.reloadYaml')}</span>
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
              {t('authAudit.auditTitle')}
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              {t('authAudit.auditDesc')}
            </p>
          </div>
          <div className="relative w-full sm:w-72">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="search"
              value={logSearch}
              onChange={(e) => setLogSearch(e.target.value)}
              placeholder={t('authAudit.filterPlaceholder')}
              className="w-full pl-9 pr-3 py-1.5 text-sm border border-slate-200 rounded-lg focus:outline-none focus:border-emerald-700"
            />
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50/70 text-xs font-medium text-slate-500">
                <th className="py-2.5 px-4">{t('authAudit.colTime')}</th>
                <th className="py-2.5 px-4">{t('authAudit.colActor')}</th>
                <th className="py-2.5 px-4">{t('authAudit.colEvent')}</th>
                <th className="py-2.5 px-4">{t('authAudit.colDetails')}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 text-xs">
              {filteredLogs.length === 0 ? (
                <tr>
                  <td colSpan={4} className="py-8 px-4 text-center text-slate-500">
                    {t('authAudit.noLogs')}
                  </td>
                </tr>
              ) : (
                filteredLogs.map((log) => (
                  <tr key={log.id} className="hover:bg-slate-50/70">
                    <td className="py-2.5 px-4 text-slate-500 tabular-nums whitespace-nowrap">
                      {formatDate(log.createdAt)}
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
