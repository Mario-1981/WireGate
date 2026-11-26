import React, { useEffect, useState } from 'react';
import {
  Check,
  Copy,
  Download,
  ExternalLink,
  FileText,
  Globe,
  RefreshCw,
  Save,
  Search,
} from 'lucide-react';
import { triggerFileDownload } from '../lib/wireguard';
import { useI18n } from '../lib/i18n';
import { LegalMarkdownEditor } from './LegalMarkdown';
import { DatabaseSettingsCard } from './DatabaseSettingsCard';
import type {
  AuditLog,
  AuthPublicConfig,
  DatabaseStatusInfo,
  ImprintMode,
  ServerSecrets,
  ServerSettings,
} from '../types/wireguard';

interface SsoAuditViewProps {
  authConfig: AuthPublicConfig;
  server: ServerSettings;
  secrets: ServerSecrets | null;
  auditLogs: AuditLog[];
  configYaml?: { path: string; yaml: string } | null;
  databaseStatus?: DatabaseStatusInfo | null;
  onDatabaseUpdated?: (nextStatus: DatabaseStatusInfo, refreshWorkspace?: boolean) => Promise<void>;
  onReloadConfigYaml?: () => Promise<void>;
  onSaveAuthSettings: (payload: {
    authConfig: Omit<AuthPublicConfig, 'updatedAt' | 'updatedBy' | 'showDefaultHint'>;
    ssoAllowedDomains: string;
    ssoAutoProvision: boolean;
    ssoClientSecret: string;
  }) => Promise<void>;
  onSaveLegal: (payload: {
    imprintMode: ImprintMode;
    imprintUrl?: string;
    imprintText?: string;
    privacyMode: ImprintMode;
    privacyUrl?: string;
    privacyText?: string;
    termsMode: ImprintMode;
    termsUrl?: string;
    termsText?: string;
    requireTermsReacceptance?: boolean;
  }) => Promise<{ affectedUsersCount?: number } | void>;
  onRequireTermsReacceptance: () => Promise<{
    termsVersion: number;
    affectedUsersCount: number;
  }>;
}

export const SsoAuditView: React.FC<SsoAuditViewProps> = ({
  authConfig,
  server,
  secrets,
  auditLogs,
  configYaml,
  databaseStatus,
  onDatabaseUpdated,
  onReloadConfigYaml,
  onSaveAuthSettings,
  onSaveLegal,
  onRequireTermsReacceptance,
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

  // Imprint, Privacy Policy & Terms of Service / Legal notice settings
  const [imprintMode, setImprintMode] = useState<ImprintMode>(authConfig.imprintMode || 'none');
  const [imprintUrl, setImprintUrl] = useState(authConfig.imprintUrl || '');
  const [imprintText, setImprintText] = useState(authConfig.imprintText || '');
  const [privacyMode, setPrivacyMode] = useState<ImprintMode>(authConfig.privacyMode || 'none');
  const [privacyUrl, setPrivacyUrl] = useState(authConfig.privacyUrl || '');
  const [privacyText, setPrivacyText] = useState(authConfig.privacyText || '');
  const [termsMode, setTermsMode] = useState<ImprintMode>(authConfig.termsMode || 'none');
  const [termsUrl, setTermsUrl] = useState(authConfig.termsUrl || '');
  const [termsText, setTermsText] = useState(authConfig.termsText || '');
  const [requireTermsReacceptance, setRequireTermsReacceptance] = useState(false);
  const [confirmReacceptance, setConfirmReacceptance] = useState(false);
  const [requestingReacceptance, setRequestingReacceptance] = useState(false);
  const [savingLegal, setSavingLegal] = useState(false);
  const [legalNotice, setLegalNotice] = useState<string | null>(null);
  const [legalError, setLegalError] = useState<string | null>(null);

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
    setImprintMode(authConfig.imprintMode || 'none');
    setImprintUrl(authConfig.imprintUrl || '');
    setImprintText(authConfig.imprintText || '');
    setPrivacyMode(authConfig.privacyMode || 'none');
    setPrivacyUrl(authConfig.privacyUrl || '');
    setPrivacyText(authConfig.privacyText || '');
    setTermsMode(authConfig.termsMode || 'none');
    setTermsUrl(authConfig.termsUrl || '');
    setTermsText(authConfig.termsText || '');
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

  const handleSaveLegal = async (e: React.FormEvent) => {
    e.preventDefault();
    setLegalError(null);
    setLegalNotice(null);

    if (imprintMode === 'url' && imprintUrl.trim()) {
      try {
        const parsed = new URL(imprintUrl.trim());
        if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
          setLegalError(t('imprint.errInvalidUrl'));
          return;
        }
      } catch {
        setLegalError(t('imprint.errInvalidUrl'));
        return;
      }
    }

    if (privacyMode === 'url' && privacyUrl.trim()) {
      try {
        const parsed = new URL(privacyUrl.trim());
        if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
          setLegalError(t('imprint.errInvalidPrivacyUrl'));
          return;
        }
      } catch {
        setLegalError(t('imprint.errInvalidPrivacyUrl'));
        return;
      }
    }

    if (termsMode === 'url' && termsUrl.trim()) {
      try {
        const parsed = new URL(termsUrl.trim());
        if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
          setLegalError(t('imprint.errInvalidTermsUrl'));
          return;
        }
      } catch {
        setLegalError(t('imprint.errInvalidTermsUrl'));
        return;
      }
    }

    setSavingLegal(true);
    try {
      const result = await onSaveLegal({
        imprintMode,
        imprintUrl: imprintMode === 'url' ? imprintUrl.trim() : '',
        imprintText: imprintMode === 'text' ? imprintText.trim() : '',
        privacyMode,
        privacyUrl: privacyMode === 'url' ? privacyUrl.trim() : '',
        privacyText: privacyMode === 'text' ? privacyText.trim() : '',
        termsMode,
        termsUrl: termsMode === 'url' ? termsUrl.trim() : '',
        termsText: termsMode === 'text' ? termsText.trim() : '',
        requireTermsReacceptance: termsMode !== 'none' ? requireTermsReacceptance : false,
      });
      const imprintVisible =
        (imprintMode === 'url' && Boolean(imprintUrl.trim())) ||
        (imprintMode === 'text' && Boolean(imprintText.trim()));
      const privacyVisible =
        (privacyMode === 'url' && Boolean(privacyUrl.trim())) ||
        (privacyMode === 'text' && Boolean(privacyText.trim()));
      const termsVisible =
        (termsMode === 'url' && Boolean(termsUrl.trim())) ||
        (termsMode === 'text' && Boolean(termsText.trim()));
      if (termsVisible && requireTermsReacceptance) {
        setLegalNotice(
          t('imprint.legalNoticeSavedWithReacceptance', {
            count: result?.affectedUsersCount ?? 0,
          })
        );
      } else {
        setLegalNotice(
          imprintVisible || privacyVisible || termsVisible
            ? t('imprint.legalNoticeSaved')
            : t('imprint.legalNoticeCleared')
        );
      }
      setRequireTermsReacceptance(false);
      setConfirmReacceptance(false);
    } catch (err) {
      setLegalError(err instanceof Error ? err.message : t('imprint.errSave'));
    } finally {
      setSavingLegal(false);
    }
  };

  const handleRequestTermsReacceptance = async () => {
    setLegalError(null);
    setLegalNotice(null);
    setRequestingReacceptance(true);
    try {
      const res = await onRequireTermsReacceptance();
      setConfirmReacceptance(false);
      setRequireTermsReacceptance(false);
      setLegalNotice(
        t('imprint.reacceptanceTriggeredNotice', {
          version: res.termsVersion,
          count: res.affectedUsersCount,
        })
      );
    } catch (err) {
      setLegalError(err instanceof Error ? err.message : t('imprint.errReacceptance'));
    } finally {
      setRequestingReacceptance(false);
    }
  };

  const hasSavedTerms =
    (authConfig.termsMode === 'url' && Boolean((authConfig.termsUrl || '').trim())) ||
    (authConfig.termsMode === 'text' && Boolean((authConfig.termsText || '').trim()));
  const currentTermsVersion = authConfig.termsVersion ?? 1;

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
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-200 dark:border-slate-800">
          <div className="flex items-start gap-3">
            <div className="w-9 h-9 rounded-lg bg-slate-100 dark:bg-slate-800 border border-slate-200 dark:border-slate-700 flex items-center justify-center shrink-0 mt-0.5">
              <Globe className="w-4 h-4 text-slate-700 dark:text-slate-300" />
            </div>
            <div>
              <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                {t('language.sectionTitle')}
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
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
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-lg hover:bg-slate-50 dark:hover:bg-slate-700 cursor-pointer whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" />
              <span>{t('language.downloadTemplate', { code: resolvedLanguage })}</span>
            </button>
            <button
              type="button"
              disabled={reloadingLocales}
              onClick={handleReloadLocales}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-white bg-slate-900 dark:bg-slate-100 dark:text-slate-900 rounded-lg hover:bg-slate-800 dark:hover:bg-white disabled:opacity-50 cursor-pointer whitespace-nowrap"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              <span>{reloadingLocales ? t('language.reloading') : t('language.reloadLocales')}</span>
            </button>
          </div>
        </div>

        {localeNotice && (
          <div className="bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-800/70 rounded-lg p-3 text-xs text-emerald-900 dark:text-emerald-200">
            {localeNotice}
          </div>
        )}

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 items-start">
          <div>
            <label htmlFor="settings-language" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              {t('language.selectLabel')}
            </label>
            <select
              id="settings-language"
              value={languageSetting}
              onChange={(e) => setLanguage(e.target.value)}
              className="w-full px-3 py-2 text-sm border border-slate-300 dark:border-slate-700 rounded-lg bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500 cursor-pointer"
            >
              <option value="auto">{t('language.auto', { detected: detectedLabel })}</option>
              {availableLocales.map((loc) => (
                <option key={loc.code} value={loc.code}>
                  {loc.nativeName} ({loc.code.toUpperCase()})
                </option>
              ))}
            </select>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-1.5">
              {t('language.detectedHint', { language: detectedLabel })}
            </p>
          </div>

          <div className="bg-slate-50 dark:bg-slate-800/50 border border-slate-200 dark:border-slate-800 rounded-lg p-3.5 space-y-2">
            <div className="text-xs font-semibold text-slate-700 dark:text-slate-300">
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
                      ? 'bg-emerald-50 dark:bg-emerald-950/50 border-emerald-300 dark:border-emerald-700 text-emerald-900 dark:text-emerald-200 font-semibold'
                      : 'bg-white dark:bg-slate-900 border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
                  }`}
                >
                  {loc.nativeName} <span className="font-mono text-[11px] opacity-75">({loc.code}.json)</span>
                </button>
              ))}
            </div>
            <p className="text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed pt-1">
              {t('language.customPathHint', { path: customLocalesDir })}
            </p>
          </div>
        </div>
      </div>

      {/* Section 0b: Legal Notices (Imprint & Privacy Policy) */}
      <form
        onSubmit={handleSaveLegal}
        className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-6"
      >
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-200 dark:border-slate-800">
          <div className="flex items-start gap-3">
            <div className="w-9 h-9 rounded-lg bg-slate-100 dark:bg-slate-800 border border-slate-200 dark:border-slate-700 flex items-center justify-center shrink-0 mt-0.5">
              <FileText className="w-4 h-4 text-slate-700 dark:text-slate-300" />
            </div>
            <div>
              <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                {t('imprint.legalSectionTitle')}
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                {t('imprint.legalSectionDesc')}
              </p>
            </div>
          </div>
        </div>

        {legalError && (
          <div className="bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900/70 rounded-lg p-3 text-xs text-red-800 dark:text-red-200">
            {legalError}
          </div>
        )}
        {legalNotice && (
          <div className="bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-800/70 rounded-lg p-3 text-xs text-emerald-900 dark:text-emerald-200">
            {legalNotice}
          </div>
        )}

        {/* Sub-block 1: Imprint */}
        <div className="space-y-4">
          <div className="flex items-center justify-between gap-3">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">{t('imprint.linkLabel')}</h3>
            <span
              className={`inline-flex items-center px-2.5 py-0.5 text-[11px] font-semibold rounded-md border shrink-0 ${
                imprintMode === 'none'
                  ? 'bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-400 border-slate-200 dark:border-slate-700'
                  : 'bg-emerald-50 dark:bg-emerald-950/50 text-emerald-800 dark:text-emerald-300 border-emerald-200 dark:border-emerald-800/70'
              }`}
            >
              {imprintMode === 'url'
                ? t('imprint.statusUrl')
                : imprintMode === 'text'
                  ? t('imprint.statusText')
                  : t('imprint.statusHidden')}
            </span>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
            {(
              [
                { id: 'none', label: t('imprint.modeNone'), desc: t('imprint.modeNoneDesc') },
                { id: 'text', label: t('imprint.modeText'), desc: t('imprint.modeTextDesc') },
                { id: 'url', label: t('imprint.modeUrl'), desc: t('imprint.modeUrlDesc') },
              ] as const
            ).map((opt) => {
              const active = imprintMode === opt.id;
              return (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => {
                    setImprintMode(opt.id);
                    setLegalError(null);
                    setLegalNotice(null);
                  }}
                  className={`text-left p-3.5 rounded-lg border transition-colors cursor-pointer ${
                    active
                      ? 'bg-emerald-50/70 dark:bg-emerald-950/40 border-emerald-600 dark:border-emerald-500 text-slate-900 dark:text-slate-100'
                      : 'bg-white dark:bg-slate-900 border-slate-200 dark:border-slate-800 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800/70'
                  }`}
                >
                  <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">{opt.label}</div>
                  <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5 leading-snug">{opt.desc}</div>
                </button>
              );
            })}
          </div>

          {imprintMode === 'text' && (
            <LegalMarkdownEditor
              id="imprint-text"
              label={t('imprint.textLabel')}
              value={imprintText}
              onChange={setImprintText}
              maxLength={10000}
              rows={6}
              placeholder={t('imprint.textPlaceholder')}
              hint={t('imprint.emptyHidesHint')}
            />
          )}

          {imprintMode === 'url' && (
            <div className="space-y-1.5">
              <label htmlFor="imprint-url" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                {t('imprint.urlLabel')}
              </label>
              <input
                id="imprint-url"
                type="url"
                maxLength={500}
                value={imprintUrl}
                onChange={(e) => setImprintUrl(e.target.value)}
                placeholder={t('imprint.urlPlaceholder')}
                className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
              />
              <p className="text-[11px] text-slate-500 dark:text-slate-400">{t('imprint.emptyHidesHint')}</p>
            </div>
          )}
        </div>

        {/* Sub-block 2: Privacy Policy */}
        <div className="pt-5 border-t border-slate-200 dark:border-slate-800 space-y-4">
          <div className="flex items-center justify-between gap-3">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              {t('imprint.privacyLinkLabel')}
            </h3>
            <span
              className={`inline-flex items-center px-2.5 py-0.5 text-[11px] font-semibold rounded-md border shrink-0 ${
                privacyMode === 'none'
                  ? 'bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-400 border-slate-200 dark:border-slate-700'
                  : 'bg-emerald-50 dark:bg-emerald-950/50 text-emerald-800 dark:text-emerald-300 border-emerald-200 dark:border-emerald-800/70'
              }`}
            >
              {privacyMode === 'url'
                ? t('imprint.statusUrl')
                : privacyMode === 'text'
                  ? t('imprint.statusText')
                  : t('imprint.statusHidden')}
            </span>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
            {(
              [
                {
                  id: 'none',
                  label: t('imprint.privacyModeNone'),
                  desc: t('imprint.privacyModeNoneDesc'),
                },
                {
                  id: 'text',
                  label: t('imprint.modeText'),
                  desc: t('imprint.privacyModeTextDesc'),
                },
                {
                  id: 'url',
                  label: t('imprint.modeUrl'),
                  desc: t('imprint.privacyModeUrlDesc'),
                },
              ] as const
            ).map((opt) => {
              const active = privacyMode === opt.id;
              return (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => {
                    setPrivacyMode(opt.id);
                    setLegalError(null);
                    setLegalNotice(null);
                  }}
                  className={`text-left p-3.5 rounded-lg border transition-colors cursor-pointer ${
                    active
                      ? 'bg-emerald-50/70 dark:bg-emerald-950/40 border-emerald-600 dark:border-emerald-500 text-slate-900 dark:text-slate-100'
                      : 'bg-white dark:bg-slate-900 border-slate-200 dark:border-slate-800 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800/70'
                  }`}
                >
                  <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">{opt.label}</div>
                  <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5 leading-snug">{opt.desc}</div>
                </button>
              );
            })}
          </div>

          {privacyMode === 'text' && (
            <LegalMarkdownEditor
              id="privacy-text"
              label={t('imprint.privacyTextLabel')}
              value={privacyText}
              onChange={setPrivacyText}
              maxLength={25000}
              rows={7}
              placeholder={t('imprint.privacyTextPlaceholder')}
              hint={t('imprint.privacyEmptyHidesHint')}
            />
          )}

          {privacyMode === 'url' && (
            <div className="space-y-1.5">
              <label htmlFor="privacy-url" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                {t('imprint.privacyUrlLabel')}
              </label>
              <input
                id="privacy-url"
                type="url"
                maxLength={500}
                value={privacyUrl}
                onChange={(e) => setPrivacyUrl(e.target.value)}
                placeholder={t('imprint.privacyUrlPlaceholder')}
                className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
              />
              <p className="text-[11px] text-slate-500 dark:text-slate-400">{t('imprint.privacyEmptyHidesHint')}</p>
            </div>
          )}
        </div>

        {/* Sub-block 3: Terms of Service (AGB) */}
        <div className="pt-5 border-t border-slate-200 dark:border-slate-800 space-y-4">
          <div className="flex items-center justify-between gap-3">
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                {t('imprint.termsModalTitle')}
              </h3>
              <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                {t('imprint.termsConsentHint')}
              </p>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              {hasSavedTerms && (
                <span className="inline-flex items-center px-2 py-0.5 text-[11px] font-mono font-semibold rounded-md bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300 border border-slate-200 dark:border-slate-700">
                  {t('imprint.termsVersionBadge', { version: currentTermsVersion })}
                </span>
              )}
              <span
                className={`inline-flex items-center px-2.5 py-0.5 text-[11px] font-semibold rounded-md border shrink-0 ${
                  termsMode === 'none'
                    ? 'bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-400 border-slate-200 dark:border-slate-700'
                    : 'bg-emerald-50 dark:bg-emerald-950/50 text-emerald-800 dark:text-emerald-300 border-emerald-200 dark:border-emerald-800/70'
                }`}
              >
                {termsMode === 'url'
                  ? t('imprint.statusUrl')
                  : termsMode === 'text'
                    ? t('imprint.statusText')
                    : t('imprint.statusHidden')}
              </span>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
            {(
              [
                {
                  id: 'none',
                  label: t('imprint.termsModeNone'),
                  desc: t('imprint.termsModeNoneDesc'),
                },
                {
                  id: 'text',
                  label: t('imprint.modeText'),
                  desc: t('imprint.termsModeTextDesc'),
                },
                {
                  id: 'url',
                  label: t('imprint.modeUrl'),
                  desc: t('imprint.termsModeUrlDesc'),
                },
              ] as const
            ).map((opt) => {
              const active = termsMode === opt.id;
              return (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => {
                    setTermsMode(opt.id);
                    if (opt.id === 'none') {
                      setRequireTermsReacceptance(false);
                    }
                    setLegalError(null);
                    setLegalNotice(null);
                  }}
                  className={`text-left p-3.5 rounded-lg border transition-colors cursor-pointer ${
                    active
                      ? 'bg-emerald-50/70 dark:bg-emerald-950/40 border-emerald-600 dark:border-emerald-500 text-slate-900 dark:text-slate-100'
                      : 'bg-white dark:bg-slate-900 border-slate-200 dark:border-slate-800 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800/70'
                  }`}
                >
                  <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">{opt.label}</div>
                  <div className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5 leading-snug">{opt.desc}</div>
                </button>
              );
            })}
          </div>

          {termsMode === 'text' && (
            <LegalMarkdownEditor
              id="terms-text"
              label={t('imprint.termsTextLabel')}
              value={termsText}
              onChange={setTermsText}
              maxLength={25000}
              rows={7}
              placeholder={t('imprint.termsTextPlaceholder')}
              hint={t('imprint.termsEmptyHidesHint')}
            />
          )}

          {termsMode === 'url' && (
            <div className="space-y-1.5">
              <label htmlFor="terms-url" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                {t('imprint.termsUrlLabel')}
              </label>
              <input
                id="terms-url"
                type="url"
                maxLength={500}
                value={termsUrl}
                onChange={(e) => setTermsUrl(e.target.value)}
                placeholder={t('imprint.termsUrlPlaceholder')}
                className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
              />
              <p className="text-[11px] text-slate-500 dark:text-slate-400">{t('imprint.termsEmptyHidesHint')}</p>
            </div>
          )}

          {termsMode !== 'none' && (
            <div className="bg-amber-50/70 dark:bg-amber-950/30 border border-amber-200 dark:border-amber-800/70 rounded-lg p-3.5 space-y-3">
              <label className="flex items-start gap-2.5 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={requireTermsReacceptance}
                  onChange={(e) => setRequireTermsReacceptance(e.target.checked)}
                  className="mt-0.5 w-4 h-4 rounded border-amber-400 dark:border-amber-600 text-emerald-700 dark:text-emerald-500 focus:ring-emerald-600 shrink-0"
                />
                <span className="text-xs text-slate-800 dark:text-slate-200 leading-relaxed">
                  <span className="font-semibold text-slate-900 dark:text-slate-100">
                    {t('imprint.requireReacceptanceCheckbox')}
                  </span>{' '}
                  <span className="text-slate-600 dark:text-slate-400">
                    {t('imprint.requireReacceptanceCheckboxDesc')}
                  </span>
                </span>
              </label>

              {hasSavedTerms && (
                <div className="pt-2.5 border-t border-amber-200/80 dark:border-amber-800/60 flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
                  <div className="text-[11px] text-amber-900 dark:text-amber-200 leading-relaxed">
                    {authConfig.termsUpdatedAt
                      ? t('imprint.reacceptanceLastMeta', {
                          version: currentTermsVersion,
                          date: formatDate(authConfig.termsUpdatedAt),
                        })
                      : t('imprint.reacceptanceInstantHint')}
                  </div>

                  {confirmReacceptance ? (
                    <div className="flex items-center gap-2 shrink-0">
                      <span className="text-[11px] font-medium text-amber-950 dark:text-amber-200 whitespace-nowrap">
                        {t('imprint.confirmReacceptancePrompt')}
                      </span>
                      <button
                        type="button"
                        disabled={requestingReacceptance}
                        onClick={handleRequestTermsReacceptance}
                        className="px-2.5 py-1 text-xs font-semibold text-white bg-amber-800 dark:bg-amber-600 rounded-md hover:bg-amber-900 dark:hover:bg-amber-500 disabled:opacity-50 cursor-pointer whitespace-nowrap"
                      >
                        {requestingReacceptance
                          ? t('imprint.requestingReacceptance')
                          : t('imprint.confirmReacceptanceYes')}
                      </button>
                      <button
                        type="button"
                        disabled={requestingReacceptance}
                        onClick={() => setConfirmReacceptance(false)}
                        className="px-2.5 py-1 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 rounded-md hover:bg-slate-50 dark:hover:bg-slate-700 cursor-pointer whitespace-nowrap"
                      >
                        {t('imprint.cancel')}
                      </button>
                    </div>
                  ) : (
                    <button
                      type="button"
                      disabled={savingLegal || requestingReacceptance}
                      onClick={() => setConfirmReacceptance(true)}
                      className="inline-flex items-center justify-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-amber-950 dark:text-amber-200 bg-white dark:bg-slate-900 border border-amber-300 dark:border-amber-700 rounded-lg hover:bg-amber-100/70 dark:hover:bg-amber-950/60 disabled:opacity-50 transition-colors cursor-pointer whitespace-nowrap shrink-0"
                    >
                      <RefreshCw className="w-3.5 h-3.5" />
                      <span>{t('imprint.requireReacceptanceNowBtn')}</span>
                    </button>
                  )}
                </div>
              )}
            </div>
          )}
        </div>

        <div className="pt-4 border-t border-slate-200 dark:border-slate-800 flex justify-end">
          <button
            type="submit"
            disabled={savingLegal}
            className="inline-flex items-center justify-center gap-2 px-4 py-2 text-sm font-semibold text-white bg-emerald-700 dark:bg-emerald-600 rounded-lg hover:bg-emerald-800 dark:hover:bg-emerald-500 disabled:opacity-50 transition-colors cursor-pointer whitespace-nowrap"
          >
            <Save className="w-4 h-4" />
            <span>{savingLegal ? t('imprint.saving') : t('imprint.saveLegalButton')}</span>
          </button>
        </div>
      </form>

      <form onSubmit={handleSave} className="space-y-6">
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

        {/* Section 1: Local User Management Settings */}
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-200 dark:border-slate-800">
            <div>
              <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                {t('authAudit.localTitle')}
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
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
                  localAuthEnabled ? 'bg-emerald-700 dark:bg-emerald-600' : 'bg-slate-300 dark:bg-slate-700'
                }`}
              >
                <span
                  className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition-transform ${
                    localAuthEnabled ? 'translate-x-4.5' : 'translate-x-1'
                  }`}
                />
              </button>
              <span className="text-xs font-semibold text-slate-800 dark:text-slate-200 whitespace-nowrap">
                {localAuthEnabled ? t('authAudit.enabled') : t('authAudit.disabled')}
              </span>
            </label>
          </div>

          <div className={`grid grid-cols-1 md:grid-cols-2 gap-4 items-center ${!localAuthEnabled ? 'opacity-50 pointer-events-none' : ''}`}>
            <label className="inline-flex items-center gap-2.5 text-sm text-slate-800 dark:text-slate-200 cursor-pointer">
              <input
                type="checkbox"
                checked={localSelfRegisterEnabled}
                onChange={(e) => setLocalSelfRegisterEnabled(e.target.checked)}
                className="w-4 h-4 rounded border-slate-300 dark:border-slate-600 text-emerald-700 dark:text-emerald-500"
              />
              <span>{t('authAudit.allowSelfRegister')}</span>
            </label>

            <div>
              <label htmlFor="local-min-pw" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                {t('authAudit.minPasswordLength')}
              </label>
              <input
                id="local-min-pw"
                type="number"
                min={6}
                max={32}
                value={localMinPasswordLength}
                onChange={(e) => setLocalMinPasswordLength(Number(e.target.value))}
                className="w-32 px-3 py-1.5 text-sm font-mono tabular-nums bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
              />
            </div>
          </div>
        </div>

        {/* Section 2: SSO & OIDC Configuration */}
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-200 dark:border-slate-800">
            <div>
              <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                {t('authAudit.oidcTitle')}
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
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
                  ssoEnabled ? 'bg-emerald-700 dark:bg-emerald-600' : 'bg-slate-300 dark:bg-slate-700'
                }`}
              >
                <span
                  className={`inline-block h-3.5 w-3.5 transform rounded-full bg-white transition-transform ${
                    ssoEnabled ? 'translate-x-4.5' : 'translate-x-1'
                  }`}
                />
              </button>
              <span className="text-xs font-semibold text-slate-800 dark:text-slate-200 whitespace-nowrap">
                {ssoEnabled ? t('authAudit.enabled') : t('authAudit.disabled')}
              </span>
            </label>
          </div>

          <div className={`space-y-5 ${!ssoEnabled ? 'opacity-50 pointer-events-none' : ''}`}>
            <div className="flex flex-wrap items-center gap-6">
              <label className="inline-flex items-center gap-2 text-sm text-slate-800 dark:text-slate-200 cursor-pointer">
                <input
                  type="checkbox"
                  checked={oidcEnabled}
                  onChange={(e) => setOidcEnabled(e.target.checked)}
                  className="w-4 h-4 rounded border-slate-300 dark:border-slate-600 text-emerald-700 dark:text-emerald-500"
                />
                <span>{t('authAudit.showOidcLogin')}</span>
              </label>
              <label className="inline-flex items-center gap-2 text-sm text-slate-800 dark:text-slate-200 cursor-pointer">
                <input
                  type="checkbox"
                  checked={ssoAutoProvision}
                  onChange={(e) => setSsoAutoProvision(e.target.checked)}
                  className="w-4 h-4 rounded border-slate-300 dark:border-slate-600 text-emerald-700 dark:text-emerald-500"
                />
                <span>{t('authAudit.autoProvision', { limit: server.defaultConnectionLimit })}</span>
              </label>
            </div>

            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 bg-slate-50 dark:bg-slate-800/50 border border-slate-200 dark:border-slate-800 rounded-lg p-4">
              <div className="space-y-1 min-w-0">
                <div className="text-xs font-semibold text-slate-700 dark:text-slate-300">{t('authAudit.redirectUriLabel')}</div>
                <div className="font-mono text-xs text-slate-900 dark:text-slate-100 truncate">{redirectUri}</div>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <button
                  type="button"
                  onClick={async () => {
                    await navigator.clipboard.writeText(redirectUri);
                    setCopiedRedirect(true);
                    setTimeout(() => setCopiedRedirect(false), 1800);
                  }}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-700 cursor-pointer whitespace-nowrap"
                >
                  {copiedRedirect ? <Check className="w-3.5 h-3.5 text-emerald-700 dark:text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                  <span>{copiedRedirect ? t('authAudit.copied') : t('authAudit.copyUri')}</span>
                </button>
                <button
                  type="button"
                  onClick={handleTestOidcPopup}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-700 cursor-pointer whitespace-nowrap"
                >
                  <ExternalLink className="w-3.5 h-3.5" />
                  <span>{t('authAudit.testOidc')}</span>
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <label htmlFor="sso-provider-name" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  {t('authAudit.providerNameLabel')}
                </label>
                <input
                  id="sso-provider-name"
                  type="text"
                  maxLength={64}
                  value={ssoProviderName}
                  onChange={(e) => setSsoProviderName(e.target.value)}
                  placeholder={t('authAudit.providerNamePlaceholder')}
                  className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                />
              </div>

              <div>
                <label htmlFor="sso-domains" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  {t('authAudit.allowedDomainsLabel')}
                </label>
                <input
                  id="sso-domains"
                  type="text"
                  maxLength={300}
                  value={ssoAllowedDomains}
                  onChange={(e) => setSsoAllowedDomains(e.target.value)}
                  placeholder={t('authAudit.allowedDomainsPlaceholder')}
                  className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                />
              </div>

              <div>
                <label htmlFor="sso-issuer" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  {t('authAudit.issuerUrlLabel')}
                </label>
                <input
                  id="sso-issuer"
                  type="url"
                  maxLength={300}
                  value={ssoIssuerUrl}
                  onChange={(e) => setSsoIssuerUrl(e.target.value)}
                  placeholder={t('authAudit.issuerUrlPlaceholder')}
                  className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                />
              </div>

              <div>
                <label htmlFor="sso-client-id" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  {t('authAudit.clientIdLabel')}
                </label>
                <input
                  id="sso-client-id"
                  type="text"
                  maxLength={200}
                  value={ssoClientId}
                  onChange={(e) => setSsoClientId(e.target.value)}
                  className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                />
              </div>

              <div className="md:col-span-2">
                <label htmlFor="sso-client-secret" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  {t('authAudit.clientSecretLabel')}
                </label>
                <input
                  id="sso-client-secret"
                  type="password"
                  maxLength={256}
                  value={ssoClientSecret}
                  onChange={(e) => setSsoClientSecret(e.target.value)}
                  placeholder="••••••••••••••••"
                  className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                />
              </div>
            </div>
          </div>

          <div className="pt-4 border-t border-slate-200 dark:border-slate-800 flex justify-end">
            <button
              type="submit"
              disabled={saving}
              className="inline-flex items-center justify-center gap-2 px-4 py-2 text-sm font-semibold text-white bg-emerald-700 dark:bg-emerald-600 rounded-lg hover:bg-emerald-800 dark:hover:bg-emerald-500 disabled:opacity-50 transition-colors cursor-pointer whitespace-nowrap"
            >
              <Save className="w-4 h-4" />
              <span>{saving ? t('authAudit.saving') : t('authAudit.saveAuthSettings')}</span>
            </button>
          </div>
        </div>
      </form>

      {/* Database Engine & Bidirectional Migration (SQLite <-> MariaDB) */}
      {databaseStatus && onDatabaseUpdated && (
        <DatabaseSettingsCard
          databaseStatus={databaseStatus}
          onDatabaseUpdated={onDatabaseUpdated}
        />
      )}

      {/* YAML Configuration & Linux Console Recovery */}
      {configYaml && (
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="min-w-0">
              <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                {t('authAudit.yamlTitle')}
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 break-all">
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
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-lg hover:bg-slate-50 dark:hover:bg-slate-700 cursor-pointer whitespace-nowrap"
              >
                {copiedYaml ? <Check className="w-3.5 h-3.5 text-emerald-700 dark:text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                <span>{copiedYaml ? t('authAudit.copied') : t('authAudit.copy')}</span>
              </button>
              <button
                type="button"
                onClick={() => triggerFileDownload('wiregate.yaml', configYaml.yaml)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded-lg hover:bg-slate-50 dark:hover:bg-slate-700 cursor-pointer whitespace-nowrap"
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
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-white dark:text-slate-900 bg-slate-900 dark:bg-slate-100 rounded-lg hover:bg-slate-800 dark:hover:bg-white disabled:opacity-50 cursor-pointer whitespace-nowrap"
                >
                  <RefreshCw className="w-3.5 h-3.5" />
                  <span>{reloadingYaml ? t('authAudit.reloading') : t('authAudit.reloadYaml')}</span>
                </button>
              )}
            </div>
          </div>

          <pre className="bg-slate-900 dark:bg-slate-950 text-slate-100 dark:border dark:border-slate-800 rounded-lg p-4 text-xs font-mono overflow-x-auto leading-relaxed max-h-72">
            {configYaml.yaml}
          </pre>
        </div>
      )}

      {/* Immutable Audit Log */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="p-4 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
              {t('authAudit.auditTitle')}
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              {t('authAudit.auditDesc')}
            </p>
          </div>
          <div className="relative w-full sm:w-72">
            <Search className="w-4 h-4 text-slate-400 dark:text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="search"
              value={logSearch}
              onChange={(e) => setLogSearch(e.target.value)}
              placeholder={t('authAudit.filterPlaceholder')}
              className="w-full pl-9 pr-3 py-1.5 text-sm bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 border border-slate-200 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
            />
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-800/50 text-xs font-medium text-slate-500 dark:text-slate-400">
                <th className="py-2.5 px-4">{t('authAudit.colTime')}</th>
                <th className="py-2.5 px-4">{t('authAudit.colActor')}</th>
                <th className="py-2.5 px-4">{t('authAudit.colEvent')}</th>
                <th className="py-2.5 px-4">{t('authAudit.colDetails')}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
              {filteredLogs.length === 0 ? (
                <tr>
                  <td colSpan={4} className="py-8 px-4 text-center text-slate-500 dark:text-slate-400">
                    {t('authAudit.noLogs')}
                  </td>
                </tr>
              ) : (
                filteredLogs.map((log) => (
                  <tr key={log.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/50">
                    <td className="py-2.5 px-4 text-slate-500 dark:text-slate-400 tabular-nums whitespace-nowrap">
                      {formatDate(log.createdAt)}
                    </td>
                    <td className="py-2.5 px-4 font-medium text-slate-900 dark:text-slate-100 whitespace-nowrap">
                      {log.actorEmail}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-slate-700 dark:text-slate-300 whitespace-nowrap">
                      {log.action}
                    </td>
                    <td className="py-2.5 px-4 text-slate-600 dark:text-slate-400">{log.detail}</td>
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
