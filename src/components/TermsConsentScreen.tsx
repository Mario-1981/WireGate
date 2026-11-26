import React, { useState } from 'react';
import { Check, ExternalLink, FileCheck2, LogOut } from 'lucide-react';
import { useI18n } from '../lib/i18n';
import { LanguageSwitcher } from './LanguageSwitcher';
import { ThemeSwitcher } from './ThemeSwitcher';
import { getSafeImprintUrl, ImprintFooter } from './ImprintFooter';
import { LegalMarkdown } from './LegalMarkdown';
import type { AuthPublicConfig, UserProfile } from '../types/wireguard';

interface TermsConsentScreenProps {
  user: UserProfile;
  authConfig: AuthPublicConfig;
  onAccept: () => Promise<void>;
  onDecline: () => Promise<void>;
}

export const TermsConsentScreen: React.FC<TermsConsentScreenProps> = ({
  user,
  authConfig,
  onAccept,
  onDecline,
}) => {
  const { t } = useI18n();
  const [checked, setChecked] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const safeTermsUrl =
    authConfig.termsMode === 'url' ? getSafeImprintUrl(authConfig.termsUrl) : null;
  const trimmedTermsText =
    authConfig.termsMode === 'text' ? (authConfig.termsText || '').trim() : '';
  const isReacceptance = Boolean(user.termsAcceptedAt);
  const termsVersion = authConfig.termsVersion ?? 1;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (!checked) {
      setError(t('imprint.termsMustAccept'));
      return;
    }
    setSubmitting(true);
    try {
      await onAccept();
    } catch (err) {
      setError(err instanceof Error ? err.message : t('errors.unexpected'));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-slate-950 flex flex-col relative">
      <div className="fixed top-4 right-4 z-10 flex items-center gap-2">
        <ThemeSwitcher compact />
        <LanguageSwitcher compact />
      </div>

      <div className="flex-1 flex items-center justify-center p-6">
        <div className="w-full max-w-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl shadow-sm overflow-hidden">
          <div className="px-6 py-5 border-b border-slate-200 dark:border-slate-800 flex items-start gap-3">
            <div className="w-10 h-10 rounded-lg bg-emerald-50 dark:bg-emerald-950/50 border border-emerald-200 dark:border-emerald-800/70 flex items-center justify-center shrink-0 mt-0.5">
              <FileCheck2 className="w-5 h-5 text-emerald-700 dark:text-emerald-400" />
            </div>
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <h1 className="font-display text-lg font-semibold text-slate-900 dark:text-slate-100">
                  {isReacceptance
                    ? t('imprint.reconsentTitle')
                    : t('imprint.consentTitle')}
                </h1>
                {termsVersion > 1 && (
                  <span className="inline-flex items-center px-2 py-0.5 text-[11px] font-mono font-semibold rounded-md bg-amber-50 dark:bg-amber-950/50 text-amber-800 dark:text-amber-200 border border-amber-200 dark:border-amber-800/70">
                    {t('imprint.termsVersionBadge', { version: termsVersion })}
                  </span>
                )}
              </div>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-1 leading-relaxed">
                {isReacceptance
                  ? t('imprint.reconsentSubtitle', { name: user.displayName || user.email })
                  : t('imprint.consentSubtitle', { name: user.displayName || user.email })}
              </p>
            </div>
          </div>

          <form onSubmit={handleSubmit} className="p-6 space-y-5">
            {error && (
              <div className="bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900/70 rounded-lg p-3 text-xs text-red-800 dark:text-red-200">
                {error}
              </div>
            )}

            {trimmedTermsText && (
              <div className="bg-slate-50 dark:bg-slate-950/70 border border-slate-200 dark:border-slate-800 rounded-lg p-4 max-h-80 overflow-y-auto">
                <LegalMarkdown content={trimmedTermsText} />
              </div>
            )}

            {safeTermsUrl && (
              <div className="bg-slate-50 dark:bg-slate-800/50 border border-slate-200 dark:border-slate-800 rounded-lg p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div className="space-y-0.5 min-w-0">
                  <div className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                    {t('imprint.termsModalTitle')}
                  </div>
                  <div className="text-xs font-mono text-slate-500 dark:text-slate-400 truncate">{safeTermsUrl}</div>
                </div>
                <a
                  href={safeTermsUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="inline-flex items-center justify-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-slate-800 dark:text-slate-100 bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors shrink-0 whitespace-nowrap"
                >
                  <span>{t('imprint.openTermsExternal')}</span>
                  <ExternalLink className="w-3.5 h-3.5" />
                </a>
              </div>
            )}

            <label className="flex items-start gap-3 p-3.5 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-slate-800/40 cursor-pointer select-none">
              <input
                type="checkbox"
                checked={checked}
                onChange={(e) => {
                  setChecked(e.target.checked);
                  if (e.target.checked) setError(null);
                }}
                className="mt-0.5 w-4 h-4 rounded border-slate-300 dark:border-slate-600 text-emerald-700 focus:ring-emerald-600"
              />
              <span className="text-sm text-slate-800 dark:text-slate-200 leading-snug">
                {t('imprint.consentCheckboxLabel')}
              </span>
            </label>

            <div className="flex flex-col-reverse sm:flex-row sm:items-center justify-between gap-3 pt-2 border-t border-slate-200 dark:border-slate-800">
              <button
                type="button"
                disabled={submitting}
                onClick={() => void onDecline()}
                className="inline-flex items-center justify-center gap-2 px-4 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-lg hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-50 transition-colors cursor-pointer"
              >
                <LogOut className="w-3.5 h-3.5" />
                <span>{t('imprint.declineAndSignOut')}</span>
              </button>

              <button
                type="submit"
                disabled={submitting || !checked}
                className="inline-flex items-center justify-center gap-2 px-5 py-2.5 text-sm font-semibold text-white bg-emerald-700 dark:bg-emerald-600 rounded-lg hover:bg-emerald-800 dark:hover:bg-emerald-500 disabled:opacity-45 disabled:cursor-not-allowed transition-colors cursor-pointer"
              >
                <Check className="w-4 h-4" />
                <span>{submitting ? t('imprint.accepting') : t('imprint.acceptAndContinue')}</span>
              </button>
            </div>
          </form>
        </div>
      </div>

      <ImprintFooter authConfig={authConfig} variant="centered" />
    </div>
  );
};
