import React, { useEffect, useState } from 'react';
import { ArrowRight, ExternalLink, Eye, EyeOff, FileCheck2, X } from 'lucide-react';
import { useI18n } from '../lib/i18n';
import { LanguageSwitcher } from './LanguageSwitcher';
import { ThemeSwitcher } from './ThemeSwitcher';
import { PWAInstallButton } from './PWAInstallButton';
import { getSafeImprintUrl, hasConfiguredTerms, ImprintFooter } from './ImprintFooter';
import { LegalMarkdown } from './LegalMarkdown';
import type { AuthPublicConfig } from '../types/wireguard';

interface LoginScreenProps {
  authConfig: AuthPublicConfig;
  onLocalLogin: (identifier: string, password: string) => Promise<void>;
  onLocalRegister: (
    displayName: string,
    email: string,
    password: string,
    acceptedTerms?: boolean
  ) => Promise<void>;
  onOidcLogin: () => Promise<void>;
  loading: boolean;
  error: string | null;
}

export const LoginScreen: React.FC<LoginScreenProps> = ({
  authConfig,
  onLocalLogin,
  onLocalRegister,
  onOidcLogin,
  loading,
  error,
}) => {
  const { t } = useI18n();
  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [displayName, setDisplayName] = useState('');
  const [identifier, setIdentifier] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [acceptedTerms, setAcceptedTerms] = useState(false);
  const [termsModalOpen, setTermsModalOpen] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [localError, setLocalError] = useState<string | null>(null);

  const showLocal = authConfig.localAuthEnabled;
  const showOidcSso =
    authConfig.ssoEnabled &&
    authConfig.oidcEnabled &&
    Boolean(authConfig.ssoIssuerUrl.trim()) &&
    Boolean(authConfig.ssoClientId.trim());
  const showAnySso = showOidcSso;

  const termsRequired = hasConfiguredTerms(authConfig);
  const safeTermsUrl =
    authConfig.termsMode === 'url' ? getSafeImprintUrl(authConfig.termsUrl) : null;
  const trimmedTermsText =
    authConfig.termsMode === 'text' ? (authConfig.termsText || '').trim() : '';

  useEffect(() => {
    if (!termsModalOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setTermsModalOpen(false);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [termsModalOpen]);

  const isBusy = loading || submitting;
  const displayError = localError || error;

  const handleLocalSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setLocalError(null);
    if (mode === 'register' && password.length < authConfig.localMinPasswordLength) {
      setLocalError(
        t('login.errPasswordLength', { min: authConfig.localMinPasswordLength })
      );
      return;
    }
    if (mode === 'register' && termsRequired && !acceptedTerms) {
      setLocalError(t('imprint.termsMustAccept'));
      return;
    }

    setSubmitting(true);
    try {
      if (mode === 'register') {
        await onLocalRegister(
          displayName.trim(),
          identifier.trim(),
          password,
          termsRequired ? acceptedTerms : undefined
        );
      } else {
        await onLocalLogin(identifier.trim(), password);
      }
    } catch (err) {
      setLocalError(err instanceof Error ? err.message : t('login.errFailed'));
    } finally {
      setSubmitting(false);
    }
  };

  const handleSso = async (fn: () => Promise<void>) => {
    setLocalError(null);
    setSubmitting(true);
    try {
      await fn();
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-dvh bg-slate-50 dark:bg-slate-950 flex flex-col relative pb-safe">
      <div className="fixed top-[max(1rem,env(safe-area-inset-top))] right-[max(1rem,env(safe-area-inset-right))] z-10 flex items-center gap-2">
        <PWAInstallButton compact />
        <ThemeSwitcher compact />
        <LanguageSwitcher compact />
      </div>

      <div className="flex-1 flex items-center justify-center px-4 sm:px-6 pt-16 pb-6">
        <div className="w-full max-w-[400px] space-y-6">
        <div className="flex flex-col items-center text-center">
          <div className="w-11 h-11 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 flex items-center justify-center mb-4">
            <svg
              width="22"
              height="22"
              viewBox="0 0 28 28"
              fill="none"
              aria-hidden="true"
              className="text-emerald-700 dark:text-emerald-400"
            >
              <rect x="2" y="2" width="24" height="24" rx="6" stroke="currentColor" strokeWidth="2" />
              <path
                d="M9 18L14 8L19 18M11 15H17"
                stroke="currentColor"
                strokeWidth="2"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            </svg>
          </div>
          <h1 className="font-display text-xl font-bold tracking-tight text-slate-900 dark:text-slate-100">
            {t('app.name')}
          </h1>
          <p className="text-sm text-slate-500 dark:text-slate-400 mt-1">
            {mode === 'register' ? t('login.registerSubtitle') : t('login.signInSubtitle')}
          </p>
        </div>

        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5">
          {displayError && (
            <div className="bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900/70 rounded-lg p-3 text-xs text-red-800 dark:text-red-200 leading-relaxed">
              {displayError}
            </div>
          )}

          {showLocal && (
            <form onSubmit={handleLocalSubmit} className="space-y-3.5">
              {mode === 'register' && (
                <div>
                  <label htmlFor="login-name" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                    {t('login.nameLabel')}
                  </label>
                  <input
                    id="login-name"
                    type="text"
                    required
                    maxLength={100}
                    value={displayName}
                    onChange={(e) => setDisplayName(e.target.value)}
                    placeholder={t('login.namePlaceholder')}
                    className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                  />
                </div>
              )}

              <div>
                <label htmlFor="login-email" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  {mode === 'register' ? t('login.emailLabel') : t('login.usernameOrEmailLabel')}
                </label>
                <input
                  id="login-email"
                  type={mode === 'register' ? 'email' : 'text'}
                  required
                  autoComplete="username"
                  value={identifier}
                  onChange={(e) => setIdentifier(e.target.value)}
                  placeholder={
                    mode === 'register'
                      ? t('login.emailPlaceholder')
                      : t('login.usernameOrEmailPlaceholder')
                  }
                  className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                />
              </div>

              <div>
                <label htmlFor="login-password" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  {t('login.passwordLabel')}
                </label>
                <div className="relative">
                  <input
                    id="login-password"
                    type={showPassword ? 'text' : 'password'}
                    required
                    autoComplete={mode === 'register' ? 'new-password' : 'current-password'}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="••••••••"
                    className="w-full pl-3 pr-10 py-2 text-sm bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((v) => !v)}
                    aria-label={showPassword ? t('login.hidePassword') : t('login.showPassword')}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 dark:text-slate-500 hover:text-slate-700 dark:hover:text-slate-200 cursor-pointer"
                  >
                    {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>
              </div>

              {mode === 'register' && termsRequired && (
                <label className="flex items-start gap-2.5 p-3 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50/60 dark:bg-slate-800/50 cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={acceptedTerms}
                    onChange={(e) => {
                      setAcceptedTerms(e.target.checked);
                      if (e.target.checked) setLocalError(null);
                    }}
                    className="mt-0.5 w-4 h-4 rounded border-slate-300 dark:border-slate-600 text-emerald-700 focus:ring-emerald-600 shrink-0"
                  />
                  <span className="text-xs text-slate-700 dark:text-slate-300 leading-relaxed">
                    {t('imprint.registerTermsPrefix')}{' '}
                    {safeTermsUrl ? (
                      <a
                        href={safeTermsUrl}
                        target="_blank"
                        rel="noopener noreferrer"
                        onClick={(e) => e.stopPropagation()}
                        className="inline-flex items-center gap-0.5 font-semibold text-emerald-700 dark:text-emerald-400 hover:text-emerald-800 dark:hover:text-emerald-300 underline underline-offset-2"
                      >
                        <span>{t('imprint.termsLinkLabel')}</span>
                        <ExternalLink className="w-3 h-3 shrink-0" />
                      </a>
                    ) : (
                      <button
                        type="button"
                        onClick={(e) => {
                          e.preventDefault();
                          e.stopPropagation();
                          setTermsModalOpen(true);
                        }}
                        className="font-semibold text-emerald-700 dark:text-emerald-400 hover:text-emerald-800 dark:hover:text-emerald-300 underline underline-offset-2 cursor-pointer"
                      >
                        {t('imprint.termsLinkLabel')}
                      </button>
                    )}
                    {t('imprint.registerTermsSuffix').startsWith('.') ? '' : ' '}
                    {t('imprint.registerTermsSuffix')}
                  </span>
                </label>
              )}

              <button
                type="submit"
                disabled={isBusy || (mode === 'register' && termsRequired && !acceptedTerms)}
                className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-semibold text-white bg-slate-900 dark:bg-emerald-600 rounded-lg hover:bg-slate-800 dark:hover:bg-emerald-500 disabled:opacity-50 transition-colors cursor-pointer whitespace-nowrap"
              >
                <span>
                  {isBusy
                    ? t('login.signingIn')
                    : mode === 'register'
                      ? t('login.registerButton')
                      : t('login.signInButton')}
                </span>
                <ArrowRight className="w-4 h-4 shrink-0" />
              </button>

              {authConfig.localSelfRegisterEnabled && (
                <div className="text-center pt-1">
                  <button
                    type="button"
                    onClick={() => {
                      setLocalError(null);
                      setAcceptedTerms(false);
                      setMode((m) => (m === 'login' ? 'register' : 'login'));
                    }}
                    className="text-xs font-medium text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer"
                  >
                    {mode === 'login' ? t('login.switchToRegister') : t('login.switchToLogin')}
                  </button>
                </div>
              )}
            </form>
          )}

          {showLocal && showAnySso && (
            <div className="relative flex items-center">
              <div className="flex-grow border-t border-slate-200 dark:border-slate-800" />
              <span className="px-3 text-xs text-slate-400 dark:text-slate-500">{t('login.or')}</span>
              <div className="flex-grow border-t border-slate-200 dark:border-slate-800" />
            </div>
          )}

          {showAnySso && (
            <div className="space-y-2.5">
              <button
                type="button"
                onClick={() => handleSso(onOidcLogin)}
                disabled={isBusy}
                className={`w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm rounded-lg transition-colors cursor-pointer whitespace-nowrap disabled:opacity-50 ${
                  showLocal
                    ? 'font-medium text-slate-800 dark:text-slate-100 bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-700'
                    : 'font-semibold text-white bg-slate-900 dark:bg-emerald-600 hover:bg-slate-800 dark:hover:bg-emerald-500'
                }`}
              >
                <span>
                  {t('login.oidcButton', {
                    provider: authConfig.ssoProviderName || t('login.defaultProvider'),
                  })}
                </span>
              </button>
            </div>
          )}
        </div>

        {authConfig.showDefaultHint && showLocal && (
          <p className="text-center text-xs text-amber-800 dark:text-amber-200 bg-amber-50 dark:bg-amber-950/40 border border-amber-200 dark:border-amber-800/70 rounded-lg px-3 py-2">
            {t('login.recoveryHint')}
          </p>
        )}
        </div>
      </div>

      <ImprintFooter authConfig={authConfig} variant="centered" />

      {termsModalOpen && trimmedTermsText && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 dark:bg-black/70 p-4"
          role="dialog"
          aria-modal="true"
          aria-labelledby="register-terms-modal-title"
          onClick={() => setTermsModalOpen(false)}
        >
          <div
            className="w-full max-w-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl shadow-xl overflow-hidden flex flex-col max-h-[85vh]"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4">
              <div className="flex items-center gap-2.5 min-w-0">
                <FileCheck2 className="w-4 h-4 text-emerald-700 dark:text-emerald-400 shrink-0" />
                <h2
                  id="register-terms-modal-title"
                  className="font-display text-base font-semibold text-slate-900 dark:text-slate-100 truncate"
                >
                  {t('imprint.termsModalTitle')}
                </h2>
              </div>
              <button
                type="button"
                onClick={() => setTermsModalOpen(false)}
                aria-label={t('imprint.close')}
                className="p-1.5 text-slate-400 dark:text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-lg cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="p-6 overflow-y-auto">
              <LegalMarkdown content={trimmedTermsText} />
            </div>

            <div className="px-6 py-3.5 border-t border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/80 flex justify-end">
              <button
                type="button"
                onClick={() => setTermsModalOpen(false)}
                className="px-4 py-2 text-xs font-semibold text-white bg-slate-900 dark:bg-slate-100 dark:text-slate-900 rounded-lg hover:bg-slate-800 dark:hover:bg-white transition-colors cursor-pointer"
              >
                {t('imprint.close')}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
