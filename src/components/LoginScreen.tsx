import React, { useState } from 'react';
import { ArrowRight, Eye, EyeOff } from 'lucide-react';
import {
  DEFAULT_ADMIN_PASSWORD,
  DEFAULT_ADMIN_USERNAME,
} from '../lib/firebase';
import type { AuthPublicConfig } from '../types/wireguard';

interface LoginScreenProps {
  authConfig: AuthPublicConfig;
  onLocalLogin: (identifier: string, password: string) => Promise<void>;
  onLocalRegister: (displayName: string, email: string, password: string) => Promise<void>;
  onGoogleLogin: () => Promise<void>;
  onOidcLogin: () => Promise<void>;
  loading: boolean;
  error: string | null;
}

export const LoginScreen: React.FC<LoginScreenProps> = ({
  authConfig,
  onLocalLogin,
  onLocalRegister,
  onGoogleLogin,
  onOidcLogin,
  loading,
  error,
}) => {
  const [mode, setMode] = useState<'login' | 'register'>('login');
  const [displayName, setDisplayName] = useState('');
  const [identifier, setIdentifier] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [localError, setLocalError] = useState<string | null>(null);

  const showLocal = authConfig.localAuthEnabled;
  const showGoogleSso = authConfig.ssoEnabled && authConfig.googleSsoEnabled;
  const showOidcSso =
    authConfig.ssoEnabled &&
    authConfig.oidcEnabled &&
    Boolean(authConfig.ssoIssuerUrl.trim()) &&
    Boolean(authConfig.ssoClientId.trim());
  const showAnySso = showGoogleSso || showOidcSso;

  const isBusy = loading || submitting;
  const displayError = localError || error;

  const handleLocalSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setLocalError(null);
    if (mode === 'register' && password.length < authConfig.localMinPasswordLength) {
      setLocalError(
        `Das Passwort muss mindestens ${authConfig.localMinPasswordLength} Zeichen lang sein.`
      );
      return;
    }

    setSubmitting(true);
    try {
      if (mode === 'register') {
        await onLocalRegister(displayName.trim(), identifier.trim(), password);
      } else {
        await onLocalLogin(identifier.trim(), password);
      }
    } catch (err) {
      setLocalError(err instanceof Error ? err.message : 'Anmeldung fehlgeschlagen.');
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
    <div className="min-h-screen bg-slate-50 flex items-center justify-center p-6">
      <div className="w-full max-w-[400px] space-y-6">
        <div className="flex flex-col items-center text-center">
          <div className="w-11 h-11 rounded-xl bg-white border border-slate-200 flex items-center justify-center mb-4">
            <svg
              width="22"
              height="22"
              viewBox="0 0 28 28"
              fill="none"
              aria-hidden="true"
              className="text-emerald-700"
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
          <h1 className="font-display text-xl font-bold tracking-tight text-slate-900">
            WireGate
          </h1>
          <p className="text-sm text-slate-500 mt-1">
            {mode === 'register' ? 'Lokales Benutzerkonto erstellen' : 'Anmelden'}
          </p>
        </div>

        <div className="bg-white border border-slate-200 rounded-xl p-6 space-y-5">
          {displayError && (
            <div className="bg-red-50 border border-red-200 rounded-lg p-3 text-xs text-red-800 leading-relaxed">
              {displayError}
            </div>
          )}

          {showLocal && (
            <form onSubmit={handleLocalSubmit} className="space-y-3.5">
              {mode === 'register' && (
                <div>
                  <label htmlFor="login-name" className="block text-xs font-medium text-slate-700 mb-1">
                    Name
                  </label>
                  <input
                    id="login-name"
                    type="text"
                    required
                    maxLength={100}
                    value={displayName}
                    onChange={(e) => setDisplayName(e.target.value)}
                    placeholder="Max Mustermann"
                    className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
                  />
                </div>
              )}

              <div>
                <label htmlFor="login-email" className="block text-xs font-medium text-slate-700 mb-1">
                  {mode === 'register' ? 'E-Mail-Adresse' : 'Benutzername oder E-Mail'}
                </label>
                <input
                  id="login-email"
                  type={mode === 'register' ? 'email' : 'text'}
                  required
                  autoComplete="username"
                  value={identifier}
                  onChange={(e) => setIdentifier(e.target.value)}
                  placeholder={mode === 'register' ? 'name@firma.de' : 'admin oder name@firma.de'}
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
                />
              </div>

              <div>
                <label htmlFor="login-password" className="block text-xs font-medium text-slate-700 mb-1">
                  Passwort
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
                    className="w-full pl-3 pr-10 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((v) => !v)}
                    aria-label={showPassword ? 'Passwort verbergen' : 'Passwort anzeigen'}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-700 cursor-pointer"
                  >
                    {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>
              </div>

              <button
                type="submit"
                disabled={isBusy}
                className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-semibold text-white bg-slate-900 rounded-lg hover:bg-slate-800 disabled:opacity-50 transition-colors cursor-pointer whitespace-nowrap"
              >
                <span>
                  {isBusy
                    ? 'Anmeldung läuft...'
                    : mode === 'register'
                      ? 'Konto erstellen'
                      : 'Anmelden'}
                </span>
                <ArrowRight className="w-4 h-4 shrink-0" />
              </button>

              {authConfig.localSelfRegisterEnabled && (
                <div className="text-center pt-1">
                  <button
                    type="button"
                    onClick={() => {
                      setLocalError(null);
                      setMode((m) => (m === 'login' ? 'register' : 'login'));
                    }}
                    className="text-xs font-medium text-slate-600 hover:text-slate-900 cursor-pointer"
                  >
                    {mode === 'login'
                      ? 'Neues lokales Konto registrieren'
                      : 'Zurück zur Anmeldung'}
                  </button>
                </div>
              )}
            </form>
          )}

          {showLocal && showAnySso && (
            <div className="relative flex items-center">
              <div className="flex-grow border-t border-slate-200" />
              <span className="px-3 text-xs text-slate-400">oder</span>
              <div className="flex-grow border-t border-slate-200" />
            </div>
          )}

          {showAnySso && (
            <div className="space-y-2.5">
              {showGoogleSso && (
                <button
                  type="button"
                  onClick={() => handleSso(onGoogleLogin)}
                  disabled={isBusy}
                  className={`w-full inline-flex items-center justify-center gap-2.5 px-4 py-2.5 text-sm font-medium rounded-lg transition-colors cursor-pointer whitespace-nowrap disabled:opacity-50 ${
                    showLocal
                      ? 'text-slate-800 bg-white border border-slate-300 hover:bg-slate-50'
                      : 'text-white bg-slate-900 hover:bg-slate-800 font-semibold'
                  }`}
                >
                  <span>Mit Google SSO anmelden</span>
                </button>
              )}

              {showOidcSso && (
                <button
                  type="button"
                  onClick={() => handleSso(onOidcLogin)}
                  disabled={isBusy}
                  className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-medium text-slate-800 bg-white border border-slate-300 rounded-lg hover:bg-slate-50 disabled:opacity-50 transition-colors cursor-pointer whitespace-nowrap"
                >
                  <span>Mit {authConfig.ssoProviderName || 'OIDC SSO'} anmelden</span>
                </button>
              )}
            </div>
          )}
        </div>

        {authConfig.showDefaultHint && showLocal && (
          <p className="text-center text-xs text-slate-500 font-mono">
            Erstanmeldung: {DEFAULT_ADMIN_USERNAME} · {DEFAULT_ADMIN_PASSWORD}
          </p>
        )}
      </div>
    </div>
  );
};
