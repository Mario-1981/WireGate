import React, { useMemo, useState } from 'react';
import { ArrowRight, CheckCircle2, Eye, EyeOff, ShieldCheck } from 'lucide-react';
import type { AuthPublicConfig, ServerSettings } from '../types/wireguard';

interface SetupWizardProps {
  authConfig: AuthPublicConfig;
  server: ServerSettings;
  onComplete: (payload: {
    username: string;
    displayName?: string;
    email?: string;
    password: string;
    endpoint?: string;
    listenPort?: number;
  }) => Promise<void>;
}

export const SetupWizard: React.FC<SetupWizardProps> = ({
  authConfig,
  server,
  onComplete,
}) => {
  const defaultHost = useMemo(() => {
    if (typeof window === 'undefined') return server.endpoint;
    const host = window.location.hostname;
    if (!host || host === 'localhost' || host === '127.0.0.1') {
      return server.endpoint === 'vpn.example.com' ? '' : server.endpoint;
    }
    return host;
  }, [server.endpoint]);

  const [username, setUsername] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [endpoint, setEndpoint] = useState(defaultHost);
  const [listenPort, setListenPort] = useState(server.listenPort || 51820);

  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const minLen = authConfig.localMinPasswordLength || 8;
  const passwordsMatch = password.length > 0 && password === confirmPassword;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    const cleanUser = username.trim();
    if (cleanUser.length < 3 || cleanUser.length > 48 || !/^[a-zA-Z0-9._@-]+$/.test(cleanUser)) {
      setError(
        'Der Admin-Benutzername muss 3–48 Zeichen lang sein (erlaubt: Buchstaben, Ziffern, . _ @ -).'
      );
      return;
    }
    if (email.trim() && !email.includes('@')) {
      setError('Bitte eine gültige E-Mail-Adresse eingeben oder das Feld leer lassen.');
      return;
    }
    if (password.length < minLen) {
      setError(`Das Passwort muss mindestens ${minLen} Zeichen lang sein.`);
      return;
    }
    if (password !== confirmPassword) {
      setError('Die beiden Passwörter stimmen nicht überein.');
      return;
    }

    setSubmitting(true);
    try {
      await onComplete({
        username: cleanUser,
        displayName: displayName.trim() || undefined,
        email: email.trim() || undefined,
        password,
        endpoint: endpoint.trim() || undefined,
        listenPort: Number(listenPort) || 51820,
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Ersteinrichtung fehlgeschlagen.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-50 flex items-center justify-center p-6">
      <div className="w-full max-w-[480px] space-y-6">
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
            WireGate Ersteinrichtung
          </h1>
          <p className="text-sm text-slate-500 mt-1">
            Lege zum ersten Start dein Administrator-Konto und dein Passwort fest.
          </p>
        </div>

        <form onSubmit={handleSubmit} className="bg-white border border-slate-200 rounded-xl p-6 space-y-5">
          <div className="flex items-start gap-2.5 bg-emerald-50 border border-emerald-200 rounded-lg p-3 text-xs text-emerald-900 leading-relaxed">
            <ShieldCheck className="w-4 h-4 text-emerald-700 shrink-0 mt-0.5" />
            <span>
              Es gibt keinen festen Standard-Benutzer mehr. Nach dem Anlegen wirst du direkt als Administrator angemeldet.
            </span>
          </div>

          {error && (
            <div className="bg-red-50 border border-red-200 rounded-lg p-3 text-xs text-red-800 leading-relaxed">
              {error}
            </div>
          )}

          <div className="space-y-3.5">
            <div className="text-xs font-semibold uppercase tracking-wider text-slate-500">
              1. Administrator-Zugang
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label htmlFor="setup-username" className="block text-xs font-medium text-slate-700 mb-1">
                  Admin-Benutzername *
                </label>
                <input
                  id="setup-username"
                  type="text"
                  required
                  minLength={3}
                  maxLength={48}
                  autoFocus
                  autoComplete="username"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  placeholder="z. B. admin"
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
                />
              </div>
              <div>
                <label htmlFor="setup-display-name" className="block text-xs font-medium text-slate-700 mb-1">
                  Anzeigename (optional)
                </label>
                <input
                  id="setup-display-name"
                  type="text"
                  maxLength={100}
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                  placeholder="Administrator"
                  className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
                />
              </div>
            </div>

            <div>
              <label htmlFor="setup-email" className="block text-xs font-medium text-slate-700 mb-1">
                E-Mail-Adresse (optional)
              </label>
              <input
                id="setup-email"
                type="email"
                autoComplete="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="admin@beispiel.de (sonst <benutzername>@wiregate.local)"
                className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
              />
            </div>

            <div>
              <label htmlFor="setup-password" className="block text-xs font-medium text-slate-700 mb-1">
                Admin-Passwort * (min. {minLen} Zeichen)
              </label>
              <div className="relative">
                <input
                  id="setup-password"
                  type={showPassword ? 'text' : 'password'}
                  required
                  minLength={minLen}
                  autoComplete="new-password"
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

            <div>
              <div className="flex items-center justify-between mb-1">
                <label htmlFor="setup-password-confirm" className="block text-xs font-medium text-slate-700">
                  Passwort bestätigen *
                </label>
                {confirmPassword.length > 0 && (
                  <span
                    className={`inline-flex items-center gap-1 text-[11px] font-medium ${
                      passwordsMatch ? 'text-emerald-700' : 'text-red-600'
                    }`}
                  >
                    {passwordsMatch && <CheckCircle2 className="w-3 h-3" />}
                    {passwordsMatch ? 'Stimmt überein' : 'Stimmt nicht überein'}
                  </span>
                )}
              </div>
              <input
                id="setup-password-confirm"
                type={showPassword ? 'text' : 'password'}
                required
                minLength={minLen}
                autoComplete="new-password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                placeholder="••••••••"
                className="w-full px-3 py-2 text-sm border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
              />
            </div>
          </div>

          <div className="pt-4 border-t border-slate-200 space-y-3">
            <div className="text-xs font-semibold uppercase tracking-wider text-slate-500">
              2. WireGuard Server-Basis (optional anpassbar)
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div className="sm:col-span-2">
                <label htmlFor="setup-endpoint" className="block text-xs font-medium text-slate-700 mb-1">
                  Öffentlicher Endpunkt (Host / IP)
                </label>
                <input
                  id="setup-endpoint"
                  type="text"
                  maxLength={253}
                  value={endpoint}
                  onChange={(e) => setEndpoint(e.target.value)}
                  placeholder="vpn.beispiel.de"
                  className="w-full px-3 py-2 text-sm font-mono border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
                />
              </div>
              <div>
                <label htmlFor="setup-port" className="block text-xs font-medium text-slate-700 mb-1">
                  UDP-Port
                </label>
                <input
                  id="setup-port"
                  type="number"
                  min={1}
                  max={65535}
                  value={listenPort}
                  onChange={(e) => setListenPort(Number(e.target.value))}
                  className="w-full px-3 py-2 text-sm font-mono tabular-nums border border-slate-300 rounded-lg focus:outline-none focus:border-emerald-700"
                />
              </div>
            </div>
          </div>

          <button
            type="submit"
            disabled={submitting}
            className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-semibold text-white bg-emerald-700 rounded-lg hover:bg-emerald-800 disabled:opacity-50 transition-colors cursor-pointer whitespace-nowrap"
          >
            <span>{submitting ? 'Wird eingerichtet...' : 'Einrichtung abschließen & anmelden'}</span>
            <ArrowRight className="w-4 h-4 shrink-0" />
          </button>
        </form>
      </div>
    </div>
  );
};
