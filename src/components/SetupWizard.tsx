import React, { useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Database,
  Eye,
  EyeOff,
  FileUp,
  RefreshCw,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import { parseSetupWgConf } from '../lib/api';
import { useI18n } from '../lib/i18n';
import { LanguageSwitcher } from './LanguageSwitcher';
import { ThemeSwitcher } from './ThemeSwitcher';
import type { AuthPublicConfig, ServerSettings, WgImportPreview } from '../types/wireguard';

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
    wgConf?: string;
    wgFilename?: string;
    wanInterface?: string;
    interfaceName?: string;
  }) => Promise<void>;
}

export const SetupWizard: React.FC<SetupWizardProps> = ({
  authConfig,
  server,
  onComplete,
}) => {
  const { t } = useI18n();
  const fileInputRef = useRef<HTMLInputElement | null>(null);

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

  // Optional wg.conf import state
  const [importOpen, setImportOpen] = useState(false);
  const [wgConfText, setWgConfText] = useState('');
  const [wgFilename, setWgFilename] = useState('');
  const [wanInterface, setWanInterface] = useState('');
  const [interfaceName, setInterfaceName] = useState('');
  const [importPreview, setImportPreview] = useState<WgImportPreview | null>(null);
  const [importParsing, setImportParsing] = useState(false);
  const [importError, setImportError] = useState<string | null>(null);

  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const minLen = authConfig.localMinPasswordLength || 8;
  const passwordsMatch = password.length > 0 && password === confirmPassword;

  const runPreviewParse = async (params: {
    conf: string;
    filename?: string;
    wan?: string;
    iface?: string;
    syncPort?: boolean;
  }) => {
    const trimmed = params.conf.trim();
    if (!trimmed) {
      setImportPreview(null);
      setImportError(t('setup.errImportEmpty'));
      return;
    }
    setImportParsing(true);
    setImportError(null);
    try {
      const res = await parseSetupWgConf({
        wgConf: trimmed,
        filename: params.filename || undefined,
        wanInterface: params.wan?.trim() || undefined,
        interfaceName: params.iface?.trim() || undefined,
      });
      setImportPreview(res.preview);
      setWanInterface(res.preview.wanInterface);
      setInterfaceName(res.preview.interfaceName);
      if (params.syncPort) {
        setListenPort(res.preview.listenPort);
      }
    } catch (err) {
      setImportPreview(null);
      setImportError(err instanceof Error ? err.message : t('setup.errImportParse'));
    } finally {
      setImportParsing(false);
    }
  };

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 262_144) {
      setImportError(t('setup.errImportTooLarge'));
      e.target.value = '';
      return;
    }
    try {
      const text = await file.text();
      setWgConfText(text);
      setWgFilename(file.name);
      setImportOpen(true);
      await runPreviewParse({
        conf: text,
        filename: file.name,
        syncPort: true,
      });
    } catch {
      setImportError(t('setup.errImportRead'));
    } finally {
      e.target.value = '';
    }
  };

  const handleClearImport = () => {
    setWgConfText('');
    setWgFilename('');
    setWanInterface('');
    setInterfaceName('');
    setImportPreview(null);
    setImportError(null);
    setListenPort(server.listenPort || 51820);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    const cleanUser = username.trim();
    if (cleanUser.length < 3 || cleanUser.length > 48 || !/^[a-zA-Z0-9._@-]+$/.test(cleanUser)) {
      setError(t('setup.errUsername'));
      return;
    }
    if (email.trim() && !email.includes('@')) {
      setError(t('setup.errEmail'));
      return;
    }
    if (password.length < minLen) {
      setError(t('setup.errPasswordLength', { min: minLen }));
      return;
    }
    if (password !== confirmPassword) {
      setError(t('setup.errPasswordMismatch'));
      return;
    }

    setSubmitting(true);
    try {
      const hasImport = Boolean(wgConfText.trim());
      await onComplete({
        username: cleanUser,
        displayName: displayName.trim() || undefined,
        email: email.trim() || undefined,
        password,
        endpoint: endpoint.trim() || undefined,
        listenPort: Number(listenPort) || 51820,
        ...(hasImport
          ? {
              wgConf: wgConfText,
              wgFilename: wgFilename || undefined,
              wanInterface: wanInterface.trim() || undefined,
              interfaceName: interfaceName.trim() || undefined,
            }
          : {}),
      });
    } catch (err) {
      setError(err instanceof Error ? err.message : t('setup.errFailed'));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-slate-950 flex items-center justify-center p-6 relative">
      <div className="fixed top-4 right-4 z-10 flex items-center gap-2">
        <ThemeSwitcher compact />
        <LanguageSwitcher compact />
      </div>

      <div className="w-full max-w-[640px] space-y-6 my-6">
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
            {t('setup.title')}
          </h1>
          <p className="text-sm text-slate-500 dark:text-slate-400 mt-1">
            {t('setup.subtitle')}
          </p>
        </div>

        <form onSubmit={handleSubmit} className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5">
          <div className="flex items-start gap-2.5 bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-800/70 rounded-lg p-3 text-xs text-emerald-900 dark:text-emerald-200 leading-relaxed">
            <ShieldCheck className="w-4 h-4 text-emerald-700 dark:text-emerald-400 shrink-0 mt-0.5" />
            <span>{t('setup.infoBanner')}</span>
          </div>

          <div className="flex items-start gap-2.5 bg-slate-50 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-800 rounded-lg p-3 text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
            <Database className="w-4 h-4 text-slate-500 dark:text-slate-400 shrink-0 mt-0.5" />
            <span>{t('setup.sqliteNote')}</span>
          </div>

          {error && (
            <div className="bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900/70 rounded-lg p-3 text-xs text-red-800 dark:text-red-200 leading-relaxed">
              {error}
            </div>
          )}

          {/* Step 1: Administrator Account */}
          <div className="space-y-3.5">
            <div className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
              {t('setup.step1')}
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label htmlFor="setup-username" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  {t('setup.usernameLabel')}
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
                  placeholder={t('setup.usernamePlaceholder')}
                  className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                />
              </div>
              <div>
                <label htmlFor="setup-display-name" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  {t('setup.displayNameLabel')}
                </label>
                <input
                  id="setup-display-name"
                  type="text"
                  maxLength={100}
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                  placeholder={t('setup.displayNamePlaceholder')}
                  className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                />
              </div>
            </div>

            <div>
              <label htmlFor="setup-email" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                {t('setup.emailLabel')}
              </label>
              <input
                id="setup-email"
                type="email"
                autoComplete="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder={t('setup.emailPlaceholder')}
                className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
              />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label htmlFor="setup-password" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  {t('setup.passwordLabel', { min: minLen })}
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
                    className="w-full pl-3 pr-10 py-2 text-sm bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((v) => !v)}
                    aria-label={showPassword ? t('setup.hidePassword') : t('setup.showPassword')}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 dark:text-slate-500 hover:text-slate-700 dark:hover:text-slate-200 cursor-pointer"
                  >
                    {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                  </button>
                </div>
              </div>

              <div>
                <div className="flex items-center justify-between mb-1">
                  <label htmlFor="setup-password-confirm" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    {t('setup.confirmPasswordLabel')}
                  </label>
                  {confirmPassword.length > 0 && (
                    <span
                      className={`inline-flex items-center gap-1 text-[11px] font-medium ${
                        passwordsMatch ? 'text-emerald-700 dark:text-emerald-400' : 'text-red-600 dark:text-red-400'
                      }`}
                    >
                      {passwordsMatch && <CheckCircle2 className="w-3 h-3" />}
                      {passwordsMatch ? t('setup.passwordsMatch') : t('setup.passwordsMismatch')}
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
                  className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                />
              </div>
            </div>
          </div>

          {/* Step 2: WireGuard Server Basics */}
          <div className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-3">
            <div className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
              {t('setup.step2')}
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div className="sm:col-span-2">
                <label htmlFor="setup-endpoint" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  {t('setup.endpointLabel')}
                </label>
                <input
                  id="setup-endpoint"
                  type="text"
                  maxLength={253}
                  value={endpoint}
                  onChange={(e) => setEndpoint(e.target.value)}
                  placeholder={t('setup.endpointPlaceholder')}
                  className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                />
              </div>
              <div>
                <label htmlFor="setup-port" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  {t('setup.portLabel')}
                </label>
                <input
                  id="setup-port"
                  type="number"
                  min={1}
                  max={65535}
                  value={listenPort}
                  onChange={(e) => setListenPort(Number(e.target.value))}
                  className="w-full px-3 py-2 text-sm font-mono tabular-nums bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                />
              </div>
            </div>
          </div>

          {/* Step 3: Optional Existing wg.conf Import */}
          <div className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-3">
            <div className="flex items-center justify-between gap-3">
              <div>
                <div className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                  {t('setup.step3')}
                </div>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">{t('setup.importSubtitle')}</p>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <input
                  ref={fileInputRef}
                  type="file"
                  accept=".conf,.txt,text/plain"
                  onChange={handleFileUpload}
                  className="hidden"
                />
                <button
                  type="button"
                  onClick={() => fileInputRef.current?.click()}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-slate-800 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 border border-slate-200 dark:border-slate-700 rounded-lg cursor-pointer whitespace-nowrap"
                >
                  <FileUp className="w-3.5 h-3.5" />
                  <span>{t('setup.uploadWgConf')}</span>
                </button>
                {!importOpen && !wgConfText && (
                  <button
                    type="button"
                    onClick={() => setImportOpen(true)}
                    className="text-xs font-medium text-emerald-700 dark:text-emerald-400 hover:text-emerald-800 dark:hover:text-emerald-300 cursor-pointer whitespace-nowrap"
                  >
                    {t('setup.pasteInstead')}
                  </button>
                )}
              </div>
            </div>

            {(importOpen || wgConfText) && (
              <div className="bg-slate-50 dark:bg-slate-800/50 border border-slate-200 dark:border-slate-800 rounded-xl p-4 space-y-3.5">
                <div className="flex items-center justify-between gap-2">
                  <label htmlFor="setup-wgconf" className="text-xs font-medium text-slate-700 dark:text-slate-300">
                    {wgFilename
                      ? t('setup.loadedFileLabel', { filename: wgFilename })
                      : t('setup.pasteLabel')}
                  </label>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      disabled={importParsing || !wgConfText.trim()}
                      onClick={() =>
                        void runPreviewParse({
                          conf: wgConfText,
                          filename: wgFilename || undefined,
                          wan: wanInterface,
                          iface: interfaceName,
                          syncPort: !importPreview,
                        })
                      }
                      className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-semibold text-white dark:text-slate-900 bg-slate-900 dark:bg-slate-100 hover:bg-slate-800 dark:hover:bg-white disabled:opacity-50 rounded-md cursor-pointer"
                    >
                      <RefreshCw className={`w-3 h-3 ${importParsing ? 'animate-spin' : ''}`} />
                      <span>{t('setup.parsePreviewBtn')}</span>
                    </button>
                    <button
                      type="button"
                      onClick={handleClearImport}
                      className="inline-flex items-center gap-1 px-2 py-1 text-xs font-medium text-slate-600 dark:text-slate-400 hover:text-red-700 dark:hover:text-red-400 cursor-pointer"
                      title={t('setup.clearImport')}
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                      <span>{t('setup.clearImport')}</span>
                    </button>
                  </div>
                </div>

                <textarea
                  id="setup-wgconf"
                  rows={5}
                  value={wgConfText}
                  onChange={(e) => {
                    setWgConfText(e.target.value);
                    if (importPreview) setImportPreview(null);
                  }}
                  placeholder={t('setup.wgConfPlaceholder')}
                  className="w-full px-3 py-2 text-xs font-mono bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                />

                {importError && (
                  <div className="bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900/70 rounded-lg px-3 py-2 text-xs text-red-800 dark:text-red-200">
                    {importError}
                  </div>
                )}

                {importPreview && (
                  <div className="space-y-3 pt-1">
                    {/* Server parameters summary */}
                    <div className="bg-white dark:bg-slate-900 border border-emerald-200 dark:border-emerald-800/70 rounded-lg p-3.5 space-y-3">
                      <div className="flex items-center justify-between gap-2">
                        <div className="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-900 dark:text-emerald-200">
                          <CheckCircle2 className="w-4 h-4 text-emerald-700 dark:text-emerald-400" />
                          <span>
                            {t('setup.previewReady', { count: importPreview.peers.length })}
                          </span>
                        </div>
                        <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
                          PubKey: {importPreview.serverPublicKey.slice(0, 12)}…
                        </span>
                      </div>

                      <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs">
                        <div className="bg-slate-50 dark:bg-slate-800/60 rounded-md px-2.5 py-1.5">
                          <div className="text-[10px] uppercase text-slate-500 dark:text-slate-400">IPv4</div>
                          <div className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                            {importPreview.ipv4Cidr}
                          </div>
                        </div>
                        <div className="bg-slate-50 dark:bg-slate-800/60 rounded-md px-2.5 py-1.5">
                          <div className="text-[10px] uppercase text-slate-500 dark:text-slate-400">IPv6</div>
                          <div className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                            {importPreview.ipv6Enabled ? importPreview.ipv6Cidr : t('setup.disabled')}
                          </div>
                        </div>
                        <div className="bg-slate-50 dark:bg-slate-800/60 rounded-md px-2.5 py-1.5">
                          <div className="text-[10px] uppercase text-slate-500 dark:text-slate-400">Port / MTU</div>
                          <div className="font-mono font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
                            {importPreview.listenPort} / {importPreview.mtu}
                          </div>
                        </div>
                        <div className="bg-slate-50 dark:bg-slate-800/60 rounded-md px-2.5 py-1.5">
                          <div className="text-[10px] uppercase text-slate-500 dark:text-slate-400">Peers</div>
                          <div className="font-mono font-semibold text-emerald-800 dark:text-emerald-400 tabular-nums">
                            {importPreview.peers.length}
                          </div>
                        </div>
                      </div>

                      {/* Editable Interface & WAN interface for clean NAT regeneration */}
                      <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 items-end pt-1">
                        <div>
                          <label
                            htmlFor="setup-wg-iface"
                            className="block text-[11px] font-medium text-slate-700 dark:text-slate-300 mb-1"
                          >
                            {t('setup.wgInterfaceLabel')}
                          </label>
                          <input
                            id="setup-wg-iface"
                            type="text"
                            maxLength={15}
                            value={interfaceName}
                            onChange={(e) => setInterfaceName(e.target.value)}
                            className="w-full px-2.5 py-1.5 text-xs font-mono bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-md focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                          />
                        </div>
                        <div>
                          <label
                            htmlFor="setup-wan-iface"
                            className="block text-[11px] font-medium text-slate-700 dark:text-slate-300 mb-1"
                          >
                            {t('setup.wanInterfaceLabel')}
                          </label>
                          <input
                            id="setup-wan-iface"
                            type="text"
                            maxLength={15}
                            value={wanInterface}
                            onChange={(e) => setWanInterface(e.target.value)}
                            placeholder="eth0"
                            className="w-full px-2.5 py-1.5 text-xs font-mono bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 border border-slate-300 dark:border-slate-700 rounded-md focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
                          />
                        </div>
                        <button
                          type="button"
                          disabled={importParsing}
                          onClick={() =>
                            void runPreviewParse({
                              conf: wgConfText,
                              filename: wgFilename || undefined,
                              wan: wanInterface,
                              iface: interfaceName,
                              syncPort: false,
                            })
                          }
                          className="px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 border border-slate-200 dark:border-slate-700 rounded-md cursor-pointer whitespace-nowrap"
                        >
                          {t('setup.updateNatBtn')}
                        </button>
                      </div>

                      {/* Safe PostUp / PostDown NAT replacement summary */}
                      <div className="bg-amber-50 dark:bg-amber-950/40 border border-amber-200 dark:border-amber-800/70 rounded-lg p-3 space-y-2 text-xs">
                        <div className="flex items-start gap-2 text-amber-950 dark:text-amber-200 font-semibold">
                          <AlertTriangle className="w-3.5 h-3.5 text-amber-700 dark:text-amber-400 shrink-0 mt-0.5" />
                          <span>{t('setup.natRewriteTitle')}</span>
                        </div>
                        <p className="text-[11px] text-amber-900 dark:text-amber-300 leading-relaxed">
                          {t('setup.natRewriteDesc', { wan: importPreview.wanInterface })}
                        </p>
                        {importPreview.originalPostUp.length > 0 && (
                          <div className="space-y-1">
                            <div className="text-[10px] font-semibold uppercase text-amber-800 dark:text-amber-300">
                              {t('setup.oldHooksLabel')}
                            </div>
                            <pre className="text-[10px] font-mono bg-white/80 dark:bg-slate-950/80 border border-amber-200 dark:border-amber-800/70 rounded p-2 overflow-x-auto text-slate-600 dark:text-slate-400 line-through">
                              {[
                                ...importPreview.originalPostUp.map((l) => `PostUp = ${l}`),
                                ...importPreview.originalPostDown.map((l) => `PostDown = ${l}`),
                              ].join('\n')}
                            </pre>
                          </div>
                        )}
                        <div className="space-y-1">
                          <div className="text-[10px] font-semibold uppercase text-emerald-800 dark:text-emerald-400">
                            {t('setup.newHooksLabel')}
                          </div>
                          <pre className="text-[10px] font-mono bg-slate-900 dark:bg-slate-950 dark:border dark:border-slate-800 text-emerald-200 rounded p-2 overflow-x-auto">
                            {`PostUp = ${importPreview.generatedPostUp}\nPostDown = ${importPreview.generatedPostDown}`}
                          </pre>
                        </div>
                      </div>

                      {/* Imported Peers Preview */}
                      {importPreview.peers.length > 0 && (
                        <div className="space-y-1.5">
                          <div className="text-[11px] font-semibold text-slate-700 dark:text-slate-300">
                            {t('setup.peersPreviewTitle', { count: importPreview.peers.length })}
                          </div>
                          <div className="max-h-36 overflow-y-auto border border-slate-200 dark:border-slate-800 rounded-lg divide-y divide-slate-100 dark:divide-slate-800">
                            {importPreview.peers.map((peer, idx) => (
                              <div
                                key={`${peer.publicKeyPreview}-${idx}`}
                                className="px-3 py-2 flex items-center justify-between gap-3 text-xs"
                              >
                                <div className="min-w-0">
                                  <div className="font-medium text-slate-900 dark:text-slate-100 truncate">
                                    {peer.name}
                                  </div>
                                  <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400 truncate">
                                    {peer.ipv4Address}
                                    {peer.ipv6Address ? ` · ${peer.ipv6Address}` : ''}
                                    {peer.ipv4RoutedSubnets ? ` · Net: ${peer.ipv4RoutedSubnets}` : ''}
                                    {peer.ipv6RoutedSubnets ? ` · IPv6-Net: ${peer.ipv6RoutedSubnets}` : ''}
                                  </div>
                                </div>
                                {peer.hasPresharedKey && (
                                  <span className="text-[10px] font-semibold px-1.5 py-0.5 rounded bg-emerald-50 dark:bg-emerald-950/50 text-emerald-800 dark:text-emerald-300 border border-emerald-200 dark:border-emerald-800/70 shrink-0">
                                    PSK
                                  </span>
                                )}
                              </div>
                            ))}
                          </div>
                          <p className="text-[11px] text-slate-500 dark:text-slate-400">{t('setup.peersAssignHint')}</p>
                        </div>
                      )}

                      {importPreview.warnings.length > 0 && (
                        <ul className="text-[11px] text-slate-600 dark:text-slate-400 list-disc pl-4 space-y-0.5">
                          {importPreview.warnings.map((w, idx) => (
                            <li key={idx}>{w}</li>
                          ))}
                        </ul>
                      )}
                    </div>
                  </div>
                )}
              </div>
            )}
          </div>

          <button
            type="submit"
            disabled={submitting || importParsing}
            className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-semibold text-white bg-emerald-700 dark:bg-emerald-600 rounded-lg hover:bg-emerald-800 dark:hover:bg-emerald-500 disabled:opacity-50 transition-colors cursor-pointer whitespace-nowrap"
          >
            <span>
              {submitting
                ? t('setup.submitting')
                : importPreview
                  ? t('setup.submitWithImport', { count: importPreview.peers.length })
                  : t('setup.submit')}
            </span>
            <ArrowRight className="w-4 h-4 shrink-0" />
          </button>
        </form>
      </div>
    </div>
  );
};
