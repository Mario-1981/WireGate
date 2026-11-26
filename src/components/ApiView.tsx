import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Check,
  Code2,
  Copy,
  Eye,
  EyeOff,
  KeyRound,
  Play,
  Plus,
  RefreshCw,
  Terminal,
  Trash2,
} from 'lucide-react';
import {
  createApiToken,
  deleteApiToken,
  fetchApiTokens,
} from '../lib/api';
import { useI18n } from '../lib/i18n';
import {
  hasPermission,
  type ApiToken,
  type UserProfile,
} from '../types/wireguard';

interface ApiViewProps {
  currentUser: UserProfile;
  canManageAllTokens: boolean;
}

type TesterEndpoint = '/api/v1/me' | '/api/v1/status' | '/api/v1/clients';

export function ApiView({
  currentUser,
  canManageAllTokens,
}: ApiViewProps) {
  const { t, formatDate } = useI18n();

  const isAdmin = currentUser.groupId === 'admin' || currentUser.role === 'admin';
  const [scope, setScope] = useState<'mine' | 'all'>('mine');
  const [tokens, setTokens] = useState<ApiToken[]>([]);
  const [canUseApi, setCanUseApi] = useState<boolean>(
    hasPermission(currentUser, 'api.use')
  );
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [tokenName, setTokenName] = useState('');
  const [expiresInDays, setExpiresInDays] = useState<string>('90');
  const [creating, setCreating] = useState(false);
  const [newlyCreatedToken, setNewlyCreatedToken] = useState<{
    name: string;
    rawToken: string;
  } | null>(null);
  const [confirmRevokeId, setConfirmRevokeId] = useState<string | null>(null);
  const [revokingId, setRevokingId] = useState<string | null>(null);

  const [copiedId, setCopiedId] = useState<string | null>(null);

  // Live API Tester state (kept in memory only)
  const [testToken, setTestToken] = useState('');
  const [showTestToken, setShowTestToken] = useState(false);
  const [testLoading, setTestLoading] = useState(false);
  const [testResult, setTestResult] = useState<{
    endpoint: string;
    status: number;
    ok: boolean;
    body: string;
  } | null>(null);

  const baseUrl = useMemo(() => `${window.location.origin}/api/v1`, []);

  const loadTokens = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetchApiTokens(canManageAllTokens ? scope : 'mine');
      setTokens(res.tokens);
      setCanUseApi(res.canUseApi);
    } catch (err) {
      setError(err instanceof Error ? err.message : t('errors.unexpected'));
    } finally {
      setLoading(false);
    }
  }, [canManageAllTokens, scope, t]);

  useEffect(() => {
    void loadTokens();
  }, [loadTokens]);

  useEffect(() => {
    setCanUseApi(hasPermission(currentUser, 'api.use'));
  }, [currentUser]);

  const handleCopy = async (id: string, value: string) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopiedId(id);
      window.setTimeout(() => {
        setCopiedId((prev) => (prev === id ? null : prev));
      }, 2000);
    } catch {
      // Clipboard API unavailable
    }
  };

  const handleCreateToken = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = tokenName.trim();
    if (trimmed.length < 2) {
      setError(t('api.errNameShort'));
      return;
    }
    setCreating(true);
    setError(null);
    try {
      const days = expiresInDays === 'never' ? null : Number(expiresInDays);
      const res = await createApiToken({
        name: trimmed,
        expiresInDays: days,
      });
      setNewlyCreatedToken({ name: res.token.name, rawToken: res.rawToken });
      setTestToken(res.rawToken);
      setTokenName('');
      await loadTokens();
    } catch (err) {
      setError(err instanceof Error ? err.message : t('errors.unexpected'));
    } finally {
      setCreating(false);
    }
  };

  const handleRevokeToken = async (id: string) => {
    setRevokingId(id);
    setError(null);
    try {
      await deleteApiToken(id);
      setConfirmRevokeId(null);
      await loadTokens();
    } catch (err) {
      setError(err instanceof Error ? err.message : t('errors.unexpected'));
    } finally {
      setRevokingId(null);
    }
  };

  const handleRunTest = async (endpoint: TesterEndpoint) => {
    const trimmedKey = testToken.trim();
    if (!trimmedKey) {
      setError(t('api.testerMissingKey'));
      return;
    }
    setTestLoading(true);
    setError(null);
    try {
      const res = await fetch(endpoint, {
        method: 'GET',
        headers: {
          Authorization: `Bearer ${trimmedKey}`,
          Accept: 'application/json',
        },
      });
      const rawText = await res.text();
      let formatted = rawText;
      try {
        formatted = JSON.stringify(JSON.parse(rawText), null, 2);
      } catch {
        // Keep raw text
      }
      setTestResult({
        endpoint,
        status: res.status,
        ok: res.ok,
        body: formatted,
      });
      // Refresh lastUsedAt silently
      void loadTokens();
    } catch (err) {
      setTestResult({
        endpoint,
        status: 0,
        ok: false,
        body: err instanceof Error ? err.message : t('errors.unexpected'),
      });
    } finally {
      setTestLoading(false);
    }
  };

  const effectiveRights = useMemo(() => {
    const rights: Array<{ key: string; allowed: boolean }> = [
      {
        key: t('api.rightStatusFull'),
        allowed: isAdmin || hasPermission(currentUser, 'status.view'),
      },
      {
        key: t('api.rightClientsOwn'),
        allowed:
          hasPermission(currentUser, 'clients.manage_own') ||
          hasPermission(currentUser, 'clients.manage_all'),
      },
      {
        key: t('api.rightClientsAll'),
        allowed: hasPermission(currentUser, 'clients.manage_all'),
      },
      {
        key: t('api.rightSubnets'),
        allowed:
          hasPermission(currentUser, 'clients.manage_all') ||
          hasPermission(currentUser, 'subnets.request_own'),
      },
    ];
    return rights;
  }, [currentUser, isAdmin, t]);

  const curlExamples = useMemo(() => {
    const tokenPlaceholder = newlyCreatedToken?.rawToken || 'wgk_YOUR_API_KEY';
    return [
      {
        id: 'me',
        method: 'GET',
        path: '/api/v1/me',
        scopeLabel: t('api.scopeAnyToken'),
        description: t('api.docMe'),
        curl: `curl -sS -H "Authorization: Bearer ${tokenPlaceholder}" "${baseUrl}/me"`,
      },
      {
        id: 'status',
        method: 'GET',
        path: '/api/v1/status',
        scopeLabel: t('api.scopeStatus'),
        description: t('api.docStatus'),
        curl: `curl -sS -H "Authorization: Bearer ${tokenPlaceholder}" "${baseUrl}/status"`,
      },
      {
        id: 'list',
        method: 'GET',
        path: '/api/v1/clients',
        scopeLabel: t('api.scopeClientsRead'),
        description: t('api.docListClients'),
        curl: `curl -sS -H "Authorization: Bearer ${tokenPlaceholder}" "${baseUrl}/clients"`,
      },
      {
        id: 'get',
        method: 'GET',
        path: '/api/v1/clients/:id',
        scopeLabel: t('api.scopeClientsRead'),
        description: t('api.docGetClient'),
        curl: `curl -sS -H "Authorization: Bearer ${tokenPlaceholder}" "${baseUrl}/clients/wg_CLIENT_ID"`,
      },
      {
        id: 'config',
        method: 'GET',
        path: '/api/v1/clients/:id/config',
        scopeLabel: t('api.scopeClientsRead'),
        description: t('api.docClientConfig'),
        curl: `curl -sS -H "Authorization: Bearer ${tokenPlaceholder}" "${baseUrl}/clients/wg_CLIENT_ID/config"`,
      },
      {
        id: 'create',
        method: 'POST',
        path: '/api/v1/clients',
        scopeLabel: t('api.scopeClientsWrite'),
        description: t('api.docCreateClient'),
        curl: `curl -sS -X POST \\\n  -H "Authorization: Bearer ${tokenPlaceholder}" \\\n  -H "Content-Type: application/json" \\\n  -d '{"name":"Laptop-API","usePresharedKey":true,"notes":"Erstellt per API"}' \\\n  "${baseUrl}/clients"`,
      },
      {
        id: 'update',
        method: 'PATCH',
        path: '/api/v1/clients/:id',
        scopeLabel: t('api.scopeClientsWrite'),
        description: t('api.docUpdateClient'),
        curl: `curl -sS -X PATCH \\\n  -H "Authorization: Bearer ${tokenPlaceholder}" \\\n  -H "Content-Type: application/json" \\\n  -d '{"enabled":false,"notes":"Temporär pausiert"}' \\\n  "${baseUrl}/clients/wg_CLIENT_ID"`,
      },
      {
        id: 'delete',
        method: 'DELETE',
        path: '/api/v1/clients/:id',
        scopeLabel: t('api.scopeClientsWrite'),
        description: t('api.docDeleteClient'),
        curl: `curl -sS -X DELETE -H "Authorization: Bearer ${tokenPlaceholder}" "${baseUrl}/clients/wg_CLIENT_ID"`,
      },
    ];
  }, [baseUrl, newlyCreatedToken?.rawToken, t]);

  const methodColor = (method: string) => {
    switch (method) {
      case 'GET':
        return 'bg-sky-50 dark:bg-sky-950/40 text-sky-800 dark:text-sky-300 border-sky-200 dark:border-sky-800/70';
      case 'POST':
        return 'bg-emerald-50 dark:bg-emerald-950/40 text-emerald-800 dark:text-emerald-300 border-emerald-200 dark:border-emerald-800/70';
      case 'PATCH':
        return 'bg-amber-50 dark:bg-amber-950/40 text-amber-800 dark:text-amber-300 border-amber-200 dark:border-amber-800/70';
      case 'DELETE':
        return 'bg-rose-50 dark:bg-rose-950/40 text-rose-800 dark:text-rose-300 border-rose-200 dark:border-rose-900/70';
      default:
        return 'bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300 border-slate-200 dark:border-slate-700';
    }
  };

  return (
    <div className="space-y-6">
      {error && (
        <div className="bg-rose-50 dark:bg-rose-950/40 border border-rose-200 dark:border-rose-900/70 rounded-xl px-4 py-3 text-sm text-rose-800 dark:text-rose-200 flex items-center justify-between gap-3">
          <span>{error}</span>
          <button
            type="button"
            onClick={() => setError(null)}
            className="text-xs font-medium text-rose-700 dark:text-rose-300 hover:text-rose-900 dark:hover:text-rose-100 cursor-pointer"
          >
            ×
          </button>
        </div>
      )}

      {/* Overview & Effective Rights Card */}
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div className="space-y-1">
            <div className="flex items-center gap-2">
              <Code2 className="w-4 h-4 text-slate-700 dark:text-slate-300" />
              <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                {t('api.overviewTitle')}
              </h2>
            </div>
            <p className="text-sm text-slate-600 dark:text-slate-400">{t('api.overviewDesc')}</p>
          </div>

          <div className="flex items-center gap-2 bg-slate-50 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-800 rounded-lg px-3 py-2 shrink-0">
            <span className="text-[11px] font-medium uppercase tracking-wide text-slate-500 dark:text-slate-400">
              {t('api.baseUrlLabel')}
            </span>
            <code className="text-xs font-mono text-slate-900 dark:text-slate-100">{baseUrl}</code>
            <button
              type="button"
              onClick={() => handleCopy('base-url', baseUrl)}
              className="p-1 text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 rounded cursor-pointer"
              title={t('api.copy')}
            >
              {copiedId === 'base-url' ? (
                <Check className="w-3.5 h-3.5 text-emerald-700 dark:text-emerald-400" />
              ) : (
                <Copy className="w-3.5 h-3.5" />
              )}
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 pt-1">
          {effectiveRights.map((item) => (
            <div
              key={item.key}
              className="border border-slate-200 dark:border-slate-800 rounded-lg px-3.5 py-2.5 flex items-center justify-between gap-2 bg-slate-50/50 dark:bg-slate-800/40"
            >
              <span className="text-xs font-medium text-slate-700 dark:text-slate-300">{item.key}</span>
              <span
                className={`text-[11px] font-semibold px-2 py-0.5 rounded border ${
                  item.allowed
                    ? 'bg-emerald-50 dark:bg-emerald-950/40 text-emerald-800 dark:text-emerald-300 border-emerald-200 dark:border-emerald-800/70'
                    : 'bg-slate-100 dark:bg-slate-800 text-slate-500 dark:text-slate-400 border-slate-200 dark:border-slate-700'
                }`}
              >
                {item.allowed ? t('api.allowed') : t('api.denied')}
              </span>
            </div>
          ))}
        </div>

        <p className="text-xs text-slate-500 dark:text-slate-400">
          {t('api.groupScopeHint', {
            group: currentUser.groupName || currentUser.role,
            limit:
              currentUser.maxConnections === null ||
              hasPermission(currentUser, 'clients.manage_all')
                ? t('api.unlimited')
                : String(currentUser.maxConnections),
          })}
        </p>
      </section>

      {/* Personal API Tokens Management */}
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="space-y-0.5">
            <div className="flex items-center gap-2">
              <KeyRound className="w-4 h-4 text-slate-700 dark:text-slate-300" />
              <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                {t('api.tokensTitle')}
              </h2>
            </div>
            <p className="text-xs text-slate-500 dark:text-slate-400">{t('api.tokensSubtitle')}</p>
          </div>

          <div className="flex items-center gap-2">
            {canManageAllTokens && (
              <div className="inline-flex rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-800 p-0.5">
                <button
                  type="button"
                  onClick={() => setScope('mine')}
                  className={`px-3 py-1 text-xs font-medium rounded-md cursor-pointer transition-colors ${
                    scope === 'mine'
                      ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                  }`}
                >
                  {t('api.scopeMine')}
                </button>
                <button
                  type="button"
                  onClick={() => setScope('all')}
                  className={`px-3 py-1 text-xs font-medium rounded-md cursor-pointer transition-colors ${
                    scope === 'all'
                      ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                  }`}
                >
                  {t('api.scopeAll')}
                </button>
              </div>
            )}
            <button
              type="button"
              onClick={() => void loadTokens()}
              className="p-2 text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-slate-100 border border-slate-200 dark:border-slate-700 rounded-lg hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
              title={t('api.refresh')}
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
            </button>
          </div>
        </div>

        {/* One-time reveal banner */}
        {newlyCreatedToken && (
          <div className="bg-amber-50 dark:bg-amber-950/40 border border-amber-300 dark:border-amber-800/70 rounded-xl p-4 space-y-3">
            <div className="flex items-start justify-between gap-3">
              <div className="flex items-start gap-2.5">
                <AlertTriangle className="w-4 h-4 text-amber-700 dark:text-amber-400 mt-0.5 shrink-0" />
                <div className="space-y-1">
                  <div className="text-sm font-semibold text-amber-950 dark:text-amber-200">
                    {t('api.newTokenTitle', { name: newlyCreatedToken.name })}
                  </div>
                  <p className="text-xs text-amber-900 dark:text-amber-300">{t('api.newTokenWarning')}</p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setNewlyCreatedToken(null)}
                className="text-xs font-medium text-amber-900 dark:text-amber-300 hover:underline cursor-pointer shrink-0"
              >
                {t('api.dismiss')}
              </button>
            </div>
            <div className="flex items-center gap-2 bg-white dark:bg-slate-950 border border-amber-200 dark:border-amber-800/70 rounded-lg px-3 py-2">
              <code className="text-xs font-mono text-slate-900 dark:text-slate-100 break-all flex-1 select-all">
                {newlyCreatedToken.rawToken}
              </code>
              <button
                type="button"
                onClick={() => handleCopy('new-token', newlyCreatedToken.rawToken)}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-white dark:text-slate-900 bg-slate-900 dark:bg-slate-100 rounded-md hover:bg-slate-800 dark:hover:bg-white cursor-pointer shrink-0"
              >
                {copiedId === 'new-token' ? (
                  <>
                    <Check className="w-3.5 h-3.5" />
                    <span>{t('api.copied')}</span>
                  </>
                ) : (
                  <>
                    <Copy className="w-3.5 h-3.5" />
                    <span>{t('api.copy')}</span>
                  </>
                )}
              </button>
            </div>
          </div>
        )}

        {/* Create Token Form */}
        {canUseApi ? (
          <form
            onSubmit={handleCreateToken}
            className="grid grid-cols-1 sm:grid-cols-[1fr_180px_auto] gap-3 items-end bg-slate-50 dark:bg-slate-800/50 border border-slate-200 dark:border-slate-800 rounded-xl p-4"
          >
            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                {t('api.tokenNameLabel')}
              </label>
              <input
                type="text"
                value={tokenName}
                onChange={(e) => setTokenName(e.target.value)}
                placeholder={t('api.tokenNamePlaceholder')}
                maxLength={80}
                className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:ring-2 focus:ring-emerald-600"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                {t('api.tokenExpiryLabel')}
              </label>
              <select
                value={expiresInDays}
                onChange={(e) => setExpiresInDays(e.target.value)}
                className="w-full px-3 py-2 text-sm bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:ring-2 focus:ring-emerald-600"
              >
                <option value="30">{t('api.expiry30')}</option>
                <option value="90">{t('api.expiry90')}</option>
                <option value="365">{t('api.expiry365')}</option>
                <option value="never">{t('api.expiryNever')}</option>
              </select>
            </div>

            <button
              type="submit"
              disabled={creating}
              className="inline-flex items-center justify-center gap-2 px-4 py-2 text-sm font-semibold text-white bg-emerald-700 dark:bg-emerald-600 rounded-lg hover:bg-emerald-800 dark:hover:bg-emerald-500 disabled:opacity-50 cursor-pointer whitespace-nowrap"
            >
              <Plus className="w-4 h-4" />
              <span>{creating ? t('api.creating') : t('api.createTokenBtn')}</span>
            </button>
          </form>
        ) : (
          <div className="bg-slate-50 dark:bg-slate-800/50 border border-slate-200 dark:border-slate-800 rounded-lg px-4 py-3 text-sm text-slate-600 dark:text-slate-400">
            {t('api.apiDisabledForUserNotice')}
          </div>
        )}

        {/* Active Tokens Table */}
        <div className="overflow-x-auto border border-slate-200 dark:border-slate-800 rounded-xl">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-slate-50 dark:bg-slate-800/50 border-b border-slate-200 dark:border-slate-800 text-[11px] font-semibold uppercase tracking-wide text-slate-500 dark:text-slate-400">
                <th className="px-4 py-3">{t('api.colName')}</th>
                <th className="px-4 py-3">{t('api.colPrefix')}</th>
                {scope === 'all' && canManageAllTokens && (
                  <th className="px-4 py-3">{t('api.colOwner')}</th>
                )}
                <th className="px-4 py-3">{t('api.colCreated')}</th>
                <th className="px-4 py-3">{t('api.colLastUsed')}</th>
                <th className="px-4 py-3">{t('api.colExpires')}</th>
                <th className="px-4 py-3 text-right">{t('api.colActions')}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800 text-sm">
              {loading && tokens.length === 0 ? (
                <tr>
                  <td
                    colSpan={scope === 'all' && canManageAllTokens ? 7 : 6}
                    className="px-4 py-8 text-center text-slate-500 dark:text-slate-400 text-xs"
                  >
                    {t('api.loadingTokens')}
                  </td>
                </tr>
              ) : tokens.length === 0 ? (
                <tr>
                  <td
                    colSpan={scope === 'all' && canManageAllTokens ? 7 : 6}
                    className="px-4 py-8 text-center text-slate-500 dark:text-slate-400 text-xs"
                  >
                    {t('api.noTokens')}
                  </td>
                </tr>
              ) : (
                tokens.map((tok) => {
                  const isExpired =
                    Boolean(tok.expiresAt) &&
                    new Date(tok.expiresAt as string).getTime() <= Date.now();
                  return (
                    <tr key={tok.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/50">
                      <td className="px-4 py-3 font-medium text-slate-900 dark:text-slate-100">{tok.name}</td>
                      <td className="px-4 py-3 font-mono text-xs text-slate-700 dark:text-slate-300">
                        {tok.tokenPrefix}••••••••
                      </td>
                      {scope === 'all' && canManageAllTokens && (
                        <td className="px-4 py-3">
                          <div className="text-xs font-medium text-slate-900 dark:text-slate-100">
                            {tok.userDisplayName}
                          </div>
                          <div className="text-[11px] text-slate-500 dark:text-slate-400">
                            {tok.userEmail} · {tok.userGroupName}
                          </div>
                        </td>
                      )}
                      <td className="px-4 py-3 text-xs text-slate-600 dark:text-slate-400 tabular-nums whitespace-nowrap">
                        {formatDate(tok.createdAt)}
                      </td>
                      <td className="px-4 py-3 text-xs text-slate-600 dark:text-slate-400 tabular-nums whitespace-nowrap">
                        {tok.lastUsedAt ? formatDate(tok.lastUsedAt) : t('api.neverUsed')}
                      </td>
                      <td className="px-4 py-3 text-xs tabular-nums whitespace-nowrap">
                        {!tok.expiresAt ? (
                          <span className="text-slate-500 dark:text-slate-400">{t('api.expiryNever')}</span>
                        ) : isExpired ? (
                          <span className="text-rose-700 dark:text-rose-400 font-medium">{t('api.expired')}</span>
                        ) : (
                          <span className="text-slate-700 dark:text-slate-300">{formatDate(tok.expiresAt)}</span>
                        )}
                      </td>
                      <td className="px-4 py-3 text-right whitespace-nowrap">
                        {confirmRevokeId === tok.id ? (
                          <div className="inline-flex items-center gap-1.5">
                            <button
                              type="button"
                              disabled={revokingId === tok.id}
                              onClick={() => void handleRevokeToken(tok.id)}
                              className="px-2.5 py-1 text-xs font-semibold text-white bg-rose-600 rounded-md hover:bg-rose-700 cursor-pointer disabled:opacity-50"
                            >
                              {t('api.confirmRevoke')}
                            </button>
                            <button
                              type="button"
                              onClick={() => setConfirmRevokeId(null)}
                              className="px-2 py-1 text-xs text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer"
                            >
                              {t('api.cancel')}
                            </button>
                          </div>
                        ) : (
                          <button
                            type="button"
                            onClick={() => setConfirmRevokeId(tok.id)}
                            className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-rose-700 dark:text-rose-400 hover:bg-rose-50 dark:hover:bg-rose-950/40 rounded-md cursor-pointer"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                            <span>{t('api.revoke')}</span>
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* Live API Tester */}
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-4">
        <div className="space-y-0.5">
          <div className="flex items-center gap-2">
            <Play className="w-4 h-4 text-emerald-700 dark:text-emerald-400" />
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
              {t('api.testerTitle')}
            </h2>
          </div>
          <p className="text-xs text-slate-500 dark:text-slate-400">{t('api.testerDesc')}</p>
        </div>

        <div className="flex flex-col sm:flex-row gap-3">
          <div className="relative flex-1">
            <input
              type={showTestToken ? 'text' : 'password'}
              value={testToken}
              onChange={(e) => setTestToken(e.target.value)}
              placeholder="wgk_..."
              autoComplete="off"
              className="w-full pl-3 pr-10 py-2 text-xs font-mono bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:ring-2 focus:ring-emerald-600"
            />
            <button
              type="button"
              onClick={() => setShowTestToken((prev) => !prev)}
              className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 dark:text-slate-500 hover:text-slate-700 dark:hover:text-slate-200 cursor-pointer"
              aria-label={showTestToken ? t('api.hideKey') : t('api.showKey')}
            >
              {showTestToken ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={testLoading}
              onClick={() => void handleRunTest('/api/v1/me')}
              className="px-3 py-2 text-xs font-semibold text-slate-800 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 border border-slate-200 dark:border-slate-700 rounded-lg cursor-pointer disabled:opacity-50"
            >
              GET /me
            </button>
            <button
              type="button"
              disabled={testLoading}
              onClick={() => void handleRunTest('/api/v1/status')}
              className="px-3 py-2 text-xs font-semibold text-slate-800 dark:text-slate-200 bg-slate-100 dark:bg-slate-800 hover:bg-slate-200 dark:hover:bg-slate-700 border border-slate-200 dark:border-slate-700 rounded-lg cursor-pointer disabled:opacity-50"
            >
              GET /status
            </button>
            <button
              type="button"
              disabled={testLoading}
              onClick={() => void handleRunTest('/api/v1/clients')}
              className="px-3 py-2 text-xs font-semibold text-white dark:text-slate-900 bg-slate-900 dark:bg-slate-100 hover:bg-slate-800 dark:hover:bg-white rounded-lg cursor-pointer disabled:opacity-50"
            >
              GET /clients
            </button>
          </div>
        </div>

        {testResult && (
          <div className="border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
            <div className="bg-slate-50 dark:bg-slate-800/60 border-b border-slate-200 dark:border-slate-800 px-4 py-2 flex items-center justify-between text-xs">
              <code className="font-mono font-medium text-slate-800 dark:text-slate-200">{testResult.endpoint}</code>
              <span
                className={`px-2 py-0.5 rounded font-mono font-semibold border ${
                  testResult.ok
                    ? 'bg-emerald-50 dark:bg-emerald-950/40 text-emerald-800 dark:text-emerald-300 border-emerald-200 dark:border-emerald-800/70'
                    : 'bg-rose-50 dark:bg-rose-950/40 text-rose-800 dark:text-rose-300 border-rose-200 dark:border-rose-900/70'
                }`}
              >
                HTTP {testResult.status}
              </span>
            </div>
            <pre className="p-4 text-xs font-mono text-slate-800 dark:text-slate-200 bg-slate-950/5 dark:bg-slate-950 overflow-x-auto max-h-80">
              {testResult.body}
            </pre>
          </div>
        )}
      </section>

      {/* REST API Reference */}
      <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <Terminal className="w-4 h-4 text-slate-700 dark:text-slate-300" />
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
              {t('api.docsTitle')}
            </h2>
          </div>
          <p className="text-xs text-slate-600 dark:text-slate-400">{t('api.docsAuthHint')}</p>
        </div>

        <div className="space-y-3">
          {curlExamples.map((ep) => (
            <div
              key={ep.id}
              className="border border-slate-200 dark:border-slate-800 rounded-xl p-4 space-y-2.5 bg-slate-50/40 dark:bg-slate-800/40"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2.5">
                  <span
                    className={`px-2 py-0.5 text-[11px] font-mono font-bold rounded border ${methodColor(
                      ep.method
                    )}`}
                  >
                    {ep.method}
                  </span>
                  <code className="text-xs font-mono font-semibold text-slate-900 dark:text-slate-100">{ep.path}</code>
                </div>
                <span className="text-[11px] text-slate-500 dark:text-slate-400">{ep.scopeLabel}</span>
              </div>

              <p className="text-xs text-slate-600 dark:text-slate-400">{ep.description}</p>

              <div className="relative bg-slate-900 dark:bg-slate-950 dark:border dark:border-slate-800 text-slate-100 rounded-lg px-3.5 py-2.5 pr-12 overflow-x-auto">
                <pre className="text-[11px] font-mono leading-relaxed whitespace-pre">
                  {ep.curl}
                </pre>
                <button
                  type="button"
                  onClick={() => handleCopy(`curl-${ep.id}`, ep.curl)}
                  className="absolute top-2 right-2 p-1.5 text-slate-400 hover:text-white rounded bg-slate-800 cursor-pointer"
                  title={t('api.copy')}
                >
                  {copiedId === `curl-${ep.id}` ? (
                    <Check className="w-3.5 h-3.5 text-emerald-400" />
                  ) : (
                    <Copy className="w-3.5 h-3.5" />
                  )}
                </button>
              </div>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
