import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  ArrowLeftRight,
  CheckCircle2,
  Database,
  HardDrive,
  PlugZap,
  RefreshCw,
  Save,
  Server,
} from 'lucide-react';
import {
  adminMigrateDatabase,
  adminSaveMariaDbConfig,
  adminTestMariaDb,
  type MariaDbConfigInput,
} from '../lib/api';
import { useI18n } from '../lib/i18n';
import type {
  DatabaseEngine,
  DatabaseMigrationResult,
  DatabaseStatusInfo,
  MariaDbTestResult,
} from '../types/wireguard';

interface DatabaseSettingsCardProps {
  databaseStatus: DatabaseStatusInfo | null;
  onDatabaseUpdated: (nextStatus: DatabaseStatusInfo, refreshWorkspace?: boolean) => Promise<void>;
}

function formatFileSize(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB'];
  const exp = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const val = bytes / Math.pow(1024, exp);
  return `${val >= 100 || exp === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[exp]}`;
}

export const DatabaseSettingsCard: React.FC<DatabaseSettingsCardProps> = ({
  databaseStatus,
  onDatabaseUpdated,
}) => {
  const { t, formatDate } = useI18n();

  const [host, setHost] = useState(databaseStatus?.mariadb.host || '');
  const [port, setPort] = useState(databaseStatus?.mariadb.port || 3306);
  const [database, setDatabase] = useState(databaseStatus?.mariadb.database || 'wiregate');
  const [user, setUser] = useState(databaseStatus?.mariadb.user || 'wiregate');
  const [password, setPassword] = useState('');
  const [ssl, setSsl] = useState(Boolean(databaseStatus?.mariadb.ssl));

  const [testing, setTesting] = useState(false);
  const [savingConfig, setSavingConfig] = useState(false);
  const [migrating, setMigrating] = useState(false);

  const [testResult, setTestResult] = useState<MariaDbTestResult | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const [migrationMode, setMigrationMode] = useState<'copy' | 'use-existing'>('copy');
  const [confirmTarget, setConfirmTarget] = useState<DatabaseEngine | null>(null);

  useEffect(() => {
    if (!databaseStatus) return;
    setHost(databaseStatus.mariadb.host || '');
    setPort(databaseStatus.mariadb.port || 3306);
    setDatabase(databaseStatus.mariadb.database || 'wiregate');
    setUser(databaseStatus.mariadb.user || 'wiregate');
    setSsl(Boolean(databaseStatus.mariadb.ssl));
  }, [
    databaseStatus?.mariadb.host,
    databaseStatus?.mariadb.port,
    databaseStatus?.mariadb.database,
    databaseStatus?.mariadb.user,
    databaseStatus?.mariadb.ssl,
  ]);

  if (!databaseStatus) {
    return null;
  }

  const activeEngine = databaseStatus.engine;
  const targetEngine: DatabaseEngine = activeEngine === 'sqlite' ? 'mariadb' : 'sqlite';

  const buildMariaPayload = (): MariaDbConfigInput => ({
    host: host.trim(),
    port: Number(port) || 3306,
    database: database.trim(),
    user: user.trim(),
    ...(password.length > 0 ? { password } : {}),
    ssl,
  });

  const handleTestMariaDb = async () => {
    setError(null);
    setNotice(null);
    setTestResult(null);
    setTesting(true);
    try {
      const res = await adminTestMariaDb(buildMariaPayload());
      setTestResult(res);
      if (!res.ok && res.error) {
        setError(res.error);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : t('database.errTestFailed'));
    } finally {
      setTesting(false);
    }
  };

  const handleSaveConfig = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setNotice(null);
    setSavingConfig(true);
    try {
      const updated = await adminSaveMariaDbConfig(buildMariaPayload());
      setPassword('');
      await onDatabaseUpdated(updated, false);
      setNotice(t('database.noticeConfigSaved'));
    } catch (err) {
      setError(err instanceof Error ? err.message : t('database.errSaveFailed'));
    } finally {
      setSavingConfig(false);
    }
  };

  const handleExecuteMigration = async (nextEngine: DatabaseEngine) => {
    setError(null);
    setNotice(null);
    setMigrating(true);
    try {
      const result: DatabaseMigrationResult = await adminMigrateDatabase({
        targetEngine: nextEngine,
        mode: migrationMode,
        ...(nextEngine === 'mariadb' ? { mariadb: buildMariaPayload() } : {}),
      });
      setPassword('');
      setConfirmTarget(null);
      setMigrationMode('copy');
      setTestResult(null);
      await onDatabaseUpdated(result.status, true);
      setNotice(
        t('database.noticeMigrationSuccess', {
          from: result.from === 'mariadb' ? 'MariaDB' : 'SQLite',
          to: result.to === 'mariadb' ? 'MariaDB' : 'SQLite',
          users: result.counts.users,
          clients: result.counts.clients,
          groups: result.counts.groups,
        })
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : t('database.errMigrationFailed'));
    } finally {
      setMigrating(false);
    }
  };

  const canUseExistingOnTarget =
    targetEngine === 'mariadb'
      ? Boolean(testResult?.ok && testResult.hasExistingData)
      : Boolean(databaseStatus.sqlite.exists && databaseStatus.sqlite.hasExistingData);

  const existingTargetCounts =
    targetEngine === 'mariadb'
      ? testResult?.existingCounts || null
      : databaseStatus.sqlite.existingCounts;

  return (
    <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
        <div className="flex items-start gap-3">
          <div className="w-9 h-9 rounded-lg bg-slate-100 dark:bg-slate-800 border border-slate-200 dark:border-slate-700 flex items-center justify-center shrink-0 mt-0.5">
            <Database className="w-4 h-4 text-slate-700 dark:text-slate-300" />
          </div>
          <div>
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
              {t('database.title')}
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 leading-relaxed">
              {t('database.subtitle')}
            </p>
          </div>
        </div>

        <span
          className={`inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-semibold rounded-md border shrink-0 self-start ${
            activeEngine === 'mariadb'
              ? 'bg-sky-50 dark:bg-sky-950/40 text-sky-900 dark:text-sky-200 border-sky-200 dark:border-sky-800/70'
              : 'bg-emerald-50 dark:bg-emerald-950/40 text-emerald-900 dark:text-emerald-200 border-emerald-200 dark:border-emerald-800/70'
          }`}
        >
          <span
            className={`w-1.5 h-1.5 rounded-full ${
              activeEngine === 'mariadb' ? 'bg-sky-600 dark:bg-sky-400' : 'bg-emerald-600 dark:bg-emerald-400'
            }`}
          />
          {t('database.activeBadge', {
            engine: activeEngine === 'mariadb' ? 'MariaDB' : 'SQLite',
          })}
        </span>
      </div>

      {error && (
        <div className="bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900/70 rounded-lg p-3 text-xs text-red-800 dark:text-red-200 leading-relaxed">
          {error}
        </div>
      )}

      {notice && (
        <div className="bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-800/70 rounded-lg p-3 text-xs text-emerald-900 dark:text-emerald-200 leading-relaxed flex items-start gap-2">
          <CheckCircle2 className="w-4 h-4 text-emerald-700 dark:text-emerald-400 shrink-0 mt-0.5" />
          <span>{notice}</span>
        </div>
      )}

      {databaseStatus.mariadb.lastWriteError && activeEngine === 'mariadb' && (
        <div className="bg-amber-50 dark:bg-amber-950/40 border border-amber-200 dark:border-amber-800/70 rounded-lg p-3 text-xs text-amber-900 dark:text-amber-200 leading-relaxed flex items-start gap-2">
          <AlertTriangle className="w-4 h-4 text-amber-700 dark:text-amber-400 shrink-0 mt-0.5" />
          <span>
            {t('database.writeErrorWarning', {
              error: databaseStatus.mariadb.lastWriteError,
            })}
          </span>
        </div>
      )}

      {/* Engine Status Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {/* SQLite Card */}
        <div
          className={`rounded-lg border p-4 space-y-2.5 ${
            activeEngine === 'sqlite'
              ? 'border-emerald-300 dark:border-emerald-800 bg-emerald-50/40 dark:bg-emerald-950/30'
              : 'border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-slate-800/40'
          }`}
        >
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <HardDrive className="w-4 h-4 text-slate-700 dark:text-slate-300" />
              <span className="text-sm font-semibold text-slate-900 dark:text-slate-100">SQLite</span>
              <span className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                ({t('database.defaultTag')})
              </span>
            </div>
            {activeEngine === 'sqlite' && (
              <span className="text-[11px] font-semibold text-emerald-800 dark:text-emerald-300 bg-emerald-100 dark:bg-emerald-950/60 border border-emerald-200 dark:border-emerald-800/70 px-2 py-0.5 rounded">
                {t('database.statusActive')}
              </span>
            )}
          </div>
          <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
            {t('database.sqliteDesc')}
          </p>
          <dl className="text-[11px] space-y-1 pt-1 border-t border-slate-200/70 dark:border-slate-800">
            <div className="flex items-center justify-between gap-2">
              <dt className="text-slate-500 dark:text-slate-400">{t('database.sqliteFileLabel')}</dt>
              <dd className="font-mono text-slate-800 dark:text-slate-200 truncate" title={databaseStatus.sqlite.path}>
                {databaseStatus.sqlite.path}
              </dd>
            </div>
            <div className="flex items-center justify-between gap-2">
              <dt className="text-slate-500 dark:text-slate-400">{t('database.sqliteSizeLabel')}</dt>
              <dd className="font-mono text-slate-800 dark:text-slate-200 tabular-nums">
                {databaseStatus.sqlite.exists
                  ? formatFileSize(databaseStatus.sqlite.sizeBytes)
                  : t('database.notCreatedYet')}
              </dd>
            </div>
          </dl>
        </div>

        {/* MariaDB Card */}
        <div
          className={`rounded-lg border p-4 space-y-2.5 ${
            activeEngine === 'mariadb'
              ? 'border-sky-300 dark:border-sky-800 bg-sky-50/40 dark:bg-sky-950/30'
              : 'border-slate-200 dark:border-slate-800 bg-slate-50/50 dark:bg-slate-800/40'
          }`}
        >
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Server className="w-4 h-4 text-slate-700 dark:text-slate-300" />
              <span className="text-sm font-semibold text-slate-900 dark:text-slate-100">MariaDB</span>
              <span className="text-[11px] font-medium text-slate-500 dark:text-slate-400">
                ({t('database.optionalTag')})
              </span>
            </div>
            {activeEngine === 'mariadb' && (
              <span className="text-[11px] font-semibold text-sky-900 dark:text-sky-200 bg-sky-100 dark:bg-sky-950/60 border border-sky-200 dark:border-sky-800/70 px-2 py-0.5 rounded">
                {t('database.statusActive')}
              </span>
            )}
          </div>
          <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
            {t('database.mariadbDesc')}
          </p>
          <dl className="text-[11px] space-y-1 pt-1 border-t border-slate-200/70 dark:border-slate-800">
            <div className="flex items-center justify-between gap-2">
              <dt className="text-slate-500 dark:text-slate-400">{t('database.mariadbTargetLabel')}</dt>
              <dd className="font-mono text-slate-800 dark:text-slate-200 truncate">
                {databaseStatus.mariadb.configured
                  ? `${databaseStatus.mariadb.host}:${databaseStatus.mariadb.port}/${databaseStatus.mariadb.database}`
                  : t('database.notConfigured')}
              </dd>
            </div>
            <div className="flex items-center justify-between gap-2">
              <dt className="text-slate-500 dark:text-slate-400">{t('database.mariadbServerLabel')}</dt>
              <dd className="font-mono text-slate-800 dark:text-slate-200 truncate">
                {databaseStatus.mariadb.connected && databaseStatus.mariadb.serverVersion
                  ? databaseStatus.mariadb.serverVersion
                  : databaseStatus.mariadb.configured
                    ? t('database.standbyConfigured')
                    : '—'}
              </dd>
            </div>
          </dl>
        </div>
      </div>

      {/* Active Record Summary & Last Migration */}
      <div className="bg-slate-50 dark:bg-slate-800/60 border border-slate-200 dark:border-slate-800 rounded-lg p-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-slate-700 dark:text-slate-300 tabular-nums">
          <span className="font-medium text-slate-900 dark:text-slate-100">{t('database.activeDatasetLabel')}:</span>
          <span>{t('database.countUsers', { count: databaseStatus.activeCounts.users })}</span>
          <span>{t('database.countClients', { count: databaseStatus.activeCounts.clients })}</span>
          <span>{t('database.countGroups', { count: databaseStatus.activeCounts.groups })}</span>
          <span>{t('database.countFirewall', { count: databaseStatus.activeCounts.firewallRules })}</span>
          <span>{t('database.countAudit', { count: databaseStatus.activeCounts.auditLogs })}</span>
        </div>

        {databaseStatus.lastMigration && (
          <div className="text-[11px] text-slate-500 dark:text-slate-400 shrink-0 tabular-nums">
            {t('database.lastMigrationLabel', {
              from: databaseStatus.lastMigration.from === 'mariadb' ? 'MariaDB' : 'SQLite',
              to: databaseStatus.lastMigration.to === 'mariadb' ? 'MariaDB' : 'SQLite',
              time: formatDate(databaseStatus.lastMigration.migratedAt),
            })}
          </div>
        )}
      </div>

      {/* MariaDB Connection Settings Form */}
      <form onSubmit={handleSaveConfig} className="border-t border-slate-200 dark:border-slate-800 pt-5 space-y-4">
        <div>
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            {t('database.mariadbConfigTitle')}
          </h3>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            {t('database.mariadbConfigDesc')}
          </p>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-6 gap-3.5">
          <div className="sm:col-span-3">
            <label htmlFor="mariadb-host" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              {t('database.hostLabel')}
            </label>
            <input
              id="mariadb-host"
              type="text"
              maxLength={253}
              value={host}
              onChange={(e) => {
                setHost(e.target.value);
                setTestResult(null);
              }}
              placeholder="127.0.0.1 / mariadb"
              className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
            />
          </div>

          <div className="sm:col-span-1">
            <label htmlFor="mariadb-port" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              {t('database.portLabel')}
            </label>
            <input
              id="mariadb-port"
              type="number"
              min={1}
              max={65535}
              value={port}
              onChange={(e) => {
                setPort(Number(e.target.value));
                setTestResult(null);
              }}
              className="w-full px-3 py-2 text-sm font-mono tabular-nums bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
            />
          </div>

          <div className="sm:col-span-2">
            <label htmlFor="mariadb-db" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              {t('database.dbNameLabel')}
            </label>
            <input
              id="mariadb-db"
              type="text"
              maxLength={64}
              value={database}
              onChange={(e) => {
                setDatabase(e.target.value);
                setTestResult(null);
              }}
              placeholder="wiregate"
              className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
            />
          </div>

          <div className="sm:col-span-3">
            <label htmlFor="mariadb-user" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              {t('database.userLabel')}
            </label>
            <input
              id="mariadb-user"
              type="text"
              maxLength={80}
              value={user}
              onChange={(e) => {
                setUser(e.target.value);
                setTestResult(null);
              }}
              placeholder="wiregate"
              className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
            />
          </div>

          <div className="sm:col-span-3">
            <label
              htmlFor="mariadb-password"
              className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1"
            >
              {t('database.passwordLabel')}
              {databaseStatus.mariadb.hasPassword && !password && (
                <span className="ml-1.5 text-[11px] font-normal text-emerald-700 dark:text-emerald-400">
                  ({t('database.passwordSavedHint')})
                </span>
              )}
            </label>
            <input
              id="mariadb-password"
              type="password"
              maxLength={256}
              value={password}
              onChange={(e) => {
                setPassword(e.target.value);
                setTestResult(null);
              }}
              placeholder={
                databaseStatus.mariadb.hasPassword
                  ? t('database.passwordKeepPlaceholder')
                  : '••••••••••••'
              }
              autoComplete="new-password"
              className="w-full px-3 py-2 text-sm font-mono bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 border border-slate-300 dark:border-slate-700 rounded-lg focus:outline-none focus:border-emerald-700 dark:focus:border-emerald-500"
            />
          </div>
        </div>

        <label className="inline-flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer select-none">
          <input
            type="checkbox"
            checked={ssl}
            onChange={(e) => {
              setSsl(e.target.checked);
              setTestResult(null);
            }}
            className="w-4 h-4 rounded border-slate-300 dark:border-slate-600 text-emerald-700 dark:text-emerald-500"
          />
          <span>{t('database.sslLabel')}</span>
        </label>

        {testResult && testResult.ok && (
          <div className="bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-800/70 rounded-lg p-3 text-xs text-emerald-900 dark:text-emerald-200 space-y-1">
            <div className="flex items-center gap-2 font-medium">
              <CheckCircle2 className="w-4 h-4 text-emerald-700 dark:text-emerald-400 shrink-0" />
              <span>
                {t('database.testSuccess', {
                  version: testResult.serverVersion || 'MariaDB',
                  ms: testResult.latencyMs,
                })}
              </span>
            </div>
            {testResult.hasExistingData && testResult.existingCounts && (
              <p className="text-emerald-800 dark:text-emerald-300 pl-6">
                {t('database.testExistingData', {
                  users: testResult.existingCounts.users,
                  clients: testResult.existingCounts.clients,
                  groups: testResult.existingCounts.groups,
                })}
              </p>
            )}
          </div>
        )}

        <div className="flex flex-wrap items-center justify-end gap-2.5">
          <button
            type="button"
            disabled={testing || migrating || !host.trim() || !database.trim() || !user.trim()}
            onClick={handleTestMariaDb}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 rounded-lg hover:bg-slate-50 dark:hover:bg-slate-700 disabled:opacity-50 transition-colors cursor-pointer whitespace-nowrap"
          >
            {testing ? (
              <RefreshCw className="w-3.5 h-3.5 animate-spin" />
            ) : (
              <PlugZap className="w-3.5 h-3.5" />
            )}
            <span>{testing ? t('database.testing') : t('database.testConnection')}</span>
          </button>

          <button
            type="submit"
            disabled={savingConfig || migrating || !host.trim() || !database.trim() || !user.trim()}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-white dark:text-slate-900 bg-slate-900 dark:bg-slate-100 rounded-lg hover:bg-slate-800 dark:hover:bg-white disabled:opacity-50 transition-colors cursor-pointer whitespace-nowrap"
          >
            <Save className="w-3.5 h-3.5" />
            <span>{savingConfig ? t('database.saving') : t('database.saveConfig')}</span>
          </button>
        </div>
      </form>

      {/* Bidirectional Migration Section */}
      <div className="border-t border-slate-200 dark:border-slate-800 pt-5 space-y-4">
        <div className="flex items-start gap-2.5">
          <ArrowLeftRight className="w-4 h-4 text-emerald-700 dark:text-emerald-400 shrink-0 mt-0.5" />
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              {targetEngine === 'mariadb'
                ? t('database.migrateToMariaTitle')
                : t('database.migrateToSqliteTitle')}
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 leading-relaxed">
              {targetEngine === 'mariadb'
                ? t('database.migrateToMariaDesc')
                : t('database.migrateToSqliteDesc')}
            </p>
          </div>
        </div>

        {/* Optional mode choice if target already contains a WireGate dataset */}
        {canUseExistingOnTarget && existingTargetCounts && (
          <div className="bg-amber-50/70 dark:bg-amber-950/40 border border-amber-200 dark:border-amber-800/70 rounded-lg p-3.5 space-y-2.5 text-xs">
            <div className="font-medium text-amber-950 dark:text-amber-200">
              {t('database.existingTargetTitle', {
                engine: targetEngine === 'mariadb' ? 'MariaDB' : 'SQLite',
                users: existingTargetCounts.users,
                clients: existingTargetCounts.clients,
                groups: existingTargetCounts.groups,
              })}
            </div>
            <div className="space-y-1.5">
              <label className="flex items-start gap-2 cursor-pointer text-slate-800 dark:text-slate-200">
                <input
                  type="radio"
                  name="db-migration-mode"
                  checked={migrationMode === 'copy'}
                  onChange={() => setMigrationMode('copy')}
                  className="mt-0.5 text-emerald-700 dark:text-emerald-500"
                />
                <span>{t('database.modeCopyLabel')}</span>
              </label>
              <label className="flex items-start gap-2 cursor-pointer text-slate-800 dark:text-slate-200">
                <input
                  type="radio"
                  name="db-migration-mode"
                  checked={migrationMode === 'use-existing'}
                  onChange={() => setMigrationMode('use-existing')}
                  className="mt-0.5 text-emerald-700 dark:text-emerald-500"
                />
                <span>
                  {t('database.modeUseExistingLabel', {
                    engine: targetEngine === 'mariadb' ? 'MariaDB' : 'SQLite',
                  })}
                </span>
              </label>
            </div>
          </div>
        )}

        {confirmTarget === targetEngine ? (
          <div className="bg-slate-50 dark:bg-slate-800/70 border border-slate-300 dark:border-slate-700 rounded-lg p-4 space-y-3">
            <div className="flex items-start gap-2 text-xs text-slate-800 dark:text-slate-200 leading-relaxed">
              <AlertTriangle className="w-4 h-4 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5" />
              <span>
                {migrationMode === 'use-existing'
                  ? t('database.confirmUseExisting', {
                      target: targetEngine === 'mariadb' ? 'MariaDB' : 'SQLite',
                    })
                  : t('database.confirmCopy', {
                      from: activeEngine === 'mariadb' ? 'MariaDB' : 'SQLite',
                      to: targetEngine === 'mariadb' ? 'MariaDB' : 'SQLite',
                      users: databaseStatus.activeCounts.users,
                      clients: databaseStatus.activeCounts.clients,
                    })}
              </span>
            </div>
            <div className="flex flex-wrap items-center justify-end gap-2">
              <button
                type="button"
                disabled={migrating}
                onClick={() => setConfirmTarget(null)}
                className="px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-700 disabled:opacity-50 cursor-pointer"
              >
                {t('database.cancel')}
              </button>
              <button
                type="button"
                disabled={migrating}
                onClick={() => void handleExecuteMigration(targetEngine)}
                className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-semibold text-white bg-emerald-700 dark:bg-emerald-600 rounded-lg hover:bg-emerald-800 dark:hover:bg-emerald-500 disabled:opacity-50 transition-colors cursor-pointer whitespace-nowrap"
              >
                {migrating ? (
                  <RefreshCw className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <ArrowLeftRight className="w-3.5 h-3.5" />
                )}
                <span>
                  {migrating
                    ? t('database.migrating')
                    : targetEngine === 'mariadb'
                      ? t('database.confirmBtnToMaria')
                      : t('database.confirmBtnToSqlite')}
                </span>
              </button>
            </div>
          </div>
        ) : (
          <div className="flex justify-end">
            <button
              type="button"
              disabled={
                migrating ||
                (targetEngine === 'mariadb' &&
                  (!host.trim() || !database.trim() || !user.trim()))
              }
              onClick={() => {
                setError(null);
                setNotice(null);
                setConfirmTarget(targetEngine);
              }}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-emerald-700 dark:bg-emerald-600 rounded-lg hover:bg-emerald-800 dark:hover:bg-emerald-500 disabled:opacity-50 transition-colors cursor-pointer whitespace-nowrap"
            >
              <ArrowLeftRight className="w-3.5 h-3.5" />
              <span>
                {targetEngine === 'mariadb'
                  ? t('database.startMigrateToMaria')
                  : t('database.startMigrateToSqlite')}
              </span>
            </button>
          </div>
        )}
      </div>
    </div>
  );
};
