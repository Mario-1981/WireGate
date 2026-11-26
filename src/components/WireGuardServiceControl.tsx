import React, { useCallback, useEffect, useState } from 'react';
import { Play, RotateCw, ShieldAlert, ShieldCheck, Square } from 'lucide-react';
import { adminControlWireGuard, adminFetchStatus } from '../lib/api';
import { useI18n } from '../lib/i18n';
import type {
  AdminSystemStatus,
  WireGuardControlAction,
  WireGuardDesiredState,
} from '../types/wireguard';

interface WireGuardServiceControlProps {
  /** Optional externally-managed status (e.g. from StatusView) to avoid duplicate polling. */
  externalStatus?: AdminSystemStatus['wireguard'] | null;
  /** Optional fallback interface name while standalone status loads. */
  fallbackInterfaceName?: string;
  /** Callback invoked after a control action succeeds so parent views can refresh. */
  onAfterAction?: () => Promise<void> | void;
}

export const WireGuardServiceControl: React.FC<WireGuardServiceControlProps> = ({
  externalStatus,
  fallbackInterfaceName = 'wg0',
  onAfterAction,
}) => {
  const { t, formatDate } = useI18n();
  const isControlled = externalStatus !== undefined;

  const [internalStatus, setInternalStatus] = useState<AdminSystemStatus['wireguard'] | null>(null);
  const [busyAction, setBusyAction] = useState<WireGuardControlAction | null>(null);
  const [confirmStop, setConfirmStop] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadStandaloneStatus = useCallback(async () => {
    try {
      const data = await adminFetchStatus();
      setInternalStatus(data.wireguard);
    } catch {
      // Ignore silent background load error; user can still trigger actions
    }
  }, []);

  useEffect(() => {
    if (!isControlled) {
      void loadStandaloneStatus();
    }
  }, [isControlled, loadStandaloneStatus]);

  const wg = isControlled ? externalStatus : internalStatus;
  const ifaceName = wg?.interfaceName || fallbackInterfaceName;
  const desiredState: WireGuardDesiredState = wg?.desiredState ?? 'running';
  const runtimeEnabled = Boolean(wg?.runtimeEnabled);
  const interfaceUp = Boolean(wg?.interfaceUp);
  const watchdogActive = wg?.watchdogActive ?? desiredState === 'running';
  const watchdogInterval = wg?.watchdogIntervalSeconds ?? 15;
  const autoRecoveryCount = wg?.autoRecoveryCount ?? 0;

  const isRunningEffective = runtimeEnabled ? interfaceUp && desiredState === 'running' : desiredState === 'running';
  const isRecovering = runtimeEnabled && desiredState === 'running' && !interfaceUp;

  const runAction = async (action: WireGuardControlAction) => {
    setBusyAction(action);
    setConfirmStop(false);
    setError(null);
    setNotice(null);
    try {
      const res = await adminControlWireGuard(action);
      if (!isControlled) {
        setInternalStatus((prev) => ({
          ...(prev || {
            runtimeEnabled: res.runtimeEnabled,
            interfaceUp: res.interfaceUp,
            desiredState: res.service.desiredState,
            watchdogActive: res.service.watchdogActive,
            watchdogIntervalSeconds: res.service.watchdogIntervalSeconds,
            autoRecoveryCount: res.service.autoRecoveryCount,
            lastAutoRecoveryAt: res.service.lastAutoRecoveryAt,
            lastStateChangeAt: res.service.lastStateChangeAt,
            lastStateChangeBy: res.service.lastStateChangeBy,
            lastError: res.service.lastError,
            interfaceName: ifaceName,
            listenPort: 51820,
            endpoint: '',
            mtu: 1420,
            ipv4Cidr: '',
            ipv6Enabled: false,
            ipv6Cidr: '',
            ipv6DelegationPrefix: '',
            ipv6Nat66Enabled: false,
            wanInterface: '',
            configFilePath: '',
            configFileExists: false,
            peers: [],
          }),
          runtimeEnabled: res.runtimeEnabled,
          interfaceUp: res.interfaceUp,
          desiredState: res.service.desiredState,
          watchdogActive: res.service.watchdogActive,
          watchdogIntervalSeconds: res.service.watchdogIntervalSeconds,
          autoRecoveryCount: res.service.autoRecoveryCount,
          lastAutoRecoveryAt: res.service.lastAutoRecoveryAt,
          lastStateChangeAt: res.service.lastStateChangeAt,
          lastStateChangeBy: res.service.lastStateChangeBy,
          lastError: res.service.lastError,
        }));
      }

      if (res.error) {
        setError(res.error);
      } else if (!res.runtimeEnabled) {
        if (action === 'start') setNotice(t('serviceControl.noticePreviewStarted'));
        else if (action === 'stop') setNotice(t('serviceControl.noticePreviewStopped'));
        else setNotice(t('serviceControl.noticePreviewRestarted'));
      } else {
        if (action === 'start') setNotice(t('serviceControl.noticeStarted', { iface: ifaceName }));
        else if (action === 'stop') setNotice(t('serviceControl.noticeStopped', { iface: ifaceName }));
        else setNotice(t('serviceControl.noticeRestarted', { iface: ifaceName }));
      }

      if (onAfterAction) {
        await onAfterAction();
      } else if (!isControlled) {
        await loadStandaloneStatus();
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : t('serviceControl.errActionFailed'));
    } finally {
      setBusyAction(null);
    }
  };

  const badgeTone =
    desiredState === 'stopped'
      ? 'bg-red-50 dark:bg-red-950/40 text-red-800 dark:text-red-300 border-red-200 dark:border-red-900/70'
      : isRecovering
        ? 'bg-amber-50 dark:bg-amber-950/40 text-amber-900 dark:text-amber-300 border-amber-200 dark:border-amber-800/70'
        : runtimeEnabled
          ? 'bg-emerald-50 dark:bg-emerald-950/40 text-emerald-800 dark:text-emerald-300 border-emerald-200 dark:border-emerald-800/70'
          : 'bg-emerald-50/70 dark:bg-emerald-950/30 text-emerald-800 dark:text-emerald-300 border-emerald-200 dark:border-emerald-800/70';

  const dotTone =
    desiredState === 'stopped'
      ? 'bg-red-600 dark:bg-red-400'
      : isRecovering
        ? 'bg-amber-500 dark:bg-amber-400 animate-pulse'
        : 'bg-emerald-600 dark:bg-emerald-400';

  const badgeLabel =
    desiredState === 'stopped'
      ? t('serviceControl.stateStopped')
      : isRecovering
        ? t('serviceControl.stateRecovering')
        : runtimeEnabled
          ? t('serviceControl.stateRunning')
          : t('serviceControl.stateRunningPreview');

  return (
    <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-3.5">
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2.5">
            <h3 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
              {t('serviceControl.title', { iface: ifaceName })}
            </h3>
            <span
              className={`inline-flex items-center gap-1.5 px-2 py-0.5 text-[11px] font-semibold rounded-md border ${badgeTone}`}
            >
              <span className={`w-1.5 h-1.5 rounded-full ${dotTone}`} />
              {badgeLabel}
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-600 dark:text-slate-400">
            <span className="inline-flex items-center gap-1.5">
              {watchdogActive ? (
                <ShieldCheck className="w-3.5 h-3.5 text-emerald-700 dark:text-emerald-400 shrink-0" />
              ) : (
                <ShieldAlert className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400 shrink-0" />
              )}
              <span>
                {watchdogActive
                  ? t('serviceControl.watchdogActive', { seconds: watchdogInterval })
                  : t('serviceControl.watchdogPaused')}
              </span>
            </span>

            {autoRecoveryCount > 0 && wg?.lastAutoRecoveryAt && (
              <span className="text-slate-500 dark:text-slate-400 tabular-nums">
                ·{' '}
                {t('serviceControl.autoRecoveredMeta', {
                  count: autoRecoveryCount,
                  time: formatDate(wg.lastAutoRecoveryAt),
                })}
              </span>
            )}
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            disabled={busyAction !== null || isRunningEffective}
            onClick={() => void runAction('start')}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-white bg-emerald-700 dark:bg-emerald-600 rounded-lg hover:bg-emerald-800 dark:hover:bg-emerald-500 disabled:opacity-45 disabled:cursor-not-allowed transition-colors cursor-pointer whitespace-nowrap"
          >
            <Play className="w-3.5 h-3.5" />
            <span>
              {busyAction === 'start' ? t('serviceControl.starting') : t('serviceControl.start')}
            </span>
          </button>

          <button
            type="button"
            disabled={busyAction !== null}
            onClick={() => void runAction('restart')}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-slate-800 dark:text-slate-200 bg-white dark:bg-slate-800 border border-slate-300 dark:border-slate-700 rounded-lg hover:bg-slate-50 dark:hover:bg-slate-700 disabled:opacity-45 disabled:cursor-not-allowed transition-colors cursor-pointer whitespace-nowrap"
          >
            <RotateCw className={`w-3.5 h-3.5 ${busyAction === 'restart' ? 'animate-spin' : ''}`} />
            <span>
              {busyAction === 'restart'
                ? t('serviceControl.restarting')
                : t('serviceControl.restart')}
            </span>
          </button>

          {confirmStop ? (
            <div className="inline-flex items-center gap-1.5 bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900/70 rounded-lg px-2.5 py-1 text-xs">
              <span className="text-red-900 dark:text-red-200 font-medium">
                {t('serviceControl.confirmStopText')}
              </span>
              <button
                type="button"
                disabled={busyAction !== null}
                onClick={() => void runAction('stop')}
                className="px-2 py-0.5 font-semibold text-white bg-red-700 dark:bg-red-600 rounded hover:bg-red-800 dark:hover:bg-red-500 disabled:opacity-50 cursor-pointer whitespace-nowrap"
              >
                {busyAction === 'stop' ? t('serviceControl.stopping') : t('serviceControl.confirmYes')}
              </button>
              <button
                type="button"
                disabled={busyAction !== null}
                onClick={() => setConfirmStop(false)}
                className="px-2 py-0.5 font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-800 border border-slate-200 dark:border-slate-700 rounded hover:bg-slate-50 dark:hover:bg-slate-700 cursor-pointer whitespace-nowrap"
              >
                {t('serviceControl.cancel')}
              </button>
            </div>
          ) : (
            <button
              type="button"
              disabled={busyAction !== null || desiredState === 'stopped'}
              onClick={() => setConfirmStop(true)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-semibold text-red-700 dark:text-red-400 bg-white dark:bg-slate-900 border border-red-200 dark:border-red-900/70 rounded-lg hover:bg-red-50 dark:hover:bg-red-950/40 disabled:opacity-45 disabled:cursor-not-allowed transition-colors cursor-pointer whitespace-nowrap"
            >
              <Square className="w-3.5 h-3.5" />
              <span>{t('serviceControl.stop')}</span>
            </button>
          )}
        </div>
      </div>

      {error && (
        <div className="bg-red-50 dark:bg-red-950/40 border border-red-200 dark:border-red-900/70 rounded-lg px-3.5 py-2.5 text-xs text-red-800 dark:text-red-200">
          {error}
        </div>
      )}

      {notice && (
        <div className="bg-emerald-50 dark:bg-emerald-950/40 border border-emerald-200 dark:border-emerald-800/70 rounded-lg px-3.5 py-2.5 text-xs text-emerald-900 dark:text-emerald-200">
          {notice}
        </div>
      )}

      {wg?.lastError && !error && (
        <div className="bg-amber-50 dark:bg-amber-950/40 border border-amber-200 dark:border-amber-800/70 rounded-lg px-3.5 py-2 text-xs text-amber-900 dark:text-amber-200">
          {t('serviceControl.lastRuntimeError', { error: wg.lastError })}
        </div>
      )}
    </div>
  );
};
