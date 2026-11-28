import React from 'react';
import { WifiOff } from 'lucide-react';
import { useI18n } from '../lib/i18n';
import { useOnlineStatus } from '../lib/usePWAInstall';

export const OfflineIndicator: React.FC = () => {
  const { t } = useI18n();
  const isOnline = useOnlineStatus();

  if (isOnline) {
    return null;
  }

  return (
    <div
      role="status"
      aria-live="polite"
      className="fixed left-4 right-4 sm:right-auto bottom-[max(1rem,env(safe-area-inset-bottom))] z-50 flex items-center gap-2.5 rounded-xl bg-amber-600 dark:bg-amber-700 border border-amber-500/40 px-3.5 py-2.5 text-xs font-medium text-white shadow-lg"
    >
      <WifiOff className="w-4 h-4 shrink-0" />
      <span>{t('pwa.offlineNotice')}</span>
    </div>
  );
};
