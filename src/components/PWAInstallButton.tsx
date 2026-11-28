import React, { useEffect, useState } from 'react';
import { Download, PlusSquare, Share, Smartphone, X } from 'lucide-react';
import { useI18n } from '../lib/i18n';
import { usePWAInstall } from '../lib/usePWAInstall';

interface PWAInstallButtonProps {
  compact?: boolean;
  className?: string;
}

export const PWAInstallButton: React.FC<PWAInstallButtonProps> = ({
  compact = false,
  className = '',
}) => {
  const { t } = useI18n();
  const { isInstallable, isInstalled, isIOS, isIPad, install } = usePWAInstall();
  const [showIOSGuide, setShowIOSGuide] = useState(false);

  useEffect(() => {
    if (!showIOSGuide) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setShowIOSGuide(false);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [showIOSGuide]);

  if (isInstalled) {
    return null;
  }

  if (isInstallable) {
    return (
      <button
        type="button"
        onClick={() => void install()}
        className={
          compact
            ? `inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-semibold text-white bg-emerald-700 dark:bg-emerald-600 rounded-lg hover:bg-emerald-800 dark:hover:bg-emerald-500 transition-colors cursor-pointer whitespace-nowrap ${className}`
            : `inline-flex items-center justify-center gap-2 px-3 py-1.5 text-xs font-semibold text-white bg-emerald-700 dark:bg-emerald-600 rounded-lg hover:bg-emerald-800 dark:hover:bg-emerald-500 transition-colors cursor-pointer whitespace-nowrap ${className}`
        }
      >
        <Download className="w-3.5 h-3.5 shrink-0" />
        <span>{t('pwa.installApp')}</span>
      </button>
    );
  }

  if (isIOS) {
    return (
      <>
        <button
          type="button"
          onClick={() => setShowIOSGuide(true)}
          className={
            compact
              ? `inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-lg hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors cursor-pointer whitespace-nowrap ${className}`
              : `inline-flex items-center justify-center gap-2 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 rounded-lg hover:bg-slate-50 dark:hover:bg-slate-800 transition-colors cursor-pointer whitespace-nowrap ${className}`
          }
        >
          <Smartphone className="w-3.5 h-3.5 shrink-0 text-emerald-700 dark:text-emerald-400" />
          <span>{isIPad ? t('pwa.installIPad') : t('pwa.installIPhone')}</span>
        </button>

        {showIOSGuide && (
          <div
            className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 dark:bg-black/70 p-4"
            role="dialog"
            aria-modal="true"
            aria-labelledby="pwa-ios-guide-title"
            onClick={() => setShowIOSGuide(false)}
          >
            <div
              className="w-full max-w-sm bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl shadow-xl overflow-hidden"
              onClick={(e) => e.stopPropagation()}
            >
              <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3">
                <div className="flex items-center gap-2 min-w-0">
                  <Smartphone className="w-4 h-4 text-emerald-700 dark:text-emerald-400 shrink-0" />
                  <h3
                    id="pwa-ios-guide-title"
                    className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100 truncate"
                  >
                    {t('pwa.iosGuideTitle')}
                  </h3>
                </div>
                <button
                  type="button"
                  onClick={() => setShowIOSGuide(false)}
                  aria-label={t('pwa.close')}
                  className="p-1 text-slate-400 dark:text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-lg cursor-pointer"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>

              <div className="p-5 space-y-4">
                <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                  {t('pwa.iosGuideIntro')}
                </p>

                <ol className="space-y-3 text-xs text-slate-800 dark:text-slate-200">
                  <li className="flex items-start gap-3">
                    <span className="w-5 h-5 rounded-full bg-emerald-100 dark:bg-emerald-950 text-emerald-800 dark:text-emerald-300 font-semibold flex items-center justify-center shrink-0 text-[11px]">
                      1
                    </span>
                    <span className="leading-relaxed">
                      {t('pwa.iosStep1Prefix')}{' '}
                      <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800 font-semibold align-middle">
                        <Share className="w-3 h-3 text-emerald-700 dark:text-emerald-400" />
                        {t('pwa.iosShareButton')}
                      </span>{' '}
                      {t('pwa.iosStep1Suffix')}
                    </span>
                  </li>
                  <li className="flex items-start gap-3">
                    <span className="w-5 h-5 rounded-full bg-emerald-100 dark:bg-emerald-950 text-emerald-800 dark:text-emerald-300 font-semibold flex items-center justify-center shrink-0 text-[11px]">
                      2
                    </span>
                    <span className="leading-relaxed">
                      {t('pwa.iosStep2Prefix')}{' '}
                      <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800 font-semibold align-middle">
                        <PlusSquare className="w-3 h-3 text-emerald-700 dark:text-emerald-400" />
                        {t('pwa.iosAddHomeScreen')}
                      </span>
                      .
                    </span>
                  </li>
                  <li className="flex items-start gap-3">
                    <span className="w-5 h-5 rounded-full bg-emerald-100 dark:bg-emerald-950 text-emerald-800 dark:text-emerald-300 font-semibold flex items-center justify-center shrink-0 text-[11px]">
                      3
                    </span>
                    <span className="leading-relaxed">{t('pwa.iosStep3')}</span>
                  </li>
                </ol>
              </div>

              <div className="px-5 py-3.5 border-t border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/80 flex justify-end">
                <button
                  type="button"
                  onClick={() => setShowIOSGuide(false)}
                  className="px-4 py-2 text-xs font-semibold text-white bg-slate-900 dark:bg-slate-100 dark:text-slate-900 rounded-lg hover:bg-slate-800 dark:hover:bg-white transition-colors cursor-pointer"
                >
                  {t('pwa.close')}
                </button>
              </div>
            </div>
          </div>
        )}
      </>
    );
  }

  return null;
};
