import React, { useEffect, useState } from 'react';
import { ExternalLink, FileCheck2, FileText, ShieldCheck, X } from 'lucide-react';
import { useI18n } from '../lib/i18n';
import { LegalMarkdown } from './LegalMarkdown';
import type { AuthPublicConfig } from '../types/wireguard';

export function getSafeImprintUrl(raw?: string | null): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return null;
    }
    return parsed.toString();
  } catch {
    return null;
  }
}

export function hasConfiguredImprint(
  authConfig?: Pick<AuthPublicConfig, 'imprintMode' | 'imprintUrl' | 'imprintText'> | null
): boolean {
  if (!authConfig) return false;
  if (authConfig.imprintMode === 'url') {
    return Boolean(getSafeImprintUrl(authConfig.imprintUrl));
  }
  if (authConfig.imprintMode === 'text') {
    return Boolean((authConfig.imprintText || '').trim());
  }
  return false;
}

export function hasConfiguredPrivacy(
  authConfig?: Pick<AuthPublicConfig, 'privacyMode' | 'privacyUrl' | 'privacyText'> | null
): boolean {
  if (!authConfig) return false;
  if (authConfig.privacyMode === 'url') {
    return Boolean(getSafeImprintUrl(authConfig.privacyUrl));
  }
  if (authConfig.privacyMode === 'text') {
    return Boolean((authConfig.privacyText || '').trim());
  }
  return false;
}

export function hasConfiguredTerms(
  authConfig?: Pick<AuthPublicConfig, 'termsMode' | 'termsUrl' | 'termsText'> | null
): boolean {
  if (!authConfig) return false;
  if (authConfig.termsMode === 'url') {
    return Boolean(getSafeImprintUrl(authConfig.termsUrl));
  }
  if (authConfig.termsMode === 'text') {
    return Boolean((authConfig.termsText || '').trim());
  }
  return false;
}

interface ImprintFooterProps {
  authConfig: Pick<
    AuthPublicConfig,
    | 'imprintMode'
    | 'imprintUrl'
    | 'imprintText'
    | 'privacyMode'
    | 'privacyUrl'
    | 'privacyText'
    | 'termsMode'
    | 'termsUrl'
    | 'termsText'
  >;
  variant?: 'centered' | 'workspace';
}

export const ImprintFooter: React.FC<ImprintFooterProps> = ({
  authConfig,
  variant = 'workspace',
}) => {
  const { t } = useI18n();
  const [activeModal, setActiveModal] = useState<'imprint' | 'privacy' | 'terms' | null>(null);

  const safeImprintUrl =
    authConfig.imprintMode === 'url' ? getSafeImprintUrl(authConfig.imprintUrl) : null;
  const trimmedImprintText =
    authConfig.imprintMode === 'text' ? (authConfig.imprintText || '').trim() : '';
  const showImprint = Boolean(safeImprintUrl || trimmedImprintText);

  const safePrivacyUrl =
    authConfig.privacyMode === 'url' ? getSafeImprintUrl(authConfig.privacyUrl) : null;
  const trimmedPrivacyText =
    authConfig.privacyMode === 'text' ? (authConfig.privacyText || '').trim() : '';
  const showPrivacy = Boolean(safePrivacyUrl || trimmedPrivacyText);

  const safeTermsUrl =
    authConfig.termsMode === 'url' ? getSafeImprintUrl(authConfig.termsUrl) : null;
  const trimmedTermsText =
    authConfig.termsMode === 'text' ? (authConfig.termsText || '').trim() : '';
  const showTerms = Boolean(safeTermsUrl || trimmedTermsText);

  useEffect(() => {
    if (!activeModal) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setActiveModal(null);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [activeModal]);

  if (!showImprint && !showPrivacy && !showTerms) {
    return null;
  }

  const items: Array<{ key: string; node: React.ReactNode }> = [];

  if (showImprint) {
    items.push({
      key: 'imprint',
      node: safeImprintUrl ? (
        <a
          href={safeImprintUrl}
          target="_blank"
          rel="noopener noreferrer"
          className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 underline-offset-4 hover:underline transition-colors"
        >
          <span>{t('imprint.linkLabel')}</span>
          <ExternalLink className="w-3 h-3 shrink-0" />
        </a>
      ) : (
        <button
          type="button"
          onClick={() => setActiveModal('imprint')}
          className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 underline-offset-4 hover:underline transition-colors cursor-pointer"
        >
          <span>{t('imprint.linkLabel')}</span>
        </button>
      ),
    });
  }

  if (showPrivacy) {
    items.push({
      key: 'privacy',
      node: safePrivacyUrl ? (
        <a
          href={safePrivacyUrl}
          target="_blank"
          rel="noopener noreferrer"
          className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 underline-offset-4 hover:underline transition-colors"
        >
          <span>{t('imprint.privacyLinkLabel')}</span>
          <ExternalLink className="w-3 h-3 shrink-0" />
        </a>
      ) : (
        <button
          type="button"
          onClick={() => setActiveModal('privacy')}
          className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 underline-offset-4 hover:underline transition-colors cursor-pointer"
        >
          <span>{t('imprint.privacyLinkLabel')}</span>
        </button>
      ),
    });
  }

  if (showTerms) {
    items.push({
      key: 'terms',
      node: safeTermsUrl ? (
        <a
          href={safeTermsUrl}
          target="_blank"
          rel="noopener noreferrer"
          className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 underline-offset-4 hover:underline transition-colors"
        >
          <span>{t('imprint.termsLinkLabel')}</span>
          <ExternalLink className="w-3 h-3 shrink-0" />
        </a>
      ) : (
        <button
          type="button"
          onClick={() => setActiveModal('terms')}
          className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 underline-offset-4 hover:underline transition-colors cursor-pointer"
        >
          <span>{t('imprint.termsLinkLabel')}</span>
        </button>
      ),
    });
  }

  const triggers = (
    <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5">
      {items.map((item, idx) => (
        <React.Fragment key={item.key}>
          {idx > 0 && (
            <span className="text-slate-300 dark:text-slate-700 select-none" aria-hidden="true">
              ·
            </span>
          )}
          {item.node}
        </React.Fragment>
      ))}
    </div>
  );

  const modalText =
    activeModal === 'imprint'
      ? trimmedImprintText
      : activeModal === 'privacy'
        ? trimmedPrivacyText
        : activeModal === 'terms'
          ? trimmedTermsText
          : '';
  const modalTitle =
    activeModal === 'privacy'
      ? t('imprint.privacyModalTitle')
      : activeModal === 'terms'
        ? t('imprint.termsModalTitle')
        : t('imprint.modalTitle');

  return (
    <>
      {variant === 'centered' ? (
        <footer className="w-full py-4 px-6 flex items-center justify-center">
          {triggers}
        </footer>
      ) : (
        <footer className="mt-auto border-t border-slate-200/80 dark:border-slate-800/80 bg-white/60 dark:bg-slate-900/60 px-6 py-3">
          <div className="max-w-7xl w-full mx-auto flex items-center justify-end">
            {triggers}
          </div>
        </footer>
      )}

      {activeModal && modalText && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/50 dark:bg-black/70 p-4"
          role="dialog"
          aria-modal="true"
          aria-labelledby="legal-modal-title"
          onClick={() => setActiveModal(null)}
        >
          <div
            className="w-full max-w-2xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl shadow-xl overflow-hidden flex flex-col max-h-[85vh]"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="px-6 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4">
              <div className="flex items-center gap-2.5 min-w-0">
                {activeModal === 'privacy' ? (
                  <ShieldCheck className="w-4 h-4 text-emerald-700 dark:text-emerald-400 shrink-0" />
                ) : activeModal === 'terms' ? (
                  <FileCheck2 className="w-4 h-4 text-emerald-700 dark:text-emerald-400 shrink-0" />
                ) : (
                  <FileText className="w-4 h-4 text-emerald-700 dark:text-emerald-400 shrink-0" />
                )}
                <h2
                  id="legal-modal-title"
                  className="font-display text-base font-semibold text-slate-900 dark:text-slate-100 truncate"
                >
                  {modalTitle}
                </h2>
              </div>
              <button
                type="button"
                onClick={() => setActiveModal(null)}
                aria-label={t('imprint.close')}
                className="p-1.5 text-slate-400 dark:text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 rounded-lg cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="p-6 overflow-y-auto">
              <LegalMarkdown content={modalText} />
            </div>

            <div className="px-6 py-3.5 border-t border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-900/80 flex justify-end">
              <button
                type="button"
                onClick={() => setActiveModal(null)}
                className="px-4 py-2 text-xs font-semibold text-white bg-slate-900 dark:bg-slate-100 dark:text-slate-900 rounded-lg hover:bg-slate-800 dark:hover:bg-white transition-colors cursor-pointer"
              >
                {t('imprint.close')}
              </button>
            </div>
          </div>
        </div>
      )}
    </>
  );
};
