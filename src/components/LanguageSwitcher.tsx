import React from 'react';
import { Globe } from 'lucide-react';
import { useI18n } from '../lib/i18n';

interface LanguageSwitcherProps {
  compact?: boolean;
  className?: string;
}

export const LanguageSwitcher: React.FC<LanguageSwitcherProps> = ({
  compact = false,
  className = '',
}) => {
  const {
    languageSetting,
    detectedBrowserLanguage,
    availableLocales,
    setLanguage,
    t,
  } = useI18n();

  const detectedMeta = availableLocales.find((l) => l.code === detectedBrowserLanguage);
  const detectedLabel = detectedMeta?.nativeName || detectedBrowserLanguage.toUpperCase();

  return (
    <div className={`inline-flex items-center gap-1.5 ${className}`}>
      <Globe className="w-3.5 h-3.5 text-slate-500 shrink-0" aria-hidden="true" />
      <select
        value={languageSetting}
        onChange={(e) => setLanguage(e.target.value)}
        aria-label={t('language.label')}
        className={`bg-white border border-slate-200 rounded-lg text-slate-700 hover:bg-slate-50 focus:outline-none focus:border-emerald-700 cursor-pointer transition-colors ${
          compact ? 'px-2 py-1 text-xs font-medium' : 'px-2.5 py-1.5 text-xs font-medium w-full'
        }`}
      >
        <option value="auto">
          {t('language.auto', { detected: detectedLabel })}
        </option>
        {availableLocales.map((locale) => (
          <option key={locale.code} value={locale.code}>
            {locale.nativeName} ({locale.code.toUpperCase()})
          </option>
        ))}
      </select>
    </div>
  );
};
