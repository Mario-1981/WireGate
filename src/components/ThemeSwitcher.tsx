import React from 'react';
import { Monitor, Moon, Sun } from 'lucide-react';
import { useI18n } from '../lib/i18n';
import { useTheme, type ThemePreference } from '../lib/theme';

interface ThemeSwitcherProps {
  compact?: boolean;
  className?: string;
}

export const ThemeSwitcher: React.FC<ThemeSwitcherProps> = ({
  compact = false,
  className = '',
}) => {
  const { theme, setTheme } = useTheme();
  const { t } = useI18n();

  const options: Array<{
    value: ThemePreference;
    label: string;
    icon: React.ReactNode;
  }> = [
    {
      value: 'light',
      label: t('theme.light'),
      icon: <Sun className="w-3.5 h-3.5 shrink-0" />,
    },
    {
      value: 'dark',
      label: t('theme.dark'),
      icon: <Moon className="w-3.5 h-3.5 shrink-0" />,
    },
    {
      value: 'system',
      label: t('theme.system'),
      icon: <Monitor className="w-3.5 h-3.5 shrink-0" />,
    },
  ];

  if (compact) {
    return (
      <div
        role="group"
        aria-label={t('theme.label')}
        className={`inline-flex items-center p-0.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-700 ${className}`}
      >
        {options.map((opt) => {
          const active = theme === opt.value;
          return (
            <button
              key={opt.value}
              type="button"
              onClick={() => setTheme(opt.value)}
              title={opt.label}
              aria-label={opt.label}
              aria-pressed={active}
              className={`p-1.5 rounded-md transition-colors cursor-pointer ${
                active
                  ? 'bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-900'
                  : 'text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
              }`}
            >
              {opt.icon}
            </button>
          );
        })}
      </div>
    );
  }

  return (
    <div
      role="group"
      aria-label={t('theme.label')}
      className={`grid grid-cols-3 gap-0.5 p-0.5 rounded-lg bg-slate-100 dark:bg-slate-800 border border-slate-200 dark:border-slate-700 ${className}`}
    >
      {options.map((opt) => {
        const active = theme === opt.value;
        return (
          <button
            key={opt.value}
            type="button"
            onClick={() => setTheme(opt.value)}
            title={opt.label}
            aria-pressed={active}
            className={`inline-flex items-center justify-center gap-1.5 px-2 py-1 text-[11px] font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap ${
              active
                ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-900 dark:text-slate-100'
                : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100'
            }`}
          >
            {opt.icon}
            <span className="truncate">{opt.label}</span>
          </button>
        );
      })}
    </div>
  );
};
