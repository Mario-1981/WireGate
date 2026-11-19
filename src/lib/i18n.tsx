import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import { formatLocalizedDate } from './wireguard';

export interface LocaleMeta {
  code: string;
  name: string;
  nativeName: string;
  dateLocale: string;
  source: 'builtin' | 'custom';
}

type TranslationTree = Record<string, unknown>;

interface LocaleBundle {
  meta: LocaleMeta;
  messages: Record<string, string>;
  raw: TranslationTree;
}

const STORAGE_KEY = 'wiregate_language';

function flattenMessages(obj: TranslationTree, prefix = '', out: Record<string, string> = {}): Record<string, string> {
  for (const [key, value] of Object.entries(obj)) {
    if (key === '_meta') continue;
    const fullKey = prefix ? `${prefix}.${key}` : key;
    if (typeof value === 'string') {
      out[fullKey] = value;
    } else if (value && typeof value === 'object' && !Array.isArray(value)) {
      flattenMessages(value as TranslationTree, fullKey, out);
    }
  }
  return out;
}

function parseBundle(
  fallbackCode: string,
  raw: TranslationTree,
  source: 'builtin' | 'custom'
): LocaleBundle {
  const metaObj = (raw._meta && typeof raw._meta === 'object' ? raw._meta : {}) as Partial<LocaleMeta>;
  const code = (metaObj.code || fallbackCode).trim().toLowerCase();
  const nativeName = (metaObj.nativeName || metaObj.name || code.toUpperCase()).trim();
  const name = (metaObj.name || nativeName).trim();
  const dateLocale = (metaObj.dateLocale || code).trim();
  return {
    meta: { code, name, nativeName, dateLocale, source },
    messages: flattenMessages(raw),
    raw,
  };
}

// Automatically discover all built-in JSON language files in src/locales/*.json.
// Adding a new language in source requires only dropping a new <lang>.json file here.
const builtinModules = import.meta.glob('../locales/*.json', { eager: true }) as Record<
  string,
  { default?: TranslationTree } | TranslationTree
>;

function loadBuiltinBundles(): Record<string, LocaleBundle> {
  const bundles: Record<string, LocaleBundle> = {};
  for (const [filePath, mod] of Object.entries(builtinModules)) {
    const match = filePath.match(/\/([^/]+)\.json$/i);
    if (!match) continue;
    const fileCode = match[1].toLowerCase();
    const raw = ((mod as { default?: TranslationTree }).default || mod) as TranslationTree;
    if (raw && typeof raw === 'object') {
      const bundle = parseBundle(fileCode, raw, 'builtin');
      bundles[bundle.meta.code] = bundle;
    }
  }
  return bundles;
}

const BUILTIN_BUNDLES = loadBuiltinBundles();

function detectBrowserLocale(availableCodes: string[]): string {
  const fallback = availableCodes.includes('en')
    ? 'en'
    : availableCodes.includes('de')
      ? 'de'
      : availableCodes[0] || 'en';

  if (typeof navigator === 'undefined') return fallback;

  const candidates = Array.isArray(navigator.languages) && navigator.languages.length > 0
    ? navigator.languages
    : [navigator.language].filter(Boolean);

  for (const rawLang of candidates) {
    const normalized = rawLang.trim().toLowerCase();
    if (!normalized) continue;
    if (availableCodes.includes(normalized)) return normalized;
    const base = normalized.split('-')[0];
    if (availableCodes.includes(base)) return base;
  }

  return fallback;
}

function getStoredLanguageSetting(): string {
  try {
    const stored = localStorage.getItem(STORAGE_KEY);
    return stored && stored.trim() ? stored.trim().toLowerCase() : 'auto';
  } catch {
    return 'auto';
  }
}

function interpolate(template: string, params?: Record<string, string | number>): string {
  if (!params) return template;
  return template.replace(/\{\{(\w+)\}\}/g, (_match, key: string) => {
    const val = params[key];
    return val === undefined || val === null ? `{{${key}}}` : String(val);
  });
}

let activeTranslateFn: (key: string, params?: Record<string, string | number>) => string = (
  key,
  params
) => {
  const fallbackCode = detectBrowserLocale(Object.keys(BUILTIN_BUNDLES));
  const msg =
    BUILTIN_BUNDLES[fallbackCode]?.messages[key] ??
    BUILTIN_BUNDLES.en?.messages[key] ??
    BUILTIN_BUNDLES.de?.messages[key] ??
    key;
  return interpolate(msg, params);
};

export function translateStatic(key: string, params?: Record<string, string | number>): string {
  return activeTranslateFn(key, params);
}

interface I18nContextValue {
  languageSetting: string;
  resolvedLanguage: string;
  detectedBrowserLanguage: string;
  dateLocale: string;
  availableLocales: LocaleMeta[];
  customLocalesDir: string;
  setLanguage: (code: string) => void;
  t: (key: string, params?: Record<string, string | number>) => string;
  formatDate: (input: string | Date | { toDate?: () => Date } | null | undefined) => string;
  reloadLocales: () => Promise<number>;
  getRawLocaleJson: (code: string) => string;
}

const I18nContext = createContext<I18nContextValue | null>(null);

export const I18nProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [bundles, setBundles] = useState<Record<string, LocaleBundle>>(() => ({
    ...BUILTIN_BUNDLES,
  }));
  const [customLocalesDir, setCustomLocalesDir] = useState('./data/locales');
  const [languageSetting, setLanguageSetting] = useState<string>(() => getStoredLanguageSetting());

  const reloadLocales = useCallback(async (): Promise<number> => {
    const next: Record<string, LocaleBundle> = { ...BUILTIN_BUNDLES };
    try {
      const res = await fetch('/api/locales');
      if (res.ok) {
        const data = (await res.json()) as {
          localesDir?: string;
          locales?: Array<{ code: string; content: TranslationTree }>;
        };
        if (data.localesDir) {
          setCustomLocalesDir(data.localesDir);
        }
        if (Array.isArray(data.locales)) {
          for (const item of data.locales) {
            if (item && typeof item.code === 'string' && item.content && typeof item.content === 'object') {
              const bundle = parseBundle(item.code, item.content, 'custom');
              next[bundle.meta.code] = bundle;
            }
          }
        }
      }
    } catch {
      // Keep built-in bundles if runtime locale endpoint is temporarily unavailable
    }
    setBundles(next);
    return Object.keys(next).length;
  }, []);

  useEffect(() => {
    void reloadLocales();
  }, [reloadLocales]);

  const availableCodes = useMemo(() => Object.keys(bundles).sort(), [bundles]);
  const detectedBrowserLanguage = useMemo(
    () => detectBrowserLocale(availableCodes),
    [availableCodes]
  );

  const resolvedLanguage = useMemo(() => {
    if (languageSetting === 'auto') {
      return detectedBrowserLanguage;
    }
    if (bundles[languageSetting]) {
      return languageSetting;
    }
    return detectedBrowserLanguage;
  }, [bundles, detectedBrowserLanguage, languageSetting]);

  const availableLocales = useMemo(
    () =>
      Object.values(bundles)
        .map((b) => b.meta)
        .sort((a, b) => a.nativeName.localeCompare(b.nativeName)),
    [bundles]
  );

  const dateLocale = bundles[resolvedLanguage]?.meta.dateLocale || resolvedLanguage;

  const setLanguage = useCallback((code: string) => {
    const clean = code.trim().toLowerCase() || 'auto';
    setLanguageSetting(clean);
    try {
      localStorage.setItem(STORAGE_KEY, clean);
    } catch {
      // Ignore storage errors
    }
  }, []);

  const t = useCallback(
    (key: string, params?: Record<string, string | number>): string => {
      const template =
        bundles[resolvedLanguage]?.messages[key] ??
        bundles.en?.messages[key] ??
        bundles.de?.messages[key] ??
        key;
      return interpolate(template, params);
    },
    [bundles, resolvedLanguage]
  );

  const formatDate = useCallback(
    (input: string | Date | { toDate?: () => Date } | null | undefined) =>
      formatLocalizedDate(input, dateLocale),
    [dateLocale]
  );

  const getRawLocaleJson = useCallback(
    (code: string) => {
      const bundle = bundles[code] || bundles.en || bundles.de;
      return bundle ? `${JSON.stringify(bundle.raw, null, 2)}\n` : '{}\n';
    },
    [bundles]
  );

  useEffect(() => {
    activeTranslateFn = t;
    if (typeof document !== 'undefined') {
      document.documentElement.lang = resolvedLanguage;
      const pageTitle = t('app.pageTitle');
      if (pageTitle && pageTitle !== 'app.pageTitle') {
        document.title = pageTitle;
      }
    }
  }, [resolvedLanguage, t]);

  const value = useMemo<I18nContextValue>(
    () => ({
      languageSetting,
      resolvedLanguage,
      detectedBrowserLanguage,
      dateLocale,
      availableLocales,
      customLocalesDir,
      setLanguage,
      t,
      formatDate,
      reloadLocales,
      getRawLocaleJson,
    }),
    [
      languageSetting,
      resolvedLanguage,
      detectedBrowserLanguage,
      dateLocale,
      availableLocales,
      customLocalesDir,
      setLanguage,
      t,
      formatDate,
      reloadLocales,
      getRawLocaleJson,
    ]
  );

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
};

export function useI18n(): I18nContextValue {
  const ctx = useContext(I18nContext);
  if (!ctx) {
    throw new Error('useI18n must be used within an I18nProvider');
  }
  return ctx;
}
