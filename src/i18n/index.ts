import {
  createContext,
  createElement,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";

import en from "./en.json";
import ru from "./ru.json";

export type Locale = "ru" | "en";
export type TranslationKey = keyof typeof ru;
export type TranslationParams = Readonly<Record<string, string | number>>;

const DICTIONARIES: Record<Locale, Record<TranslationKey, string>> = {
  ru,
  en,
};

export interface I18nContextValue {
  locale: Locale;
  setLocale: (locale: Locale) => void;
  toggleLocale: () => void;
  t: (key: TranslationKey, params?: TranslationParams) => string;
}

const I18nContext = createContext<I18nContextValue | null>(null);

export interface I18nProviderProps {
  initialLocale?: Locale;
  children: ReactNode;
}

export function I18nProvider({
  initialLocale = "ru",
  children,
}: I18nProviderProps) {
  const [locale, setLocale] = useState<Locale>(initialLocale);

  useEffect(() => {
    document.documentElement.lang = locale;
  }, [locale]);

  const toggleLocale = useCallback(() => {
    setLocale((prev) => (prev === "ru" ? "en" : "ru"));
  }, []);

  const t = useCallback(
    (key: TranslationKey, params?: TranslationParams): string => {
      const template = DICTIONARIES[locale][key];
      if (params === undefined) {
        return template;
      }
      return template.replace(/\{(\w+)\}/g, (match, token: string) => {
        if (!Object.hasOwn(params, token)) {
          return match;
        }
        return String(params[token]);
      });
    },
    [locale],
  );

  const value = useMemo<I18nContextValue>(
    () => ({ locale, setLocale, toggleLocale, t }),
    [locale, toggleLocale, t],
  );

  return createElement(I18nContext.Provider, { value }, children);
}

export function useI18n(): I18nContextValue {
  const ctx = useContext(I18nContext);
  if (ctx === null) {
    throw new Error("useI18n must be used inside <I18nProvider>");
  }
  return ctx;
}
