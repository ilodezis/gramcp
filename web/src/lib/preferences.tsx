import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import { translate, type I18nKey, type Lang } from "../i18n";

export type ThemeMode = "system" | "light" | "dark";

const LANG_KEY = "gramcp_lang";
const THEME_KEY = "gramcp_theme";

function safeGet(key: string): string | null {
  try {
    return window.localStorage.getItem(key);
  } catch {
    return null;
  }
}

function safeSet(key: string, val: string): void {
  try {
    window.localStorage.setItem(key, val);
  } catch {
    // Ignore storage errors under strict browser privacy settings.
  }
}

function safeRemove(key: string): void {
  try {
    window.localStorage.removeItem(key);
  } catch {
    // Ignore storage errors.
  }
}

export function normalizeLang(raw: string | null): Lang {
  return raw === "ru" ? "ru" : "en";
}

export function normalizeTheme(raw: string | null): ThemeMode {
  return raw === "light" || raw === "dark" ? raw : "system";
}

function applyThemeToDocument(theme: ThemeMode): void {
  const meta = document.querySelector('meta[name="color-scheme"]');
  if (theme === "light") {
    meta?.setAttribute("content", "light");
    document.documentElement.dataset.theme = "light";
  } else if (theme === "dark") {
    meta?.setAttribute("content", "dark");
    document.documentElement.dataset.theme = "dark";
  } else {
    meta?.setAttribute("content", "light dark");
    delete document.documentElement.dataset.theme;
  }
}

interface PreferencesContextValue {
  lang: Lang;
  theme: ThemeMode;
  setLang: (next: Lang) => void;
  setTheme: (next: ThemeMode) => void;
  t: (key: I18nKey, vars?: Record<string, string | number>) => string;
}

const PreferencesContext = createContext<PreferencesContextValue | null>(null);

export function PreferencesProvider({ children }: { children: ReactNode }) {
  const [lang, setLangState] = useState<Lang>(() => normalizeLang(safeGet(LANG_KEY)));
  const [theme, setThemeState] = useState<ThemeMode>(() => normalizeTheme(safeGet(THEME_KEY)));

  useEffect(() => {
    document.documentElement.lang = lang;
  }, [lang]);

  useEffect(() => {
    applyThemeToDocument(theme);
  }, [theme]);

  useEffect(() => {
    function onStorage(e: StorageEvent) {
      if (e.key === LANG_KEY) setLangState(normalizeLang(e.newValue));
      else if (e.key === THEME_KEY) setThemeState(normalizeTheme(e.newValue));
    }
    window.addEventListener("storage", onStorage);
    return () => window.removeEventListener("storage", onStorage);
  }, []);

  const setLang = useCallback((next: Lang) => {
    const normalized = normalizeLang(next);
    safeSet(LANG_KEY, normalized);
    setLangState(normalized);
  }, []);

  const setTheme = useCallback((next: ThemeMode) => {
    const normalized = normalizeTheme(next);
    if (normalized === "system") safeRemove(THEME_KEY);
    else safeSet(THEME_KEY, normalized);
    setThemeState(normalized);
  }, []);

  const t = useCallback(
    (key: I18nKey, vars?: Record<string, string | number>) => translate(lang, key, vars),
    [lang],
  );

  const value = useMemo(
    () => ({ lang, theme, setLang, setTheme, t }),
    [lang, theme, setLang, setTheme, t],
  );

  return <PreferencesContext.Provider value={value}>{children}</PreferencesContext.Provider>;
}

export function usePreferences(): PreferencesContextValue {
  const ctx = useContext(PreferencesContext);
  if (!ctx) {
    throw new Error("usePreferences must be used within PreferencesProvider");
  }
  return ctx;
}
