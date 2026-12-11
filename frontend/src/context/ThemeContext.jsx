import { createContext, useCallback, useContext, useEffect, useState } from 'react';

const ThemeContext = createContext(null);
const THEME_KEY = 'tn_theme_mode';
const UTC_KEY = 'tn_utc_timestamps';

function readStorage(key, fallback) {
  try {
    const val = localStorage.getItem(key);
    return val ?? fallback;
  } catch {
    return fallback;
  }
}

export function ThemeProvider({ children }) {
  const [theme, setThemeState] = useState(() => readStorage(THEME_KEY, 'dark'));
  const [useUtc, setUseUtcState] = useState(() => readStorage(UTC_KEY, 'false') === 'true');

  const resolveEffectiveTheme = useCallback((mode) => {
    if (mode === 'system') {
      try {
        return window.matchMedia?.('(prefers-color-scheme: light)').matches ? 'dim' : 'dark';
      } catch {
        return 'dark';
      }
    }
    return mode === 'dim' ? 'dim' : 'dark';
  }, []);

  useEffect(() => {
    const effective = resolveEffectiveTheme(theme);
    document.documentElement.setAttribute('data-theme', effective);
  }, [theme, resolveEffectiveTheme]);

  const setTheme = useCallback((nextTheme) => {
    setThemeState(nextTheme);
    try {
      localStorage.setItem(THEME_KEY, nextTheme);
    } catch {
      // ignore storage errors
    }
  }, []);

  const setUseUtc = useCallback((nextUtc) => {
    setUseUtcState(Boolean(nextUtc));
    try {
      localStorage.setItem(UTC_KEY, String(Boolean(nextUtc)));
    } catch {
      // ignore storage errors
    }
  }, []);

  return (
    <ThemeContext.Provider value={{ theme, setTheme, effectiveTheme: resolveEffectiveTheme(theme), useUtc, setUseUtc }}>
      {children}
    </ThemeContext.Provider>
  );
}

export function useTheme() {
  const ctx = useContext(ThemeContext);
  if (!ctx) throw new Error('useTheme must be used within ThemeProvider');
  return ctx;
}
