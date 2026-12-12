import { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { services } from '../services';
import { useToast } from './ToastContext';

const AuthContext = createContext(null);

const TOKEN_KEY = 'tn_auth_token';
const USER_KEY = 'tn_auth_user';
const LOGIN_AT_KEY = 'tn_auth_login_at';

function decodeJwtPayload(token) {
  try {
    const parts = String(token || '').split('.');
    if (parts.length < 2) return null;
    return JSON.parse(atob(parts[1]));
  } catch {
    return null;
  }
}

function readInitialSession() {
  try {
    const token = sessionStorage.getItem(TOKEN_KEY);
    const userRaw = sessionStorage.getItem(USER_KEY);
    const loginAt = sessionStorage.getItem(LOGIN_AT_KEY);
    if (!token || !userRaw) return { user: null, token: null, loginAt: null, exp: null };
    const payload = decodeJwtPayload(token);
    if (!payload?.exp || payload.exp * 1000 <= Date.now()) {
      sessionStorage.removeItem(TOKEN_KEY);
      sessionStorage.removeItem(USER_KEY);
      sessionStorage.removeItem(LOGIN_AT_KEY);
      return { user: null, token: null, loginAt: null, exp: null };
    }
    return {
      user: JSON.parse(userRaw),
      token,
      loginAt,
      exp: payload.exp * 1000,
    };
  } catch {
    return { user: null, token: null, loginAt: null, exp: null };
  }
}

/**
 * AuthContext holds demo JWT-shaped session state.
 * Note: UI RBAC gating is convenience only; the real FastAPI backend MUST enforce RBAC server-side (§7.3).
 */
export function AuthProvider({ children }) {
  const { addToast } = useToast();
  const [session, setSession] = useState(readInitialSession);
  const [status, setStatus] = useState(session.user ? 'authenticated' : 'unauthenticated');

  const clearSession = useCallback(() => {
    try {
      sessionStorage.removeItem(TOKEN_KEY);
      sessionStorage.removeItem(USER_KEY);
      sessionStorage.removeItem(LOGIN_AT_KEY);
    } catch {
      // ignore storage errors
    }
    setSession({ user: null, token: null, loginAt: null, exp: null });
    setStatus('unauthenticated');
  }, []);

  const login = useCallback(async ({ email, password }) => {
    setStatus('loading');
    try {
      const res = await services.auth.login({ email, password });
      const payload = decodeJwtPayload(res.token);
      const exp = payload?.exp ? payload.exp * 1000 : Date.now() + 4 * 3600 * 1000;
      try {
        sessionStorage.setItem(TOKEN_KEY, res.token);
        sessionStorage.setItem(USER_KEY, JSON.stringify(res.user));
        sessionStorage.setItem(LOGIN_AT_KEY, res.loginAt);
      } catch {
        // ignore storage errors
      }
      setSession({ user: res.user, token: res.token, loginAt: res.loginAt, exp });
      setStatus('authenticated');
      return res.user;
    } catch (err) {
      setStatus('unauthenticated');
      throw err;
    }
  }, []);

  const logout = useCallback(async () => {
    try {
      await services.auth.logout(session.user);
    } catch {
      // still clear client session even if mock error toggle is on
    }
    clearSession();
  }, [clearSession, session.user]);

  // Auto-logout when demo JWT expires
  useEffect(() => {
    if (!session.exp) return undefined;
    const msLeft = session.exp - Date.now();
    if (msLeft <= 0) {
      const immediateTimer = setTimeout(() => {
        clearSession();
        addToast({ title: 'Session Expired', message: 'Your demo JWT session expired. Please sign in again.', tone: 'warning' });
      }, 0);
      return () => clearTimeout(immediateTimer);
    }
    const timer = setTimeout(() => {
      clearSession();
      addToast({ title: 'Session Expired', message: 'Your demo JWT session expired. Please sign in again.', tone: 'warning' });
    }, msLeft);
    return () => clearTimeout(timer);
  }, [session.exp, clearSession, addToast]);

  return (
    <AuthContext.Provider
      value={{
        user: session.user,
        token: session.token,
        loginAt: session.loginAt,
        expiresAt: session.exp,
        status,
        isAuthenticated: Boolean(session.user && session.token),
        login,
        logout,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used within AuthProvider');
  return ctx;
}
