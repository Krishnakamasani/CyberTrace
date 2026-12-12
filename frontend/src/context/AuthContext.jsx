import { createContext, useCallback, useContext, useEffect, useState } from 'react';
import { services } from '../services';
import { clearStoredAuth, getAuthToken, setAuthToken } from '../services/api';
import { useToast } from './ToastContext';

const AuthContext = createContext(null);

const USER_KEY = 'tn_auth_user';
const LOGIN_AT_KEY = 'tn_auth_login_at';

function decodeJwtPayload(token) {
  try {
    const parts = String(token || '').split('.');
    if (parts.length < 2) return null;
    const base64 = parts[1].replace(/-/g, '+').replace(/_/g, '/');
    return JSON.parse(atob(base64));
  } catch {
    return null;
  }
}

function readInitialSession() {
  try {
    const token = getAuthToken();
    const userRaw = sessionStorage.getItem(USER_KEY);
    const loginAt = sessionStorage.getItem(LOGIN_AT_KEY);
    if (!token || !userRaw) return { user: null, token: null, loginAt: null, exp: null };
    const payload = decodeJwtPayload(token);
    if (!payload?.exp || payload.exp * 1000 <= Date.now()) {
      clearStoredAuth();
      return { user: null, token: null, loginAt: null, exp: null };
    }
    setAuthToken(token);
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
 * AuthContext holds JWT session state in memory with sessionStorage fallback.
 * Note: UI RBAC gating is convenience only; the FastAPI backend enforces RBAC server-side.
 */
export function AuthProvider({ children }) {
  const { addToast } = useToast();
  const [session, setSession] = useState(readInitialSession);
  const [status, setStatus] = useState(session.user ? 'authenticated' : 'unauthenticated');

  const clearSession = useCallback(() => {
    clearStoredAuth();
    setSession({ user: null, token: null, loginAt: null, exp: null });
    setStatus('unauthenticated');
  }, []);

  useEffect(() => {
    const onUnauthorized = () => {
      clearSession();
    };
    window.addEventListener('tn:unauthorized', onUnauthorized);
    return () => window.removeEventListener('tn:unauthorized', onUnauthorized);
  }, [clearSession]);

  const login = useCallback(async ({ email, password }) => {
    setStatus('loading');
    try {
      const res = await services.auth.login({ email, password });
      const payload = decodeJwtPayload(res.token);
      const exp = payload?.exp
        ? payload.exp * 1000
        : res.expiresAt
          ? new Date(res.expiresAt).getTime()
          : Date.now() + 4 * 3600 * 1000;
      setAuthToken(res.token);
      try {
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
      // still clear client session even if API is unreachable
    }
    clearSession();
  }, [clearSession, session.user]);

  useEffect(() => {
    if (!session.exp) return undefined;
    const msLeft = session.exp - Date.now();
    if (msLeft <= 0) {
      const immediateTimer = setTimeout(() => {
        clearSession();
        addToast({ title: 'Session Expired', message: 'Your JWT session expired. Please sign in again.', tone: 'warning' });
      }, 0);
      return () => clearTimeout(immediateTimer);
    }
    const timer = setTimeout(() => {
      clearSession();
      addToast({ title: 'Session Expired', message: 'Your JWT session expired. Please sign in again.', tone: 'warning' });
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
