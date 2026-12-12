import axios from 'axios';
import { env } from '../config/env';

const STORAGE_TOKEN_KEY = 'tn_auth_token';
const STORAGE_USER_KEY = 'tn_auth_user';
const STORAGE_LOGIN_AT_KEY = 'tn_auth_login_at';

// Primary in-memory token store; sessionStorage is fallback when backend has no refresh cookie.
let memoryToken = null;
let handling401 = false;

export function setAuthToken(token) {
  memoryToken = token || null;
  try {
    if (token) {
      sessionStorage.setItem(STORAGE_TOKEN_KEY, token);
    } else {
      sessionStorage.removeItem(STORAGE_TOKEN_KEY);
    }
  } catch {
    // sessionStorage may be blocked in strict privacy contexts
  }
}

export function getAuthToken() {
  if (memoryToken) return memoryToken;
  try {
    const stored = sessionStorage.getItem(STORAGE_TOKEN_KEY);
    if (stored) {
      memoryToken = stored;
      return stored;
    }
  } catch {
    // ignore storage errors
  }
  return null;
}

export function clearStoredAuth() {
  memoryToken = null;
  try {
    sessionStorage.removeItem(STORAGE_TOKEN_KEY);
    sessionStorage.removeItem(STORAGE_USER_KEY);
    sessionStorage.removeItem(STORAGE_LOGIN_AT_KEY);
  } catch {
    // ignore storage errors
  }
}

/**
 * Shared Axios instance configured for the FastAPI backend.
 */
export const apiClient = axios.create({
  baseURL: env.apiBaseUrl,
  timeout: env.requestTimeoutMs,
  headers: {
    'Content-Type': 'application/json',
  },
});

apiClient.interceptors.request.use(
  (config) => {
    const token = getAuthToken();
    if (token) {
      config.headers = config.headers || {};
      config.headers.Authorization = `Bearer ${token}`;
    }
    return config;
  },
  (error) => Promise.reject(normalizeApiError(error))
);

apiClient.interceptors.response.use(
  (response) => response.data,
  (error) => {
    if (axios.isCancel(error) || error?.code === 'ERR_CANCELED') {
      return Promise.reject(error);
    }
    const normalized = normalizeApiError(error);
    const reqUrl = String(error?.config?.url || '');
    const isLoginAttempt = reqUrl.includes('/auth/login');

    if (normalized.status === 401 && !isLoginAttempt && !handling401) {
      handling401 = true;
      clearStoredAuth();
      if (typeof window !== 'undefined') {
        window.dispatchEvent(new CustomEvent('tn:unauthorized'));
        if (!window.location.pathname.startsWith('/login')) {
          const dest = `${window.location.pathname}${window.location.search}`;
          const nextParam = dest && dest !== '/' ? `&next=${encodeURIComponent(dest)}` : '';
          window.location.assign(`/login?reason=expired${nextParam}`);
        }
      }
      setTimeout(() => {
        handling401 = false;
      }, 250);
    }
    return Promise.reject(normalized);
  }
);

function parseFastApiDetail(detail) {
  if (typeof detail === 'string') {
    return { message: detail, fieldErrors: null };
  }
  if (Array.isArray(detail) && detail.length > 0) {
    const fieldErrors = {};
    const parts = [];
    for (const item of detail) {
      const loc = Array.isArray(item?.loc) ? item.loc.slice(1).join('.') : 'input';
      const msg = item?.msg || 'Invalid value';
      if (loc) fieldErrors[loc] = msg;
      parts.push(loc ? `${loc}: ${msg}` : msg);
    }
    return { message: parts.join('; '), fieldErrors };
  }
  return { message: null, fieldErrors: null };
}

export function normalizeApiError(error) {
  if (error && typeof error === 'object' && 'kind' in error && 'status' in error && 'message' in error) {
    return error;
  }

  if (!error?.response) {
    return {
      kind: 'network',
      status: 0,
      code: 'NETWORK_ERROR',
      message: error?.message || 'Unable to reach ThreatNexus backend API.',
      fieldErrors: null,
      details: null,
    };
  }

  const status = error.response.status;
  const data = error.response.data;
  const { message: detailMsg, fieldErrors } = parseFastApiDetail(data?.detail);

  let kind = 'server';
  let code = data?.code || 'API_ERROR';
  if (status === 401) {
    kind = 'unauthorized';
    code = data?.code || 'UNAUTHORIZED';
  } else if (status === 403) {
    kind = 'forbidden';
    code = data?.code || 'FORBIDDEN';
  } else if (status === 404) {
    kind = 'notfound';
    code = data?.code || 'NOT_FOUND';
  } else if (status === 400 || status === 422) {
    kind = 'validation';
    code = data?.code || 'VALIDATION_ERROR';
  }

  return {
    kind,
    status,
    code,
    message: detailMsg || data?.message || error?.message || 'Unexpected service error',
    fieldErrors,
    details: data?.details || null,
  };
}
