import axios from 'axios';
import { env } from '../config/env';

const STORAGE_TOKEN_KEY = 'tn_auth_token';

/**
 * Shared Axios instance configured for the future FastAPI backend (§7.1).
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
    try {
      const token = sessionStorage.getItem(STORAGE_TOKEN_KEY);
      if (token) {
        config.headers.Authorization = `Bearer ${token}`;
      }
    } catch {
      // sessionStorage may be blocked in strict privacy contexts
    }
    return config;
  },
  (error) => Promise.reject(normalizeApiError(error))
);

apiClient.interceptors.response.use(
  (response) => response.data,
  (error) => {
    const normalized = normalizeApiError(error);
    if (normalized.status === 401 && typeof window !== 'undefined') {
      try {
        sessionStorage.removeItem(STORAGE_TOKEN_KEY);
        sessionStorage.removeItem('tn_auth_user');
      } catch {
        // ignore storage errors
      }
      if (!window.location.pathname.startsWith('/login')) {
        window.location.assign('/login?reason=expired');
      }
    }
    return Promise.reject(normalized);
  }
);

export function normalizeApiError(error) {
  if (error && typeof error === 'object' && 'status' in error && 'code' in error && 'message' in error) {
    return error;
  }
  const status = error?.response?.status ?? 500;
  const data = error?.response?.data;
  return {
    status,
    code: data?.code || (status === 401 ? 'UNAUTHORIZED' : status === 403 ? 'FORBIDDEN' : 'API_ERROR'),
    message: data?.detail || data?.message || error?.message || 'Unexpected service error',
    details: data?.details || null,
  };
}
