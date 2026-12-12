/**
 * Environment configuration helper.
 * Defaults strictly to real FastAPI backend data (VITE_USE_DEMO_DATA=false).
 */
const rawBase = (import.meta.env.VITE_API_BASE_URL || '/api').replace(/\/+$/, '');

export const env = {
  apiBaseUrl: rawBase,
  wsUrl: import.meta.env.VITE_WS_URL || '',
  useDemoData: import.meta.env.VITE_USE_DEMO_DATA === 'true' && !import.meta.env.PROD,
  requestTimeoutMs: 15000,
};
