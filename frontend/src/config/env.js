/**
 * Environment configuration helper. Defaults strictly to mock mode when unset.
 */
export const env = {
  apiBaseUrl: import.meta.env.VITE_API_BASE_URL || '/api',
  useMocks: import.meta.env.VITE_USE_MOCKS !== 'false',
  requestTimeoutMs: 15000,
};
