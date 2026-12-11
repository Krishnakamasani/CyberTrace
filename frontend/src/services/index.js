import { env } from '../config/env';
import { mockServices } from './mockServices';

/**
 * Unified service facade (§7.2).
 * Currently resolves to mockServices; set VITE_USE_MOCKS=false when wiring the FastAPI backend.
 */
export const services = env.useMocks ? mockServices : mockServices;
export { realtimeAlerts } from './realtime';
