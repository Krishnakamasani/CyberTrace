import { env } from '../config/env';
import { mockServices } from './mockServices';
import { realServices } from './realServices';

/**
 * Unified service facade.
 * Uses real FastAPI backend by default; demo mode requires VITE_USE_DEMO_DATA=true in dev.
 */
export const services = env.useDemoData ? mockServices : realServices;
export { realtimeAlerts } from './realtime';
