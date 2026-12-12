import { env } from '../config/env';

/**
 * Real-time channel interface.
 * Backend currently exposes no WebSocket/SSE route (GAP-001).
 * In live mode this stays cleanly offline/no-op with zero fake setInterval alerts.
 */
class RealtimeChannel extends EventTarget {
  constructor() {
    super();
    this._state = env.useDemoData ? 'simulated' : 'offline';
    this._socket = null;
    this._timer = null;
    this._seq = 0;
  }

  get state() {
    return this._state;
  }

  get supported() {
    return Boolean(env.wsUrl);
  }

  start() {
    if (typeof window === 'undefined') return;
    if (env.useDemoData) {
      this._state = 'simulated';
      this.dispatchEvent(new CustomEvent('status', { detail: this._state }));
      if (!this._timer) {
        this._timer = setInterval(() => {
          this._seq += 1;
          this.dispatchEvent(
            new CustomEvent('alert', {
              detail: {
                id: `RT-SIM-${String(this._seq).padStart(4, '0')}`,
                title: 'Simulated telemetry beacon pulse on FINANCE-WKS-07 -> 185.234.72.19',
                severity: 'CRITICAL',
                iocValue: '185.234.72.19',
                incidentId: 'INC-2026-0042',
                timestamp: new Date().toISOString(),
                isSimulated: true,
                read: false,
              },
            })
          );
        }, 45000);
      }
      return;
    }

    // No backend WS endpoint exists yet (GAP-001) unless VITE_WS_URL is explicitly configured.
    this._state = 'offline';
    this.dispatchEvent(new CustomEvent('status', { detail: this._state }));
  }

  stop() {
    if (this._timer) {
      clearInterval(this._timer);
      this._timer = null;
    }
    if (this._socket) {
      try {
        this._socket.close();
      } catch {
        // ignore close errors
      }
      this._socket = null;
    }
    this._state = 'offline';
  }
}

export const realtimeAlerts = new RealtimeChannel();
