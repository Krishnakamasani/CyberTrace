import { env } from '../config/env';
import { getAuthToken } from './api';

/**
 * Authenticated WebSocket real-time alert client (GAP-001).
 * Security: Sends JWT via first-message JSON auth after open (never in URL query string).
 * Supports exponential backoff reconnect and stops immediately on 4401/4403 auth close codes.
 */
class RealtimeChannel extends EventTarget {
  constructor() {
    super();
    this._state = env.useDemoData ? 'simulated' : 'offline';
    this._socket = null;
    this._timer = null;
    this._reconnectTimer = null;
    this._attempt = 0;
    this._stopped = true;
    this._seq = 0;
  }

  get state() {
    return this._state;
  }

  get supported() {
    return typeof window !== 'undefined' && typeof window.WebSocket === 'function';
  }

  _resolveWsUrl() {
    if (env.wsUrl) return env.wsUrl;
    if (typeof window === 'undefined') return '';
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const base = env.apiBaseUrl.startsWith('http')
      ? env.apiBaseUrl.replace(/^http/, 'ws')
      : `${proto}//${window.location.host}${env.apiBaseUrl}`;
    return `${base.replace(/\/+$/, '')}/ws/alerts`;
  }

  _setState(next) {
    this._state = next;
    this.dispatchEvent(new CustomEvent('status', { detail: next }));
  }

  _connectLive() {
    if (this._stopped || typeof window === 'undefined' || typeof window.WebSocket !== 'function') {
      return;
    }
    const token = getAuthToken();
    const wsUrl = this._resolveWsUrl();
    if (!token || !wsUrl) {
      this._setState('offline');
      return;
    }

    this._setState('connecting');
    try {
      const ws = new window.WebSocket(wsUrl);
      this._socket = ws;

      ws.addEventListener('open', () => {
        this._attempt = 0;
        ws.send(JSON.stringify({ type: 'auth', token }));
      });

      ws.addEventListener('message', (evt) => {
        try {
          const msg = JSON.parse(evt.data);
          if (msg?.event_type === 'auth_ok') {
            this._setState('connected');
            return;
          }
          if (msg?.event_type === 'heartbeat') {
            return;
          }
          this.dispatchEvent(
            new CustomEvent('alert', {
              detail: {
                id: `RT-${Date.now()}-${(this._seq += 1)}`,
                title:
                  msg?.payload?.title ||
                  msg?.payload?.normalized_value ||
                  msg?.payload?.incident_id ||
                  `Live ${msg?.event_type || 'event'}`,
                severity: msg?.payload?.severity || msg?.payload?.risk_level || 'HIGH',
                iocValue: msg?.payload?.normalized_value || '',
                incidentId: msg?.payload?.incident_id || '',
                timestamp: msg?.timestamp || new Date().toISOString(),
                isSimulated: false,
                read: false,
                raw: msg,
              },
            })
          );
        } catch {
          // ignore malformed frames
        }
      });

      ws.addEventListener('close', (evt) => {
        this._socket = null;
        if (this._stopped) {
          this._setState('offline');
          return;
        }
        // Stop reconnecting on explicit auth/permission failures
        if (evt.code === 4401 || evt.code === 4403) {
          this._setState('offline');
          return;
        }
        this._scheduleReconnect();
      });

      ws.addEventListener('error', () => {
        // close event handles reconnect backoff
      });
    } catch {
      this._scheduleReconnect();
    }
  }

  _scheduleReconnect() {
    if (this._stopped || this._reconnectTimer) return;
    this._attempt += 1;
    const delayMs = Math.min(30000, 1000 * 2 ** Math.min(5, this._attempt - 1));
    this._setState('reconnecting');
    this._reconnectTimer = setTimeout(() => {
      this._reconnectTimer = null;
      this._connectLive();
    }, delayMs);
  }

  start() {
    if (typeof window === 'undefined') return;
    this._stopped = false;
    if (env.useDemoData) {
      this._setState('simulated');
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

    this._connectLive();
  }

  stop() {
    this._stopped = true;
    if (this._timer) {
      clearInterval(this._timer);
      this._timer = null;
    }
    if (this._reconnectTimer) {
      clearTimeout(this._reconnectTimer);
      this._reconnectTimer = null;
    }
    if (this._socket) {
      try {
        this._socket.close(1000, 'Client closed');
      } catch {
        // ignore close errors
      }
      this._socket = null;
    }
    this._setState('offline');
  }
}

export const realtimeAlerts = new RealtimeChannel();
