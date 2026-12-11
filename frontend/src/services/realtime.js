/**
 * EventTarget-based real-time alert channel (§15).
 * Designed so a native WebSocket client can replace the simulated emitter later.
 */
class RealtimeAlertBus extends EventTarget {
  constructor() {
    super();
    this._timer = null;
    this._seq = 0;
  }

  start() {
    if (this._timer || typeof window === 'undefined') return;
    this._timer = setInterval(() => {
      this._seq += 1;
      const alert = {
        id: `RT-SIM-${String(this._seq).padStart(4, '0')}`,
        title: 'Simulated telemetry beacon pulse on FINANCE-WKS-07 → 185.234.72.19',
        severity: 'CRITICAL',
        iocValue: '185.234.72.19',
        incidentId: 'INC-2026-0042',
        timestamp: new Date().toISOString(),
        isSimulated: true,
        read: false,
      };
      this.dispatchEvent(new CustomEvent('alert', { detail: alert }));
    }, 45000);
  }

  stop() {
    if (this._timer) {
      clearInterval(this._timer);
      this._timer = null;
    }
  }
}

export const realtimeAlerts = new RealtimeAlertBus();
