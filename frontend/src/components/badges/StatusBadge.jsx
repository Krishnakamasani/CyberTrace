import { Activity, CheckCircle2, Clock, Lock, ShieldCheck, XCircle } from 'lucide-react';

const STATUS_META = {
  NEW: { Icon: Clock, cls: 'bg-accent-primary/15 text-accent-primary border-accent-primary/40' },
  TRIAGED: { Icon: Activity, cls: 'bg-accent-secondary/15 text-accent-secondary border-accent-secondary/40' },
  INVESTIGATING: { Icon: Activity, cls: 'bg-warning/15 text-warning border-warning/40' },
  CONTAINED: { Icon: ShieldCheck, cls: 'bg-accent-primary/15 text-accent-primary border-accent-primary/40' },
  ERADICATED: { Icon: CheckCircle2, cls: 'bg-success/15 text-success border-success/40' },
  RECOVERED: { Icon: CheckCircle2, cls: 'bg-success/15 text-success border-success/40' },
  CLOSED: { Icon: Lock, cls: 'bg-bg-elevated text-text-secondary border-border' },
  VERIFIED: { Icon: ShieldCheck, cls: 'bg-success/15 text-success border-success/40' },
  COMPLETE: { Icon: CheckCircle2, cls: 'bg-success/15 text-success border-success/40' },
  'INTEGRITY CHECK FAILED': { Icon: XCircle, cls: 'bg-critical/15 text-critical border-critical/40' },
  FAILED: { Icon: XCircle, cls: 'bg-critical/15 text-critical border-critical/40' },
  PENDING: { Icon: Clock, cls: 'bg-warning/15 text-warning border-warning/40' },
  RECOMMENDED: { Icon: Clock, cls: 'bg-warning/15 text-warning border-warning/40' },
  SIMULATED: { Icon: Activity, cls: 'bg-accent-secondary/15 text-accent-secondary border-accent-secondary/40' },
  DONE: { Icon: CheckCircle2, cls: 'bg-success/15 text-success border-success/40' },
  HEALTHY: { Icon: CheckCircle2, cls: 'bg-success/15 text-success border-success/40' },
  DEGRADED: { Icon: Clock, cls: 'bg-warning/15 text-warning border-warning/40' },
  READY: { Icon: CheckCircle2, cls: 'bg-success/15 text-success border-success/40' },
  ACTIVE: { Icon: Activity, cls: 'bg-critical/15 text-critical border-critical/40' },
  MONITORING: { Icon: Clock, cls: 'bg-accent-primary/15 text-accent-primary border-accent-primary/40' },
};

/**
 * Displays lifecycle, integrity, action, or connector status with an icon and text label.
 * @param {{ status: string, className?: string }} props
 */
export function StatusBadge({ status, className = '' }) {
  const key = String(status || 'UNKNOWN').toUpperCase();
  const meta = STATUS_META[key] || {
    Icon: Clock,
    cls: 'bg-bg-elevated text-text-secondary border-border',
  };
  const { Icon } = meta;

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 text-xs font-medium uppercase tracking-wide ${meta.cls} ${className}`}
    >
      <Icon size={14} aria-hidden="true" />
      <span>{key}</span>
    </span>
  );
}
