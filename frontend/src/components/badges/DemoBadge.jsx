import { FlaskConical } from 'lucide-react';

/**
 * Mandatory synthetic data honesty badge (§2.3).
 * @param {{ label?: string, className?: string }} props
 */
export function DemoBadge({ label = 'DEMO / SYNTHETIC', className = '' }) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded border border-warning/40 bg-warning/10 px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wider text-warning ${className}`}
      title="Synthetic demonstration dataset — not live production telemetry"
    >
      <FlaskConical size={14} aria-hidden="true" />
      <span>{label}</span>
    </span>
  );
}
