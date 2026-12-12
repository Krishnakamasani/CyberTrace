import { Cpu } from 'lucide-react';

/**
 * Mandatory badge for simulated actions, scans, AI verdicts, and feed syncs (§2.3).
 * @param {{ label?: string, className?: string }} props
 */
export function SimulatedBadge({ label = 'SIMULATED', className = '' }) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded border border-accent-secondary/40 bg-accent-secondary/15 px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wider text-accent-secondary ${className}`}
      title="Simulated workflow — no real external scan, containment, or LLM call executed"
    >
      <Cpu size={14} aria-hidden="true" />
      <span>{label}</span>
    </span>
  );
}
