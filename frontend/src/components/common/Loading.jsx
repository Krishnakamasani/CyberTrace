import { Loader2 } from 'lucide-react';

/**
 * Centered spinner indicator for inline or button loading states.
 * @param {{ label?: string, size?: 14|16|20|24, className?: string }} props
 */
export function Spinner({ label = 'Loading...', size = 16, className = '' }) {
  return (
    <span className={`inline-flex items-center gap-2 text-text-secondary ${className}`} role="status" aria-live="polite">
      <Loader2 size={size} className="animate-spin text-accent-primary" aria-hidden="true" />
      {label && <span className="text-xs">{label}</span>}
    </span>
  );
}

/**
 * Full-panel skeleton loader for pages, cards, and tables.
 * @param {{ rows?: number, cards?: number, label?: string }} props
 */
export function Loading({ rows = 5, cards = 4, label = 'Loading ThreatNexus telemetry...' }) {
  return (
    <div className="space-y-4" role="status" aria-live="polite" aria-label={label}>
      {cards > 0 && (
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
          {Array.from({ length: cards }).map((_, idx) => (
            <div key={idx} className="h-[108px] animate-pulse rounded-lg border border-border bg-bg-card p-4">
              <div className="h-3 w-24 rounded bg-bg-elevated" />
              <div className="mt-3 h-7 w-20 rounded bg-bg-elevated" />
              <div className="mt-2 h-3 w-32 rounded bg-bg-elevated" />
            </div>
          ))}
        </div>
      )}
      <div className="animate-pulse rounded-lg border border-border bg-bg-card p-4">
        <div className="mb-3 h-4 w-48 rounded bg-bg-elevated" />
        <div className="space-y-2.5">
          {Array.from({ length: rows }).map((_, idx) => (
            <div key={idx} className="h-9 w-full rounded bg-bg-elevated/70" />
          ))}
        </div>
      </div>
    </div>
  );
}
