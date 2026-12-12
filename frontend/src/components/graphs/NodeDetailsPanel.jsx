import { Link } from 'react-router-dom';
import { ArrowUpRight, X } from 'lucide-react';
import { SeverityBadge } from '../badges';

/**
 * Side inspector panel for the currently selected ThreatGraph or AttackPath node (§9.6 & §10).
 * @param {{ node: object|null, onClose: () => void }} props
 */
export function NodeDetailsPanel({ node, onClose }) {
  if (!node) {
    return (
      <div className="rounded-lg border border-border bg-bg-card p-4 text-xs text-text-secondary">
        Click any node in the graph to inspect its synthetic telemetry attributes and jump to its full dossier.
      </div>
    );
  }

  const data = node.data || {};
  const details = data.details || {};

  return (
    <aside
      aria-label="Selected node details"
      className="rounded-lg border border-border bg-bg-card p-4"
    >
      <div className="flex items-start justify-between gap-2 border-b border-border pb-3">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2">
            <span className="rounded border border-accent-primary/40 bg-accent-primary/10 px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase text-accent-primary">
              {data.entityType || 'NODE'}
            </span>
            {data.severity && <SeverityBadge level={data.severity} />}
          </div>
          <h3 className="mt-1.5 break-all font-mono text-sm font-semibold text-text-primary">{data.label}</h3>
          {data.sublabel && <p className="mt-0.5 text-xs text-text-secondary">{data.sublabel}</p>}
        </div>
        <button
          type="button"
          onClick={onClose}
          aria-label="Clear node selection"
          className="rounded p-1 text-text-secondary hover:bg-bg-elevated hover:text-text-primary"
        >
          <X size={16} aria-hidden="true" />
        </button>
      </div>

      <dl className="mt-3 space-y-2 text-xs">
        {Object.entries(details).map(([k, v]) => (
          <div key={k} className="rounded border border-border/60 bg-bg-surface/60 px-2.5 py-1.5">
            <dt className="text-[10px] font-semibold uppercase tracking-wider text-text-secondary">{k}</dt>
            <dd className="mt-0.5 break-words font-mono text-xs text-text-primary">{String(v ?? '—')}</dd>
          </div>
        ))}
      </dl>

      {data.linkTo && (
        <Link
          to={data.linkTo}
          className="mt-4 inline-flex w-full items-center justify-center gap-1.5 rounded-md border border-accent-primary/50 bg-accent-primary/15 px-3 py-2 text-xs font-semibold text-accent-primary transition-colors duration-150 hover:bg-accent-primary/25"
        >
          <span>Open Full View</span>
          <ArrowUpRight size={14} aria-hidden="true" />
        </Link>
      )}
    </aside>
  );
}
