import { Link } from 'react-router-dom';
import { ArrowUpRight } from 'lucide-react';

/**
 * KPI StatCard (<= 120px tall per §4.2), clickable when `to` is provided (§10).
 * @param {{
 *   label: string,
 *   value: string|number,
 *   delta?: string,
 *   trend?: number[],
 *   icon?: import('react').ComponentType<{ size?: number, className?: string }>,
 *   to?: string,
 *   tone?: 'default'|'critical'|'warning'|'success',
 *   loading?: boolean
 * }} props
 */
export function StatCard({ label, value, delta, trend = [], icon: Icon, to, tone = 'default', loading = false }) {
  if (loading) {
    return (
      <div className="h-[110px] animate-pulse rounded-lg border border-border bg-bg-card p-4">
        <div className="h-3 w-24 rounded bg-bg-elevated" />
        <div className="mt-3 h-7 w-20 rounded bg-bg-elevated" />
      </div>
    );
  }

  const toneBorder =
    tone === 'critical'
      ? 'border-critical/40 hover:border-critical'
      : tone === 'warning'
        ? 'border-warning/40 hover:border-warning'
        : tone === 'success'
          ? 'border-success/40 hover:border-success'
          : 'border-border hover:border-accent-primary/60';

  const toneAccent =
    tone === 'critical'
      ? 'text-critical'
      : tone === 'warning'
        ? 'text-warning'
        : tone === 'success'
          ? 'text-success'
          : 'text-accent-primary';

  // Compute miniature sparkline SVG path
  let sparkPath = '';
  if (Array.isArray(trend) && trend.length > 1) {
    const min = Math.min(...trend);
    const max = Math.max(...trend);
    const span = max - min || 1;
    sparkPath = trend
      .map((val, idx) => {
        const x = (idx / (trend.length - 1)) * 72;
        const y = 24 - ((val - min) / span) * 20;
        return `${idx === 0 ? 'M' : 'L'}${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(' ');
  }

  const inner = (
    <div className="flex h-full flex-col justify-between">
      <div className="flex items-center justify-between gap-2">
        <span className="truncate text-xs font-medium uppercase tracking-wider text-text-secondary">{label}</span>
        <span className="flex items-center gap-1">
          {Icon && <Icon size={16} className={toneAccent} aria-hidden="true" />}
          {to && <ArrowUpRight size={14} className="text-text-secondary" aria-hidden="true" />}
        </span>
      </div>
      <div className="mt-2 flex items-end justify-between gap-2">
        <div>
          <div className="text-2xl font-semibold tabular-nums text-text-primary">{value}</div>
          {delta && <div className="mt-0.5 text-xs text-text-secondary">{delta}</div>}
        </div>
        {sparkPath && (
          <svg width="74" height="28" viewBox="0 0 74 28" className="shrink-0" aria-hidden="true">
            <path d={sparkPath} fill="none" stroke="currentColor" strokeWidth="1.75" className={toneAccent} />
          </svg>
        )}
      </div>
    </div>
  );

  const baseCls = `block h-[112px] rounded-lg border bg-bg-card p-4 transition-colors duration-150 ${toneBorder}`;

  if (to) {
    return (
      <Link to={to} className={`${baseCls} focus-visible:outline-2`}>
        {inner}
      </Link>
    );
  }
  return <div className={baseCls}>{inner}</div>;
}
