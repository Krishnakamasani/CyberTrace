import { RISK_CAPS } from '../../config/scoringConfig';

const SEGMENTS = [
  { key: 'rep', label: 'Reputation & Decay', colorCls: 'bg-accent-primary' },
  { key: 'asset', label: 'Asset Criticality', colorCls: 'bg-warning' },
  { key: 'corr', label: 'Velocity & Correlation', colorCls: 'bg-critical' },
  { key: 'mal', label: 'Malware / Campaign', colorCls: 'bg-accent-secondary' },
  { key: 'rec', label: 'Recency & Confidence', colorCls: 'bg-success' },
  { key: 'mitre', label: 'MITRE ATT&CK', colorCls: 'bg-text-primary' },
];

/**
 * Stacked horizontal risk explanation bar (§9.4, §9.8, §10).
 * @param {{ breakdown: Record<string, number>, caps?: Record<string, number>, totalScore?: number }} props
 */
export function ExplainBar({ breakdown = {}, caps = RISK_CAPS, totalScore }) {
  const sum =
    typeof totalScore === 'number'
      ? totalScore
      : SEGMENTS.reduce((acc, s) => acc + (Number(breakdown[s.key]) || 0), 0);

  return (
    <div className="space-y-2.5">
      <div className="flex items-center justify-between text-xs">
        <span className="font-medium text-text-secondary">Risk Contribution Breakdown (0–100 scale)</span>
        <span className="font-mono font-semibold text-text-primary">{sum} / 100</span>
      </div>

      <div
        className="flex h-3.5 w-full overflow-hidden rounded-full border border-border bg-bg-surface"
        role="img"
        aria-label={`Risk breakdown totaling ${sum} out of 100`}
      >
        {SEGMENTS.map((seg) => {
          const val = Math.max(0, Number(breakdown[seg.key]) || 0);
          if (val === 0) return null;
          return (
            <div
              key={seg.key}
              style={{ width: `${val}%` }}
              title={`${seg.label}: ${val} / ${caps[seg.key] ?? 0}`}
              className={`${seg.colorCls} h-full border-r border-bg-base/60 last:border-r-0`}
            />
          );
        })}
      </div>

      <div className="flex flex-wrap gap-x-4 gap-y-1.5">
        {SEGMENTS.map((seg) => {
          const val = Math.max(0, Number(breakdown[seg.key]) || 0);
          const cap = caps[seg.key] ?? 0;
          return (
            <div key={seg.key} className="inline-flex items-center gap-1.5 text-[11px] text-text-secondary">
              <span className={`h-2 w-2 rounded-full ${seg.colorCls}`} aria-hidden="true" />
              <span>{seg.label}:</span>
              <span className="font-mono font-semibold text-text-primary">
                {val}/{cap}
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}
