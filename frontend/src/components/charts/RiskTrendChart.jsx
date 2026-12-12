import { useState } from 'react';
import { CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { ChartCard } from './ChartCard';

/**
 * Flexible multi-line trend chart for Risk Score, MTTD, MTTR, or Resolution Trends.
 * @param {{
 *   data: Array<object>,
 *   xKey?: string,
 *   series: Array<{ key: string, label: string, color: string, unit?: string }>,
 *   title: string,
 *   subtitle?: string,
 *   height?: number
 * }} props
 */
export function RiskTrendChart({
  data = [],
  xKey = 'date',
  series = [{ key: 'avgRisk', label: 'Avg Risk Score', color: 'var(--tn-accent-primary)', unit: 'pts' }],
  title = 'Risk Score Trends',
  subtitle = 'Mean daily IOC risk score (0–100)',
  height = 250,
}) {
  const [hidden, setHidden] = useState({});

  const toggle = (key) => setHidden((prev) => ({ ...prev, [key]: !prev[key] }));

  return (
    <ChartCard
      title={title}
      subtitle={subtitle}
      tableData={data}
      tableColumns={[
        { key: xKey, label: xKey.toUpperCase() },
        ...series.map((s) => ({ key: s.key, label: s.label })),
      ]}
      legend={
        series.length > 1 ? (
          <div className="flex flex-wrap gap-2">
            {series.map((s) => {
              const isHidden = Boolean(hidden[s.key]);
              return (
                <button
                  key={s.key}
                  type="button"
                  aria-pressed={!isHidden}
                  onClick={() => toggle(s.key)}
                  className={`inline-flex items-center gap-1.5 rounded border border-border px-2 py-0.5 text-[11px] ${
                    isHidden ? 'bg-bg-surface text-text-secondary opacity-50' : 'bg-bg-elevated text-text-primary'
                  }`}
                >
                  <span className="h-2 w-2 rounded-full" style={{ backgroundColor: s.color }} aria-hidden="true" />
                  <span>{s.label}</span>
                </button>
              );
            })}
          </div>
        ) : null
      }
    >
      <div style={{ height }}>
        <ResponsiveContainer width="100%" height="100%">
          <LineChart data={data} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
            <CartesianGrid stroke="var(--tn-border)" strokeDasharray="3 3" opacity={0.5} />
            <XAxis dataKey={xKey} tick={{ fill: 'var(--tn-text-secondary)', fontSize: 11 }} minTickGap={24} />
            <YAxis tick={{ fill: 'var(--tn-text-secondary)', fontSize: 11 }} />
            <Tooltip
              contentStyle={{
                backgroundColor: 'var(--tn-bg-elevated)',
                borderColor: 'var(--tn-border)',
                color: 'var(--tn-text-primary)',
                fontSize: '12px',
              }}
              formatter={(value, name, item) => {
                const match = series.find((s) => s.key === item?.dataKey);
                return [`${value}${match?.unit ? ` ${match.unit}` : ''}`, name];
              }}
            />
            {series
              .filter((s) => !hidden[s.key])
              .map((s) => (
                <Line
                  key={s.key}
                  type="monotone"
                  dataKey={s.key}
                  name={s.label}
                  stroke={s.color}
                  strokeWidth={2}
                  dot={false}
                />
              ))}
          </LineChart>
        </ResponsiveContainer>
      </div>
    </ChartCard>
  );
}
