import { useState } from 'react';
import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { ChartCard } from './ChartCard';

const SERIES = [
  { key: 'critical', label: 'Critical', color: 'var(--tn-critical)' },
  { key: 'high', label: 'High', color: 'var(--tn-warning)' },
  { key: 'medium', label: 'Medium', color: 'var(--tn-accent-primary)' },
  { key: 'low', label: 'Low', color: 'var(--tn-success)' },
];

/**
 * Stacked/layered area chart of synthetic threat events over time by severity.
 * @param {{ data: Array<object>, title?: string, subtitle?: string, height?: number }} props
 */
export function ThreatActivityChart({
  data = [],
  title = 'Threat Activity Trends',
  subtitle = 'Daily correlated telemetry events by severity (events/day)',
  height = 250,
}) {
  const [hidden, setHidden] = useState({});

  const toggleSeries = (key) => {
    setHidden((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  return (
    <ChartCard
      title={title}
      subtitle={subtitle}
      tableData={data}
      tableColumns={[
        { key: 'date', label: 'Date' },
        { key: 'critical', label: 'Critical' },
        { key: 'high', label: 'High' },
        { key: 'medium', label: 'Medium' },
        { key: 'low', label: 'Low' },
      ]}
      legend={
        <div className="flex flex-wrap gap-2">
          {SERIES.map((s) => {
            const isHidden = Boolean(hidden[s.key]);
            return (
              <button
                key={s.key}
                type="button"
                aria-pressed={!isHidden}
                onClick={() => toggleSeries(s.key)}
                className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 text-[11px] transition-opacity duration-150 ${
                  isHidden
                    ? 'border-border bg-bg-surface text-text-secondary opacity-50'
                    : 'border-border bg-bg-elevated text-text-primary'
                }`}
              >
                <span className="h-2 w-2 rounded-full" style={{ backgroundColor: s.color }} aria-hidden="true" />
                <span>{s.label}</span>
              </button>
            );
          })}
        </div>
      }
    >
      <div style={{ height }}>
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={data} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
            <CartesianGrid stroke="var(--tn-border)" strokeDasharray="3 3" opacity={0.5} />
            <XAxis dataKey="date" tick={{ fill: 'var(--tn-text-secondary)', fontSize: 11 }} minTickGap={24} />
            <YAxis tick={{ fill: 'var(--tn-text-secondary)', fontSize: 11 }} />
            <Tooltip
              contentStyle={{
                backgroundColor: 'var(--tn-bg-elevated)',
                borderColor: 'var(--tn-border)',
                color: 'var(--tn-text-primary)',
                fontSize: '12px',
              }}
              formatter={(value, name) => [`${value} events`, name]}
            />
            {SERIES.filter((s) => !hidden[s.key]).map((s) => (
              <Area
                key={s.key}
                type="monotone"
                dataKey={s.key}
                name={s.label}
                stackId="events"
                stroke={s.color}
                fill={s.color}
                fillOpacity={0.22}
                strokeWidth={1.75}
              />
            ))}
          </AreaChart>
        </ResponsiveContainer>
      </div>
    </ChartCard>
  );
}
