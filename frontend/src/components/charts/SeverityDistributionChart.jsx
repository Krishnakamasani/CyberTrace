import { useState } from 'react';
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { ChartCard } from './ChartCard';

/**
 * Grouped bar chart comparing IOCs and Incidents by severity level.
 * @param {{ data: Array<{ severity: string, incidents: number, iocs: number }>, title?: string, subtitle?: string, height?: number }} props
 */
export function SeverityDistributionChart({
  data = [],
  title = 'Severity Distribution',
  subtitle = 'Active IOCs and Incidents grouped by risk band (count)',
  height = 250,
}) {
  const [showIocs, setShowIocs] = useState(true);
  const [showIncidents, setShowIncidents] = useState(true);

  return (
    <ChartCard
      title={title}
      subtitle={subtitle}
      tableData={data}
      tableColumns={[
        { key: 'severity', label: 'Severity' },
        { key: 'iocs', label: 'IOCs' },
        { key: 'incidents', label: 'Incidents' },
      ]}
      legend={
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            aria-pressed={showIocs}
            onClick={() => setShowIocs((v) => !v)}
            className={`inline-flex items-center gap-1.5 rounded border border-border px-2 py-0.5 text-[11px] ${
              showIocs ? 'bg-bg-elevated text-text-primary' : 'bg-bg-surface text-text-secondary opacity-50'
            }`}
          >
            <span className="h-2 w-2 rounded-full bg-accent-primary" aria-hidden="true" />
            <span>IOCs</span>
          </button>
          <button
            type="button"
            aria-pressed={showIncidents}
            onClick={() => setShowIncidents((v) => !v)}
            className={`inline-flex items-center gap-1.5 rounded border border-border px-2 py-0.5 text-[11px] ${
              showIncidents ? 'bg-bg-elevated text-text-primary' : 'bg-bg-surface text-text-secondary opacity-50'
            }`}
          >
            <span className="h-2 w-2 rounded-full bg-critical" aria-hidden="true" />
            <span>Incidents</span>
          </button>
        </div>
      }
    >
      <div style={{ height }}>
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={data} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
            <CartesianGrid stroke="var(--tn-border)" strokeDasharray="3 3" opacity={0.5} />
            <XAxis dataKey="severity" tick={{ fill: 'var(--tn-text-secondary)', fontSize: 11 }} />
            <YAxis tick={{ fill: 'var(--tn-text-secondary)', fontSize: 11 }} />
            <Tooltip
              contentStyle={{
                backgroundColor: 'var(--tn-bg-elevated)',
                borderColor: 'var(--tn-border)',
                color: 'var(--tn-text-primary)',
                fontSize: '12px',
              }}
              formatter={(value, name) => [`${value} records`, name]}
            />
            {showIocs && <Bar dataKey="iocs" name="IOCs" fill="var(--tn-accent-primary)" radius={[3, 3, 0, 0]} />}
            {showIncidents && <Bar dataKey="incidents" name="Incidents" fill="var(--tn-critical)" radius={[3, 3, 0, 0]} />}
          </BarChart>
        </ResponsiveContainer>
      </div>
    </ChartCard>
  );
}
