import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { ChartCard } from './ChartCard';

/**
 * IOC distribution chart across indicator types.
 * @param {{ data: Array<{ type: string, count: number }>, title?: string, subtitle?: string, height?: number }} props
 */
export function IOCDistributionChart({
  data = [],
  title = 'IOC Type Distribution',
  subtitle = 'Synthetic indicators grouped by canonical type (count)',
  height = 250,
}) {
  return (
    <ChartCard
      title={title}
      subtitle={subtitle}
      tableData={data}
      tableColumns={[
        { key: 'type', label: 'IOC Type' },
        { key: 'count', label: 'Count' },
      ]}
    >
      <div style={{ height }}>
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={data} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
            <CartesianGrid stroke="var(--tn-border)" strokeDasharray="3 3" opacity={0.5} />
            <XAxis dataKey="type" tick={{ fill: 'var(--tn-text-secondary)', fontSize: 11 }} />
            <YAxis tick={{ fill: 'var(--tn-text-secondary)', fontSize: 11 }} />
            <Tooltip
              contentStyle={{
                backgroundColor: 'var(--tn-bg-elevated)',
                borderColor: 'var(--tn-border)',
                color: 'var(--tn-text-primary)',
                fontSize: '12px',
              }}
              formatter={(value) => [`${value} IOCs`, 'Count']}
            />
            <Bar dataKey="count" name="IOCs" fill="var(--tn-accent-secondary)" radius={[3, 3, 0, 0]} />
          </BarChart>
        </ResponsiveContainer>
      </div>
    </ChartCard>
  );
}
