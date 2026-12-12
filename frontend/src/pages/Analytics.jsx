import { useMemo, useState } from 'react';
import { BookOpen, Download } from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  Line,
  LineChart,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { env } from '../config/env';
import { INCIDENT_THRESHOLD } from '../config/scoringConfig';
import { useAsync } from '../hooks/useAsync';
import { useDateRange } from '../hooks/useDateRange';
import { useDocumentTitle } from '../hooks/useDocumentTitle';
import { services } from '../services';
import { exportToCsv } from '../utils/csv';
import { computeDecayFactor, computeNoisyOr } from '../utils/scoring';
import { DemoBadge } from '../components/badges';
import {
  ChartCard,
  IOCDistributionChart,
  RiskTrendChart,
  SeverityDistributionChart,
  ThreatActivityChart,
} from '../components/charts';
import { BackendGapState, DateRangePicker, ErrorState, Loading, Modal } from '../components/common';
import { PageHeader } from '../components/layout';

const ANALYTICS_VIEWS = [
  { id: 'all', label: 'All 9 Views' },
  { id: 'activity', label: '1. Threat Activity' },
  { id: 'iocTypes', label: '2. IOC Types' },
  { id: 'severity', label: '3. Severity' },
  { id: 'resolution', label: '4. Incident Resolution' },
  { id: 'risk', label: '5. Risk Score' },
  { id: 'mttd', label: '6. MTTD' },
  { id: 'mttr', label: '7. MTTR' },
  { id: 'intel', label: '8. Threat Intel' },
  { id: 'workload', label: '9. Analyst Workload' },
];

export default function Analytics() {
  useDocumentTitle('Analytics');
  const { preset, setPreset, customStart, customEnd, setCustomRange, rangeValue } = useDateRange('30d');
  const [view, setView] = useState('all');
  const [methodOpen, setMethodOpen] = useState(false);

  const { data, loading, error, retry } = useAsync(
    () => services.analytics.get(view, rangeValue),
    [view, rangeValue]
  );

  // Methodology visualization 1: IOC decay curves D(t) computed by real engine (§9.15)
  const decaySeries = useMemo(() => {
    const days = [0, 7, 14, 30, 60, 90, 120, 150, 180];
    return days.map((dt) => ({
      dt,
      ipv4: Number(computeDecayFactor(dt, 'ipv4').toFixed(3)),
      domain: Number(computeDecayFactor(dt, 'domain').toFixed(3)),
      sha256: Number(computeDecayFactor(dt, 'sha256').toFixed(3)),
    }));
  }, []);

  // Methodology visualization 2: Noisy-OR corroboration across 1..5 planes (p=0.45 each) (§6.4 & §9.15)
  const noisyOrSeries = useMemo(() => {
    const planes = ['ThreatIntel', 'EndpointProcess', 'NetworkFlow', 'MITRE Chain', 'AIVerdict'];
    return [1, 2, 3, 4, 5].map((m) => {
      const res = computeNoisyOr(planes.slice(0, m).map((plane) => ({ plane, prob: 0.45 })));
      return { planes: `${m} plane${m > 1 ? 's' : ''}`, score: res.score };
    });
  }, []);

  const handleExport = () => {
    exportToCsv(
      'threatnexus_analytics_series_synthetic.csv',
      [
        { key: 'date', label: 'Date' },
        { key: 'totalEvents', label: 'Total Events' },
        { key: 'critical', label: 'Critical' },
        { key: 'high', label: 'High' },
        { key: 'incidentsOpened', label: 'Incidents Opened' },
        { key: 'incidentsClosed', label: 'Incidents Closed' },
        { key: 'avgRisk', label: 'Avg Risk Score' },
        { key: 'mttdMinutes', label: 'MTTD (min)' },
        { key: 'mttrHours', label: 'MTTR (hr)' },
      ],
      data?.series || []
    );
  };

  if (error) return <ErrorState error={error} onRetry={retry} />;
  if (loading && !data) return <Loading cards={1} rows={6} />;

  const show = (id) => view === 'all' || view === id;

  return (
    <div className="space-y-4">
      <PageHeader
        title="SOC Analytics & Telemetry Metrics"
        subtitle={
          env.useDemoData
            ? 'Nine synthetic analytical views plus live mathematical scoring methodology visualizations'
            : 'Real FastAPI overview metrics plus mathematical scoring methodology visualizations'
        }
        breadcrumbs={[{ label: 'Insights' }, { label: 'Analytics' }]}
        actions={
          <>
            <DateRangePicker
              preset={preset}
              onPresetChange={setPreset}
              customStart={customStart}
              customEnd={customEnd}
              onCustomChange={setCustomRange}
            />
            <button
              type="button"
              onClick={() => setMethodOpen(true)}
              className="inline-flex items-center gap-1.5 rounded-md border border-accent-secondary/60 bg-accent-secondary/15 px-3 py-1.5 text-xs font-semibold text-accent-secondary hover:bg-accent-secondary/25"
            >
              <BookOpen size={14} aria-hidden="true" />
              <span>Methodology</span>
            </button>
            <button
              type="button"
              onClick={handleExport}
              className="inline-flex items-center gap-1.5 rounded-md border border-border bg-bg-card px-3 py-1.5 text-xs font-medium text-text-primary hover:border-accent-primary"
            >
              <Download size={14} aria-hidden="true" />
              <span>Export CSV</span>
            </button>
          </>
        }
      />

      {/* 9-view selector */}
      <div className="flex flex-wrap gap-1.5 rounded-lg border border-border bg-bg-card p-2.5">
        {ANALYTICS_VIEWS.map((v) => (
          <button
            key={v.id}
            type="button"
            onClick={() => setView(v.id)}
            className={`rounded border px-2.5 py-1 text-xs font-medium transition-colors duration-150 ${
              view === v.id
                ? 'border-accent-primary bg-accent-primary/15 text-accent-primary'
                : 'border-border bg-bg-surface text-text-secondary hover:text-text-primary'
            }`}
          >
            {v.label}
          </button>
        ))}
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {show('activity') &&
          (data?.trendsGap ? (
            <BackendGapState title="Threat Activity Time-Series Unavailable" endpoint={data.trendsGap} />
          ) : (
            <ThreatActivityChart data={data?.series || []} />
          ))}
        {show('iocTypes') && <IOCDistributionChart data={data?.iocTypeCounts || []} />}
        {show('severity') && <SeverityDistributionChart data={data?.severityCounts || []} />}
        {show('resolution') &&
          (data?.trendsGap ? (
            <BackendGapState title="Incident Resolution Time-Series Unavailable" endpoint={data.trendsGap} />
          ) : (
            <RiskTrendChart
              data={data?.series || []}
              title="Incident Resolution Trends"
              subtitle="Daily incidents opened vs. closed (count)"
              series={[
                { key: 'incidentsOpened', label: 'Opened', color: 'var(--tn-warning)', unit: 'incidents' },
                { key: 'incidentsClosed', label: 'Closed', color: 'var(--tn-success)', unit: 'incidents' },
              ]}
            />
          ))}
        {show('risk') &&
          (data?.trendsGap ? (
            <BackendGapState title="Risk Score Time-Series Unavailable" endpoint={data.trendsGap} />
          ) : (
            <RiskTrendChart
              data={data?.series || []}
              title="Risk Score Trends"
              subtitle="Mean daily synthetic IOC risk score (0–100 pts)"
              series={[{ key: 'avgRisk', label: 'Average Risk', color: 'var(--tn-critical)', unit: 'pts' }]}
            />
          ))}
        {show('mttd') &&
          (data?.trendsGap ? (
            <BackendGapState title="MTTD Time-Series Unavailable" endpoint={data.trendsGap} />
          ) : (
            <RiskTrendChart
              data={data?.series || []}
              title="Mean Time to Detect (MTTD)"
              subtitle="Average detection latency (minutes)"
              series={[{ key: 'mttdMinutes', label: 'MTTD', color: 'var(--tn-accent-primary)', unit: 'min' }]}
            />
          ))}
        {show('mttr') &&
          (data?.trendsGap ? (
            <BackendGapState title="MTTR Time-Series Unavailable" endpoint={data.trendsGap} />
          ) : (
            <RiskTrendChart
              data={data?.series || []}
              title="Mean Time to Respond (MTTR)"
              subtitle="Average containment/resolution duration (hours)"
              series={[{ key: 'mttrHours', label: 'MTTR', color: 'var(--tn-accent-secondary)', unit: 'hrs' }]}
            />
          ))}
        {show('intel') && (
          <ChartCard
            title="Threat Intelligence Distribution"
            subtitle="Synthetic enrichment records grouped by fictional threat actor"
            tableData={data?.intelProviders || []}
            tableColumns={[
              { key: 'actor', label: 'Threat Actor (Synthetic)' },
              { key: 'records', label: 'Records' },
            ]}
          >
            <div className="h-[250px]">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={data?.intelProviders || []} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
                  <CartesianGrid stroke="var(--tn-border)" strokeDasharray="3 3" opacity={0.5} />
                  <XAxis dataKey="actor" tick={{ fill: 'var(--tn-text-secondary)', fontSize: 10 }} />
                  <YAxis tick={{ fill: 'var(--tn-text-secondary)', fontSize: 11 }} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: 'var(--tn-bg-elevated)',
                      borderColor: 'var(--tn-border)',
                      color: 'var(--tn-text-primary)',
                      fontSize: '12px',
                    }}
                  />
                  <Bar dataKey="records" name="Records" fill="var(--tn-warning)" radius={[3, 3, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </ChartCard>
        )}
        {show('workload') && (
          <ChartCard
            title="Analyst Workload Distribution"
            subtitle="Assigned vs. closed synthetic incidents per SOC analyst"
            tableData={data?.analystWorkload || []}
            tableColumns={[
              { key: 'analyst', label: 'Analyst' },
              { key: 'assigned', label: 'Assigned' },
              { key: 'closed', label: 'Closed' },
            ]}
          >
            <div className="h-[250px]">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={data?.analystWorkload || []} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
                  <CartesianGrid stroke="var(--tn-border)" strokeDasharray="3 3" opacity={0.5} />
                  <XAxis dataKey="analyst" tick={{ fill: 'var(--tn-text-secondary)', fontSize: 11 }} />
                  <YAxis tick={{ fill: 'var(--tn-text-secondary)', fontSize: 11 }} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: 'var(--tn-bg-elevated)',
                      borderColor: 'var(--tn-border)',
                      color: 'var(--tn-text-primary)',
                      fontSize: '12px',
                    }}
                  />
                  <Legend wrapperStyle={{ fontSize: '11px' }} />
                  <Bar dataKey="assigned" name="Assigned" fill="var(--tn-accent-primary)" radius={[3, 3, 0, 0]} />
                  <Bar dataKey="closed" name="Closed" fill="var(--tn-success)" radius={[3, 3, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </ChartCard>
        )}
      </div>

      {/* Methodology Drawer / Modal (§9.15) */}
      <Modal
        open={methodOpen}
        onClose={() => setMethodOpen(false)}
        title="Scoring & Corroboration Methodology"
        subtitle="Live visualizations computed by utils/scoring/* plus illustrative multi-agent concept chart"
        size="xl"
      >
        <div className="space-y-5">
          {/* 1. Decay Curves */}
          <ChartCard
            title="1. IOC Temporal Decay D(t)"
            subtitle="Computed live by computeDecayFactor(): IPv4 (7d half-life), Domain (30d), SHA-256 (180d)"
            tableData={decaySeries}
            tableColumns={[
              { key: 'dt', label: 'Days (Δt)' },
              { key: 'ipv4', label: 'IP (7d)' },
              { key: 'domain', label: 'Domain (30d)' },
              { key: 'sha256', label: 'Hash (180d)' },
            ]}
          >
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={decaySeries} margin={{ top: 8, right: 16, left: -12, bottom: 0 }}>
                  <CartesianGrid stroke="var(--tn-border)" strokeDasharray="3 3" opacity={0.5} />
                  <XAxis dataKey="dt" tick={{ fill: 'var(--tn-text-secondary)', fontSize: 11 }} />
                  <YAxis domain={[0, 1]} tick={{ fill: 'var(--tn-text-secondary)', fontSize: 11 }} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: 'var(--tn-bg-elevated)',
                      borderColor: 'var(--tn-border)',
                      color: 'var(--tn-text-primary)',
                      fontSize: '12px',
                    }}
                  />
                  <Legend wrapperStyle={{ fontSize: '11px' }} />
                  <ReferenceLine y={0.5} stroke="var(--tn-text-secondary)" strokeDasharray="3 3" />
                  <Line type="monotone" dataKey="ipv4" name="IPv4 (t½=7d)" stroke="var(--tn-critical)" strokeWidth={2} />
                  <Line type="monotone" dataKey="domain" name="Domain (t½=30d)" stroke="var(--tn-warning)" strokeWidth={2} />
                  <Line type="monotone" dataKey="sha256" name="SHA-256 (t½=180d)" stroke="var(--tn-accent-primary)" strokeWidth={2} />
                </LineChart>
              </ResponsiveContainer>
            </div>
          </ChartCard>

          {/* 2. Noisy-OR Corroboration */}
          <ChartCard
            title="2. Plane-Grouped Noisy-OR Corroboration"
            subtitle="Computed live by computeNoisyOr() with p=0.45 per independent plane and incident threshold 75"
            tableData={noisyOrSeries}
            tableColumns={[
              { key: 'planes', label: 'Independent Planes' },
              { key: 'score', label: 'P(incident) %' },
            ]}
          >
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={noisyOrSeries} margin={{ top: 8, right: 16, left: -12, bottom: 0 }}>
                  <CartesianGrid stroke="var(--tn-border)" strokeDasharray="3 3" opacity={0.5} />
                  <XAxis dataKey="planes" tick={{ fill: 'var(--tn-text-secondary)', fontSize: 11 }} />
                  <YAxis domain={[0, 100]} tick={{ fill: 'var(--tn-text-secondary)', fontSize: 11 }} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: 'var(--tn-bg-elevated)',
                      borderColor: 'var(--tn-border)',
                      color: 'var(--tn-text-primary)',
                      fontSize: '12px',
                    }}
                    formatter={(v) => [`${v}%`, 'P(incident)']}
                  />
                  <ReferenceLine
                    y={INCIDENT_THRESHOLD}
                    stroke="var(--tn-critical)"
                    strokeDasharray="4 4"
                    label={{ value: 'Threshold 75', fill: 'var(--tn-critical)', fontSize: 10 }}
                  />
                  <Bar dataKey="score" name="Corroboration %" fill="var(--tn-accent-secondary)" radius={[3, 3, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </ChartCard>

          {/* 3. Multi-agent concept chart (§2.3 rule 4 & §9.15) */}
          <ChartCard
            title="3. Multi-Agent vs. Single-Agent Triage Concept"
            subtitle="Illustrative concept chart, not benchmark data."
            actions={<DemoBadge label="ILLUSTRATIVE CONCEPT CHART" />}
            tableData={data?.illustrativeMultiAgent || []}
            tableColumns={[
              { key: 'batchSize', label: 'Batch Size' },
              { key: 'multiAgent', label: 'Multi-Agent (Illustrative)' },
              { key: 'singleAgent', label: 'Single-Agent (Illustrative)' },
            ]}
          >
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={data?.illustrativeMultiAgent || []} margin={{ top: 8, right: 16, left: -12, bottom: 0 }}>
                  <CartesianGrid stroke="var(--tn-border)" strokeDasharray="3 3" opacity={0.5} />
                  <XAxis dataKey="batchSize" tick={{ fill: 'var(--tn-text-secondary)', fontSize: 11 }} />
                  <YAxis domain={[0, 100]} tick={{ fill: 'var(--tn-text-secondary)', fontSize: 11 }} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: 'var(--tn-bg-elevated)',
                      borderColor: 'var(--tn-border)',
                      color: 'var(--tn-text-primary)',
                      fontSize: '12px',
                    }}
                    formatter={(v, name) => [`${v} (illustrative)`, name]}
                  />
                  <Legend wrapperStyle={{ fontSize: '11px' }} />
                  <Line type="monotone" dataKey="multiAgent" name="Multi-Agent (Illustrative)" stroke="var(--tn-success)" strokeWidth={2} />
                  <Line type="monotone" dataKey="singleAgent" name="Single-Agent (Illustrative)" stroke="var(--tn-critical)" strokeWidth={2} />
                </LineChart>
              </ResponsiveContainer>
            </div>
          </ChartCard>
        </div>
      </Modal>
    </div>
  );
}
