import { Link, useNavigate } from 'react-router-dom';
import { Activity, AlertOctagon, Radar, ShieldAlert } from 'lucide-react';
import { env } from '../config/env';
import { ROUTES } from '../config/routes';
import { useTheme } from '../context/ThemeContext';
import { useAsync } from '../hooks/useAsync';
import { useDateRange } from '../hooks/useDateRange';
import { useDocumentTitle } from '../hooks/useDocumentTitle';
import { services } from '../services';
import { formatRelativeTime } from '../utils/format';
import { DemoBadge, IOCBadge, RiskBadge, SeverityBadge, SimulatedBadge, StatusBadge } from '../components/badges';
import { SeverityDistributionChart, ThreatActivityChart } from '../components/charts';
import { BackendGapState, DataTable, DateRangePicker, ErrorState, Loading, StatCard } from '../components/common';
import { PageHeader } from '../components/layout';

export default function Dashboard() {
  useDocumentTitle('Dashboard');
  const navigate = useNavigate();
  const { useUtc } = useTheme();
  const { preset, setPreset, customStart, customEnd, setCustomRange, rangeValue } = useDateRange('30d');

  const { data, loading, error, retry } = useAsync(
    () => services.dashboard.getSummary(rangeValue),
    [rangeValue]
  );

  const recentIncidents = data?.recentIncidents || [];
  const recentIocs = data?.recentIocs || [];
  const severityCounts = data?.severityCounts || [];
  const totalSeverityIocs = Math.max(
    1,
    severityCounts.reduce((acc, s) => acc + (s.iocs || 0), 0)
  );

  const eventTrend = (data?.series || []).slice(-10).map((d) => d.totalEvents);
  const riskTrend = (data?.series || []).slice(-10).map((d) => d.avgRisk);

  const showDemoBadge = env.useDemoData || Boolean(data?.isSynthetic);

  return (
    <div className="space-y-5">
      <PageHeader
        title="SOC Command Dashboard"
        subtitle={
          showDemoBadge
            ? 'Unified synthetic telemetry: one IOC -> complete attack context'
            : 'Live ThreatNexus FastAPI telemetry: one IOC -> complete attack context'
        }
        breadcrumbs={[{ label: 'Operate' }, { label: 'Dashboard' }]}
        actions={
          <DateRangePicker
            preset={preset}
            onPresetChange={setPreset}
            customStart={customStart}
            customEnd={customEnd}
            onCustomChange={setCustomRange}
          />
        }
      />

      {error ? (
        <ErrorState error={error} onRetry={retry} />
      ) : loading && !data ? (
        <Loading cards={4} rows={6} />
      ) : (
        <>
          {/* KPI Row */}
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <StatCard
              label="Total Events"
              value={data?.kpis?.totalEvents ?? 0}
              delta={showDemoBadge ? '14 primary C2 beacons (z=4.1)' : 'Recorded telemetry events'}
              trend={eventTrend}
              icon={Activity}
              to={ROUTES.ANALYTICS}
            />
            <StatCard
              label="Active Incidents"
              value={data?.kpis?.activeIncidents ?? 0}
              delta={recentIncidents[0] ? `${recentIncidents[0].incidentId} ${recentIncidents[0].status}` : 'No active incidents'}
              trend={[8, 9, 10, 9, 11, 10, 11]}
              icon={ShieldAlert}
              tone="warning"
              to={`${ROUTES.INCIDENTS}?statuses=NEW,TRIAGED,INVESTIGATING,CONTAINED,ERADICATED,RECOVERED`}
            />
            <StatCard
              label="Critical Threats"
              value={data?.kpis?.criticalThreats ?? 0}
              delta={recentIocs[0] ? `Top IOC: ${recentIocs[0].normalizedValue} (${recentIocs[0].riskScore})` : 'None flagged'}
              trend={riskTrend}
              icon={AlertOctagon}
              tone="critical"
              to={`${ROUTES.IOCS}?severities=CRITICAL`}
            />
            <StatCard
              label="IOC Count"
              value={data?.kpis?.iocCount ?? 0}
              delta={`Avg risk ${data?.kpis?.avgRiskScore ?? 0}/100`}
              trend={[52, 56, 58, 60, 62, 64, 65]}
              icon={Radar}
              to={ROUTES.IOCS}
            />
          </div>

          <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
            <section className="space-y-2">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <h2 className="text-sm font-semibold text-text-primary">Recent Incidents</h2>
                  {showDemoBadge && <DemoBadge />}
                </div>
                <Link to={ROUTES.INCIDENTS} className="text-xs text-accent-primary hover:underline">
                  View all
                </Link>
              </div>
              <DataTable
                ariaLabel="Recent incidents"
                density="compact"
                rowKey="id"
                rows={recentIncidents}
                onRowClick={(row) => navigate(`/incidents/${row.id}`)}
                columns={[
                  {
                    key: 'incidentId',
                    label: 'Incident',
                    render: (row) => (
                      <Link
                        to={`/incidents/${row.id}`}
                        onClick={(e) => e.stopPropagation()}
                        className="font-mono font-semibold text-accent-primary hover:underline"
                      >
                        {row.incidentId}
                      </Link>
                    ),
                  },
                  {
                    key: 'title',
                    label: 'Title',
                    render: (row) => <span className="line-clamp-1 max-w-[240px] text-text-primary">{row.title}</span>,
                  },
                  { key: 'severity', label: 'Severity', render: (row) => <SeverityBadge level={row.severity} /> },
                  { key: 'status', label: 'Status', render: (row) => <StatusBadge status={row.status} /> },
                ]}
              />
            </section>

            <section className="space-y-2">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <h2 className="text-sm font-semibold text-text-primary">Recent IOC Activity</h2>
                  {showDemoBadge && <DemoBadge />}
                </div>
                <Link to={ROUTES.IOCS} className="text-xs text-accent-primary hover:underline">
                  Explore all
                </Link>
              </div>
              <DataTable
                ariaLabel="Recent IOC activity"
                density="compact"
                rowKey="id"
                rows={recentIocs}
                onRowClick={(row) => navigate(`/iocs/${row.id}`)}
                columns={[
                  {
                    key: 'normalizedValue',
                    label: 'Indicator',
                    render: (row) => (
                      <Link
                        to={`/iocs/${row.id}`}
                        onClick={(e) => e.stopPropagation()}
                        title={row.normalizedValue}
                        className="block max-w-[180px] truncate font-mono font-semibold text-accent-primary hover:underline"
                      >
                        {row.normalizedValue}
                      </Link>
                    ),
                  },
                  { key: 'type', label: 'Type', render: (row) => <IOCBadge type={row.type} /> },
                  { key: 'riskScore', label: 'Risk', render: (row) => <RiskBadge score={row.riskScore} /> },
                  {
                    key: 'sightingCount',
                    label: 'Sightings',
                    align: 'right',
                    render: (row) => <span className="font-mono text-text-primary">{row.sightingCount}</span>,
                  },
                ]}
              />
            </section>
          </div>

          {/* Charts */}
          <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
            <div className="xl:col-span-2">
              {data?.gaps?.trends ? (
                <BackendGapState
                  title="Historical Activity Time-Series Unavailable"
                  endpoint={data.gaps.trends}
                  description="FastAPI provides aggregate counts via /api/analytics/overview; historical event time-series are not yet exposed."
                />
              ) : (
                <ThreatActivityChart data={data?.series || []} />
              )}
            </div>
            <div>
              <SeverityDistributionChart data={severityCounts} />
            </div>
          </div>

          {/* Threat Level Overview + System Health */}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <section className="rounded-lg border border-border bg-bg-card p-4">
              <div className="mb-3 flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <h2 className="text-sm font-semibold text-text-primary">Threat Level Overview</h2>
                  {showDemoBadge && <DemoBadge />}
                </div>
                <span className="font-mono text-xs text-text-secondary">
                  Avg IOC Risk: <strong className="text-text-primary">{data?.kpis?.avgRiskScore ?? 0}/100</strong>
                </span>
              </div>

              <div className="flex h-4 w-full overflow-hidden rounded-full border border-border bg-bg-surface" role="img" aria-label="IOC severity distribution bar">
                {severityCounts.map((s) => {
                  const pct = (s.iocs / totalSeverityIocs) * 100;
                  const cls =
                    s.severity === 'CRITICAL'
                      ? 'bg-critical'
                      : s.severity === 'HIGH'
                        ? 'bg-warning'
                        : s.severity === 'MEDIUM'
                          ? 'bg-accent-primary'
                          : 'bg-success';
                  return (
                    <div
                      key={s.severity}
                      style={{ width: `${pct}%` }}
                      title={`${s.severity}: ${s.iocs} IOCs`}
                      className={cls}
                    />
                  );
                })}
              </div>

              <div className="mt-3 grid grid-cols-2 gap-2 sm:grid-cols-4">
                {severityCounts.map((s) => (
                  <div key={s.severity} className="rounded border border-border/70 bg-bg-surface/60 p-2.5">
                    <SeverityBadge level={s.severity} />
                    <div className="mt-1.5 font-mono text-sm font-semibold text-text-primary">
                      {s.iocs} IOCs
                    </div>
                    <div className="text-[11px] text-text-secondary">{s.incidents} incidents</div>
                  </div>
                ))}
              </div>
            </section>

            <section className="rounded-lg border border-border bg-bg-card p-4">
              <div className="mb-3 flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <h2 className="text-sm font-semibold text-text-primary">System &amp; Feed Connector Health</h2>
                  {showDemoBadge && <SimulatedBadge />}
                </div>
                <Link to={ROUTES.THREAT_INTELLIGENCE} className="text-xs text-accent-primary hover:underline">
                  Manage feeds
                </Link>
              </div>

              {data?.gaps?.feeds ? (
                <BackendGapState
                  title="Connector Health Telemetry Unavailable"
                  endpoint={data.gaps.feeds}
                  description="Use Threat Intelligence to trigger a real MISP / STIX-TAXII / HTTP feed sync."
                />
              ) : (
                <div className="space-y-2">
                  {(data?.connectors || []).map((conn) => (
                    <div
                      key={conn.id}
                      className="flex flex-wrap items-center justify-between gap-2 rounded border border-border/70 bg-bg-surface/60 px-3 py-2 text-xs"
                    >
                      <div>
                        <div className="font-medium text-text-primary">{conn.name}</div>
                        <div className="font-mono text-[11px] text-text-secondary">
                          {conn.type} • {conn.recordCount.toLocaleString()} records • {useUtc ? conn.lastSync : formatRelativeTime(conn.lastSync)}
                        </div>
                      </div>
                      <div className="flex items-center gap-2">
                        {showDemoBadge && <SimulatedBadge />}
                        <StatusBadge status={conn.health} />
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </section>
          </div>
        </>
      )}
    </div>
  );
}
