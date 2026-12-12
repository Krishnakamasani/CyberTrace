import { useMemo, useState } from 'react';
import { Link, useParams, useSearchParams } from 'react-router-dom';
import { Share2, ShieldAlert } from 'lucide-react';
import {
  CartesianGrid,
  Line,
  LineChart,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { HALF_LIFE_DAYS, RISK_CAPS } from '../config/scoringConfig';
import { ROUTES } from '../config/routes';
import { useTheme } from '../context/ThemeContext';
import { useAsync } from '../hooks/useAsync';
import { useDocumentTitle } from '../hooks/useDocumentTitle';
import { services } from '../services';
import { formatPercent, formatTimestamp } from '../utils/format';
import { computeDecayFactor, evaluateIocRisk } from '../utils/scoring';
import { DemoBadge, IOCBadge, RiskBadge, SeverityBadge, StatusBadge } from '../components/badges';
import { ChartCard } from '../components/charts';
import {
  CopyButton,
  DataTable,
  EmptyState,
  ErrorState,
  ExplainBar,
  KeyValueList,
  Loading,
  Tabs,
} from '../components/common';
import { PageHeader } from '../components/layout';

const DETAIL_TABS = [
  { id: 'overview', label: 'Overview' },
  { id: 'reputation', label: 'Reputation & Decay' },
  { id: 'events', label: 'Related Events' },
  { id: 'intel', label: 'Threat Intelligence' },
  { id: 'mitre', label: 'MITRE Mapping' },
  { id: 'risk', label: 'Risk Breakdown' },
];

export default function IOCDetails() {
  const { id } = useParams();
  const [searchParams] = useSearchParams();
  const { useUtc } = useTheme();
  const [activeTab, setActiveTab] = useState(searchParams.get('tab') || 'overview');
  const [extraDecayDays, setExtraDecayDays] = useState(0);

  const { data, loading, error, retry } = useAsync(() => services.iocs.get(id), [id]);

  const ioc = data?.ioc;
  useDocumentTitle(ioc ? `IOC ${ioc.normalizedValue}` : 'IOC Details');

  const currentTab = searchParams.get('tab') || activeTab;

  // Live decay curve D(t) for this IOC's type (§9.4)
  const decayCurve = useMemo(() => {
    if (!ioc) return [];
    const halfLife = HALF_LIFE_DAYS[ioc.type] || HALF_LIFE_DAYS.ipv4;
    const maxDay = Math.max(30, halfLife * 2);
    const points = [];
    for (let d = 0; d <= 10; d += 1) {
      const day = Math.round((maxDay / 10) * d);
      points.push({
        day,
        decay: Number(computeDecayFactor(day, ioc.type).toFixed(3)),
      });
    }
    return points;
  }, [ioc]);

  // Live what-if simulation of advancing Δt forward using real evaluateIocRisk (§9.4)
  const simulatedRisk = useMemo(() => {
    if (!ioc?.riskInputs) return null;
    if (extraDecayDays === 0) {
      return {
        riskScore: ioc.riskScore,
        riskLevel: ioc.riskLevel,
        breakdown: ioc.riskBreakdown,
        contributors: ioc.riskContributors,
      };
    }
    return evaluateIocRisk({
      ...ioc.riskInputs,
      deltaDays: (ioc.riskInputs.deltaDays || 0) + extraDecayDays,
      deltaHours: (ioc.riskInputs.deltaHours || 0) + extraDecayDays * 24,
    });
  }, [ioc, extraDecayDays]);

  if (error) return <ErrorState error={error} onRetry={retry} />;
  if (loading || !data) return <Loading cards={2} rows={6} />;

  const primaryIncident = data.relatedIncidents?.[0];
  const halfLife = HALF_LIFE_DAYS[ioc.type] || HALF_LIFE_DAYS.ipv4;
  const currentDeltaDays = Number((ioc.riskInputs?.deltaDays ?? 1).toFixed(1));

  return (
    <div className="space-y-5">
      <PageHeader
        title={ioc.normalizedValue}
        subtitle={`${ioc.threatCategory} • Confidence ${formatPercent(ioc.confidence)} • ${ioc.sightingCount} sighting(s)`}
        breadcrumbs={[
          { label: 'Intelligence' },
          { label: 'IOC Explorer', to: ROUTES.IOCS },
          { label: ioc.normalizedValue },
        ]}
        actions={
          <>
            <IOCBadge type={ioc.type} />
            <RiskBadge score={ioc.riskScore} />
            <CopyButton value={ioc.normalizedValue} label="Copy normalized IOC" />
            <Link
              to={`${ROUTES.THREAT_GRAPH}?ioc=${encodeURIComponent(ioc.id)}`}
              className="inline-flex items-center gap-1.5 rounded-md border border-accent-primary/50 bg-accent-primary/15 px-3 py-1.5 text-xs font-semibold text-accent-primary hover:bg-accent-primary/25"
            >
              <Share2 size={14} aria-hidden="true" />
              <span>Open in Threat Graph</span>
            </Link>
            {primaryIncident && (
              <Link
                to={`/incidents/${primaryIncident.id}`}
                className="inline-flex items-center gap-1.5 rounded-md border border-border bg-bg-card px-3 py-1.5 text-xs font-medium text-text-primary hover:border-accent-primary"
              >
                <ShieldAlert size={14} aria-hidden="true" />
                <span>Incident {primaryIncident.incidentId}</span>
              </Link>
            )}
          </>
        }
      />

      <Tabs
        tabs={DETAIL_TABS.map((t) => ({
          ...t,
          count:
            t.id === 'events'
              ? data.events?.length
              : t.id === 'intel'
                ? data.intel?.length
                : t.id === 'mitre'
                  ? data.techniques?.length
                  : undefined,
        }))}
        value={currentTab}
        onChange={setActiveTab}
        syncToUrl
        ariaLabel="IOC details sections"
      />

      {currentTab === 'overview' && (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <section className="rounded-lg border border-border bg-bg-card p-4 space-y-3">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-text-primary">Indicator Summary</h2>
              <DemoBadge />
            </div>
            <KeyValueList
              items={[
                { label: 'Normalized Value', value: ioc.normalizedValue, mono: true, copyValue: ioc.normalizedValue },
                { label: 'Raw Input', value: ioc.value, mono: true },
                { label: 'Type', value: ioc.type.toUpperCase(), mono: true },
                { label: 'Risk Score', value: `${ioc.riskScore} (${ioc.riskLevel})`, mono: true },
                { label: 'Confidence', value: formatPercent(ioc.confidence), mono: true },
                { label: 'Sightings', value: ioc.sightingCount, mono: true },
                { label: 'First Seen', value: formatTimestamp(ioc.firstSeen, useUtc) },
                { label: 'Last Seen', value: formatTimestamp(ioc.lastSeen, useUtc) },
              ]}
            />
            <div>
              <h3 className="mb-1.5 text-xs font-semibold text-text-primary">Normalization Steps</h3>
              <ul className="list-disc space-y-1 pl-4 text-xs text-text-secondary">
                {(ioc.normalizationSteps || []).map((step, idx) => (
                  <li key={idx}>{step}</li>
                ))}
              </ul>
            </div>
          </section>

          <section className="rounded-lg border border-border bg-bg-card p-4 space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-text-primary">Linked Attack Context</h2>
              <DemoBadge />
            </div>

            <div>
              <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-text-secondary">
                Associated Incidents ({data.relatedIncidents?.length || 0})
              </h3>
              {data.relatedIncidents?.length ? (
                <div className="space-y-2">
                  {data.relatedIncidents.map((inc) => (
                    <Link
                      key={inc.id}
                      to={`/incidents/${inc.id}`}
                      className="flex items-center justify-between gap-2 rounded border border-border/70 bg-bg-surface px-3 py-2 text-xs hover:border-accent-primary"
                    >
                      <span className="truncate font-mono font-semibold text-accent-primary">{inc.incidentId}</span>
                      <span className="flex-1 truncate text-text-primary">{inc.title}</span>
                      <StatusBadge status={inc.status} />
                    </Link>
                  ))}
                </div>
              ) : (
                <p className="text-xs text-text-secondary">No linked incidents.</p>
              )}
            </div>

            <div>
              <h3 className="mb-2 text-xs font-semibold uppercase tracking-wider text-text-secondary">
                Observed Assets &amp; Users
              </h3>
              <div className="flex flex-wrap gap-2">
                {(data.relatedAssets || []).map((a) => (
                  <Link
                    key={a.id}
                    to={ROUTES.INVESTIGATION}
                    className="rounded border border-border bg-bg-surface px-2.5 py-1 font-mono text-xs text-text-primary hover:border-accent-primary"
                  >
                    {a.hostname} (crit {a.criticality})
                  </Link>
                ))}
                {(data.relatedUsers || []).map((u) => (
                  <Link
                    key={u.id}
                    to={ROUTES.INVESTIGATION}
                    className="rounded border border-border bg-bg-surface px-2.5 py-1 font-mono text-xs text-accent-primary hover:border-accent-primary"
                  >
                    @{u.username}
                  </Link>
                ))}
              </div>
            </div>
          </section>
        </div>
      )}

      {currentTab === 'reputation' && (
        <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
          <ChartCard
            title={`Temporal Decay Curve D(t) — ${ioc.type.toUpperCase()}`}
            subtitle={`Half-life t_half = ${halfLife} day(s) • Current Δt = ${currentDeltaDays}d`}
            tableData={decayCurve}
            tableColumns={[
              { key: 'day', label: 'Delta Days (Δt)' },
              { key: 'decay', label: 'Decay D(t)' },
            ]}
          >
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <LineChart data={decayCurve} margin={{ top: 10, right: 16, left: -10, bottom: 0 }}>
                  <CartesianGrid stroke="var(--tn-border)" strokeDasharray="3 3" opacity={0.5} />
                  <XAxis dataKey="day" tick={{ fill: 'var(--tn-text-secondary)', fontSize: 11 }} />
                  <YAxis domain={[0, 1]} tick={{ fill: 'var(--tn-text-secondary)', fontSize: 11 }} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: 'var(--tn-bg-elevated)',
                      borderColor: 'var(--tn-border)',
                      color: 'var(--tn-text-primary)',
                      fontSize: '12px',
                    }}
                    formatter={(val) => [val, 'D(t)']}
                    labelFormatter={(lbl) => `Δt = ${lbl} day(s)`}
                  />
                  <ReferenceLine x={halfLife} stroke="var(--tn-warning)" strokeDasharray="4 4" label={{ value: `t½=${halfLife}d`, fill: 'var(--tn-warning)', fontSize: 10 }} />
                  <Line type="monotone" dataKey="decay" stroke="var(--tn-accent-primary)" strokeWidth={2} dot />
                </LineChart>
              </ResponsiveContainer>
            </div>
          </ChartCard>

          <section className="rounded-lg border border-border bg-bg-card p-4 space-y-3">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-text-primary">Feed Consensus Inputs (Synthetic)</h2>
              <DemoBadge />
            </div>
            <p className="text-xs text-text-secondary">
              Weighted reputation score <code className="font-mono">S_rep = {ioc.riskDiagnostics?.sRep?.toFixed(3)}</code>{' '}
              multiplied by <code className="font-mono">D(t) = {ioc.riskDiagnostics?.decay?.toFixed(3)}</code> produces{' '}
              <strong className="text-text-primary">{ioc.riskBreakdown?.rep} / {RISK_CAPS.rep}</strong>.
            </p>
            <div className="space-y-2">
              {(ioc.riskInputs?.feedRecords || []).map((rec, idx) => (
                <div key={idx} className="flex items-center justify-between rounded border border-border/70 bg-bg-surface px-3 py-2 font-mono text-xs">
                  <span className="text-text-primary">Synthetic Feed #{idx + 1}</span>
                  <span className="text-text-secondary">
                    w={rec.weight} • c={rec.confidence} • score={rec.score}
                  </span>
                </div>
              ))}
            </div>
          </section>
        </div>
      )}

      {currentTab === 'events' && (
        <DataTable
          ariaLabel="Related telemetry events"
          rowKey="id"
          rows={data.events || []}
          emptyState={<EmptyState title="No events linked" description="No synthetic telemetry events reference this IOC." />}
          columns={[
            { key: 'id', label: 'Event ID', render: (r) => <span className="font-mono text-text-primary">{r.id}</span> },
            { key: 'eventType', label: 'Type', render: (r) => <span className="font-mono">{r.eventType}</span> },
            { key: 'severity', label: 'Severity', render: (r) => <SeverityBadge level={r.severity} /> },
            { key: 'asset', label: 'Asset', render: (r) => <span className="font-mono">{r.asset?.hostname || r.assetId}</span> },
            { key: 'user', label: 'User', render: (r) => <span className="font-mono">{r.user?.username || r.userId}</span> },
            { key: 'ewma', label: 'EWMA z', render: (r) => <span className="font-mono">{r.metadata?.ewmaZScore ?? '—'}</span> },
            { key: 'timestamp', label: 'Timestamp', render: (r) => formatTimestamp(r.timestamp, useUtc) },
          ]}
        />
      )}

      {currentTab === 'intel' && (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          {(data.intel || []).length ? (
            data.intel.map((ti) => (
              <div key={ti.id} className="rounded-lg border border-border bg-bg-card p-4 space-y-3">
                <div className="flex items-center justify-between">
                  <span className="font-mono text-xs font-semibold text-accent-primary">{ti.id}</span>
                  <DemoBadge />
                </div>
                <KeyValueList
                  items={[
                    { label: 'Provider', value: ti.provider },
                    { label: 'Threat Actor', value: ti.threatActor, mono: true },
                    { label: 'Malware Family', value: ti.malwareFamily },
                    { label: 'Campaign', value: ti.campaign },
                    { label: 'TLP', value: ti.tlp, mono: true },
                    { label: 'Confidence', value: formatPercent(ti.confidence), mono: true },
                  ]}
                />
              </div>
            ))
          ) : (
            <div className="md:col-span-2">
              <EmptyState title="No enrichment records" description="No synthetic threat-intel records matched this indicator." />
            </div>
          )}
        </div>
      )}

      {currentTab === 'mitre' && (
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          {(data.techniques || []).length ? (
            data.techniques.map((tech) => (
              <div key={tech.id} className="rounded-lg border border-border bg-bg-card p-4">
                <div className="flex items-center justify-between gap-2">
                  <Link to={ROUTES.MITRE} className="font-mono text-xs font-semibold text-accent-primary hover:underline">
                    {tech.id} — {tech.name}
                  </Link>
                  <span className="rounded border border-accent-secondary/40 bg-accent-secondary/15 px-2 py-0.5 font-mono text-[11px] text-accent-secondary">
                    M_conf {formatPercent(tech.confidence)}
                  </span>
                </div>
                <p className="mt-1 text-[11px] uppercase tracking-wider text-text-secondary">
                  Tactic: {tech.tactic?.name || tech.tacticId}
                </p>
                <p className="mt-2 text-xs text-text-secondary">{tech.description}</p>
              </div>
            ))
          ) : (
            <div className="md:col-span-2">
              <EmptyState title="No MITRE techniques mapped" description="This indicator has no associated MITRE ATT&CK techniques." />
            </div>
          )}
        </div>
      )}

      {currentTab === 'risk' && simulatedRisk && (
        <div className="space-y-4">
          <section className="rounded-lg border border-border bg-bg-card p-4 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                <h2 className="text-sm font-semibold text-text-primary">Explainable 6-Component Risk Breakdown</h2>
                <DemoBadge />
              </div>
              <div className="flex items-center gap-2">
                <span className="text-xs text-text-secondary">Headline Score:</span>
                <RiskBadge score={simulatedRisk.riskScore} />
              </div>
            </div>

            <ExplainBar
              breakdown={simulatedRisk.breakdown}
              caps={RISK_CAPS}
              totalScore={simulatedRisk.riskScore}
            />

            <DataTable
              ariaLabel="Risk contributor breakdown"
              rowKey="key"
              rows={simulatedRisk.contributors || []}
              columns={[
                { key: 'label', label: 'Contributor', render: (r) => <span className="font-medium text-text-primary">{r.label}</span> },
                { key: 'score', label: 'Score', align: 'right', render: (r) => <span className="font-mono font-semibold text-accent-primary">{r.score}</span> },
                { key: 'cap', label: 'Cap', align: 'right', render: (r) => <span className="font-mono text-text-secondary">{r.cap}</span> },
                { key: 'formula', label: 'Formula', render: (r) => <code className="font-mono text-[11px] text-text-secondary">{r.formula}</code> },
                { key: 'inputsSummary', label: 'Inputs That Produced It', render: (r) => <span className="text-xs text-text-primary">{r.inputsSummary}</span> },
              ]}
            />
          </section>

          <section className="rounded-lg border border-border bg-bg-card p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold text-text-primary">What would lower this score?</h3>
                <p className="text-xs text-text-secondary">
                  Move Δt forward below to simulate temporal decay in <code className="font-mono">evaluateIocRisk()</code> (reputation half-life {halfLife}d, recency τ=72h).
                </p>
              </div>
              <span className="font-mono text-xs text-accent-primary">
                Simulated Δt offset: +{extraDecayDays} day(s)
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-3">
              <input
                type="range"
                min="0"
                max="90"
                step="1"
                value={extraDecayDays}
                onChange={(e) => setExtraDecayDays(Number(e.target.value))}
                aria-label="Simulate days elapsed for temporal decay"
                className="w-64 accent-accent-primary"
              />
              {[0, 7, 14, 30, 60].map((d) => (
                <button
                  key={d}
                  type="button"
                  onClick={() => setExtraDecayDays(d)}
                  className={`rounded border px-2.5 py-1 font-mono text-xs ${
                    extraDecayDays === d
                      ? 'border-accent-primary bg-accent-primary/15 text-accent-primary'
                      : 'border-border bg-bg-surface text-text-secondary hover:text-text-primary'
                  }`}
                >
                  +{d}d
                </button>
              ))}
            </div>
          </section>
        </div>
      )}
    </div>
  );
}
