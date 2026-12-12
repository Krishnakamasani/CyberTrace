import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { RefreshCw } from 'lucide-react';
import { env } from '../config/env';
import { useAuth } from '../context/AuthContext';
import { useTheme } from '../context/ThemeContext';
import { useToast } from '../context/ToastContext';
import { useAsync } from '../hooks/useAsync';
import { useDocumentTitle } from '../hooks/useDocumentTitle';
import { RoleGate } from '../routes/RoleGate';
import { services } from '../services';
import { formatPercent, formatTimestamp } from '../utils/format';
import { DemoBadge, IOCBadge, RiskBadge, SeverityBadge, SimulatedBadge, StatusBadge } from '../components/badges';
import { BackendGapState, EmptyState, ErrorState, Loading, SearchBar, Tabs } from '../components/common';
import { PageHeader } from '../components/layout';

const TI_TABS = [
  { id: 'feeds', label: 'Feed Overview' },
  { id: 'actors', label: 'Threat Actors' },
  { id: 'malware', label: 'Malware Families' },
  { id: 'campaigns', label: 'Campaigns' },
  { id: 'enrichments', label: 'Enrichment Records' },
];

export default function ThreatIntelligence() {
  useDocumentTitle('Threat Intelligence');
  const { user } = useAuth();
  const { useUtc } = useTheme();
  const { addToast } = useToast();

  const [tab, setTab] = useState('feeds');
  const [search, setSearch] = useState('');
  const [syncing, setSyncing] = useState(false);

  const { data, loading, error, retry } = useAsync(() => services.threats.getOverview(), []);

  const handleSimulateSync = async () => {
    setSyncing(true);
    try {
      const res = await services.threats.simulateSync(user);
      addToast({
        title: env.useDemoData ? 'Simulated Feed Sync Complete' : 'Threat Intelligence Sync Complete',
        message: env.useDemoData
          ? `Updated ${res.feeds?.length || 0} synthetic feed(s) and appended ${res.addedCount} mock record.`
          : `Ingested ${res.addedCount} record(s)${res.usedFallback ? ' (DEMO / SYNTHETIC fallback)' : ''}.`,
        tone: 'info',
      });
      retry();
    } catch (err) {
      addToast({ title: 'Simulated Sync Failed', message: err?.message || 'Error', tone: 'critical' });
    } finally {
      setSyncing(false);
    }
  };

  const q = search.trim().toLowerCase();

  const filteredActors = useMemo(
    () =>
      (data?.actors || []).filter(
        (a) => !q || a.name.toLowerCase().includes(q) || a.description.toLowerCase().includes(q)
      ),
    [data, q]
  );

  const filteredMalware = useMemo(
    () =>
      (data?.malware || []).filter(
        (m) => !q || m.name.toLowerCase().includes(q) || m.family.toLowerCase().includes(q)
      ),
    [data, q]
  );

  const filteredCampaigns = useMemo(
    () =>
      (data?.campaigns || []).filter(
        (c) => !q || c.name.toLowerCase().includes(q) || c.actor.toLowerCase().includes(q)
      ),
    [data, q]
  );

  const filteredEnrichments = useMemo(
    () =>
      (data?.enrichments || []).filter(
        (e) =>
          !q ||
          e.threatActor.toLowerCase().includes(q) ||
          e.malwareFamily.toLowerCase().includes(q) ||
          e.campaign.toLowerCase().includes(q) ||
          e.ioc?.normalizedValue?.toLowerCase().includes(q)
      ),
    [data, q]
  );

  if (error) return <ErrorState error={error} onRetry={retry} />;
  if (loading && !data) return <Loading cards={2} rows={5} />;

  return (
    <div className="space-y-4">
      <PageHeader
        title="Threat Intelligence"
        subtitle={
          env.useDemoData
            ? 'Synthetic threat actors, campaigns, malware families, and simulated MISP/STIX feed telemetry'
            : 'Collected threat intelligence records from FastAPI (synthetic fallbacks are labeled explicitly)'
        }
        breadcrumbs={[{ label: 'Intelligence' }, { label: 'Threat Intelligence' }]}
        actions={
          <RoleGate allowedRoles={['ADMIN', 'ANALYST']}>
            <button
              type="button"
              disabled={syncing}
              onClick={handleSimulateSync}
              className="inline-flex items-center gap-1.5 rounded-md border border-accent-secondary/50 bg-accent-secondary/15 px-3 py-1.5 text-xs font-semibold text-accent-secondary transition-colors duration-150 hover:bg-accent-secondary/25 disabled:opacity-50"
            >
              <RefreshCw size={14} className={syncing ? 'animate-spin' : ''} aria-hidden="true" />
              <span>{syncing ? 'Syncing Feeds...' : env.useDemoData ? 'Simulate feed sync' : 'Sync Threat Feeds'}</span>
            </button>
          </RoleGate>
        }
      />

      {(env.useDemoData || data?.isSynthetic) && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-warning/40 bg-warning/10 px-4 py-2.5 text-xs text-text-primary">
          <div className="flex items-center gap-2">
            <DemoBadge />
            <span>
              Records marked <code className="font-mono">is_synthetic=true</code> come from ThreatNexus synthetic fallback feeds (no live MISP/TAXII URL configured).
            </span>
          </div>
          <SimulatedBadge label="SYNTHETIC FALLBACK ACTIVE" />
        </div>
      )}

      {data?.feedsGap && tab === 'feeds' && (
        <BackendGapState
          title="Live Connector Health Derived From Stored Records"
          endpoint={data.feedsGap}
          description="Showing provider summaries grouped from GET /api/intelligence; dedicated connector health metrics endpoint is not implemented."
        />
      )}

      <div className="flex flex-wrap items-center justify-between gap-3">
        <Tabs tabs={TI_TABS} value={tab} onChange={setTab} syncToUrl ariaLabel="Threat intelligence sections" />
        <SearchBar
          value={search}
          onChange={setSearch}
          placeholder="Filter actors, malware, campaigns, or IOCs..."
          ariaLabel="Filter threat intelligence"
          className="w-64"
        />
      </div>

      {tab === 'feeds' && (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          {(data?.feeds || []).map((f) => (
            <div key={f.id} className="rounded-lg border border-border bg-bg-card p-4 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <h2 className="text-sm font-semibold text-text-primary">{f.name}</h2>
                <div className="flex items-center gap-1.5">
                  <SimulatedBadge />
                  <StatusBadge status={f.health} />
                </div>
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-xs text-text-secondary">
                <span>Type: {f.type}</span>
                <span>Records: {f.recordCount.toLocaleString()}</span>
                <span>Last sync: {formatTimestamp(f.lastSync, useUtc)}</span>
              </div>
            </div>
          ))}
        </div>
      )}

      {tab === 'actors' && (
        filteredActors.length ? (
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            {filteredActors.map((a) => (
              <div key={a.id} className="rounded-lg border border-border bg-bg-card p-4 space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <h2 className="font-mono text-sm font-semibold text-accent-primary">{a.name}</h2>
                  <DemoBadge />
                </div>
                <p className="text-xs text-text-secondary">{a.description}</p>
                <div className="flex flex-wrap items-center gap-2 text-[11px] text-text-secondary">
                  <span>Motivation: <strong className="text-text-primary">{a.motivation}</strong></span>
                  <span>• Confidence: <strong className="font-mono text-text-primary">{formatPercent(a.confidence)}</strong></span>
                </div>
                <div className="flex flex-wrap gap-1.5 pt-1">
                  {a.techniques.map((tid) => (
                    <Link
                      key={tid}
                      to={`/mitre?q=${encodeURIComponent(tid)}`}
                      className="rounded border border-border bg-bg-surface px-1.5 py-0.5 font-mono text-[11px] text-accent-secondary hover:border-accent-primary"
                    >
                      {tid}
                    </Link>
                  ))}
                </div>
              </div>
            ))}
          </div>
        ) : (
          <EmptyState />
        )
      )}

      {tab === 'malware' && (
        filteredMalware.length ? (
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            {filteredMalware.map((m) => (
              <div key={m.id} className="rounded-lg border border-border bg-bg-card p-4 space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <h2 className="text-sm font-semibold text-text-primary">{m.name}</h2>
                  <SeverityBadge level={m.severity} />
                </div>
                <p className="text-xs text-text-secondary">{m.description}</p>
                <div className="flex flex-wrap gap-3 font-mono text-[11px] text-text-secondary">
                  <span>Family: {m.family}</span>
                  <span>YARA: {m.yaraRule}</span>
                </div>
              </div>
            ))}
          </div>
        ) : (
          <EmptyState />
        )
      )}

      {tab === 'campaigns' && (
        filteredCampaigns.length ? (
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            {filteredCampaigns.map((c) => (
              <div key={c.id} className="rounded-lg border border-border bg-bg-card p-4 space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <h2 className="text-sm font-semibold text-text-primary">{c.name}</h2>
                  <StatusBadge status={c.status} />
                </div>
                <div className="flex flex-wrap gap-3 text-xs text-text-secondary">
                  <span>Actor: <strong className="font-mono text-accent-primary">{c.actor}</strong></span>
                  <span>Sector: {c.targetSector}</span>
                  <span>Confidence: <strong className="font-mono">{formatPercent(c.confidence)}</strong></span>
                </div>
              </div>
            ))}
          </div>
        ) : (
          <EmptyState />
        )
      )}

      {tab === 'enrichments' && (
        filteredEnrichments.length ? (
          <div className="space-y-2">
            {filteredEnrichments.map((enr) => (
              <div key={enr.id} className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border bg-bg-card p-3 text-xs">
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    {enr.ioc ? (
                      <Link to={`/iocs/${enr.ioc.id}`} className="font-mono font-semibold text-accent-primary hover:underline">
                        {enr.ioc.normalizedValue}
                      </Link>
                    ) : (
                      <span className="font-mono">{enr.iocId}</span>
                    )}
                    {enr.ioc && <IOCBadge type={enr.ioc.type} />}
                    {enr.ioc && <RiskBadge score={enr.ioc.riskScore} />}
                  </div>
                  <div className="text-text-secondary">
                    Actor: <strong className="text-text-primary">{enr.threatActor}</strong> • Malware:{' '}
                    <strong className="text-text-primary">{enr.malwareFamily}</strong> • Campaign: {enr.campaign}
                  </div>
                </div>
                <div className="flex items-center gap-2 font-mono text-[11px] text-text-secondary">
                  <span>{enr.tlp}</span>
                  <span>{formatPercent(enr.confidence)}</span>
                </div>
              </div>
            ))}
          </div>
        ) : (
          <EmptyState />
        )
      )}
    </div>
  );
}
