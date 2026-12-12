import { useState } from 'react';
import { Link } from 'react-router-dom';
import { ChevronDown, ChevronRight, Microscope, Play } from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { env } from '../config/env';
import { useAuth } from '../context/AuthContext';
import { useTheme } from '../context/ThemeContext';
import { useToast } from '../context/ToastContext';
import { useAsync } from '../hooks/useAsync';
import { useDocumentTitle } from '../hooks/useDocumentTitle';
import { RoleGate } from '../routes/RoleGate';
import { services } from '../services';
import { formatBytes, formatTimestamp } from '../utils/format';
import { DemoBadge, IOCBadge, RiskBadge, SeverityBadge, SimulatedBadge } from '../components/badges';
import { ChartCard } from '../components/charts';
import { ErrorState, KeyValueList, Loading } from '../components/common';
import { PageHeader } from '../components/layout';

export default function Forensics() {
  useDocumentTitle('Forensics');
  const { user } = useAuth();
  const { useUtc } = useTheme();
  const { addToast } = useToast();

  const [selectedId, setSelectedId] = useState(env.useDemoData ? 'FOR-0001' : '');
  const [scanProgress, setScanProgress] = useState(0);
  const [scanning, setScanning] = useState(false);
  const [revealedIds, setRevealedIds] = useState(env.useDemoData ? { 'FOR-0001': true } : {});
  const [inspectionMap, setInspectionMap] = useState({});
  const [prodOpen, setProdOpen] = useState(false);

  const listState = useAsync(() => services.forensics.list(), []);
  const activeId = selectedId || listState.data?.artifacts?.[0]?.id || '';
  const detailState = useAsync(
    () => (activeId ? services.forensics.getArtifact(activeId) : Promise.resolve(null)),
    [activeId]
  );

  const handleRunScan = async () => {
    if (!activeId) return;
    setScanning(true);
    setScanProgress(20);
    const timer = setInterval(() => {
      setScanProgress((p) => (p < 85 ? p + 20 : p));
    }, 120);

    try {
      const scanRes = await services.forensics.simulateScan(activeId, user);
      clearInterval(timer);
      setScanProgress(100);
      setRevealedIds((prev) => ({ ...prev, [activeId]: true }));
      if (scanRes?.inspection) {
        setInspectionMap((prev) => ({ ...prev, [activeId]: scanRes.inspection }));
      }
      addToast({
        title: env.useDemoData ? 'Simulated Forensic Inspection Complete' : 'Forensic Inspection Complete',
        message: env.useDemoData
          ? 'Seeded PCAP/YARA findings displayed (SIMULATED — not live binary analysis).'
          : `Inspected ${activeId} via POST /api/forensics/inspect.`,
        tone: 'info',
      });
    } catch (err) {
      clearInterval(timer);
      addToast({ title: 'Simulated Scan Failed', message: err?.message || 'Error', tone: 'critical' });
    } finally {
      setScanning(false);
    }
  };

  if (listState.error) return <ErrorState error={listState.error} onRetry={listState.retry} />;
  if (listState.loading && !listState.data) return <Loading cards={2} rows={6} />;

  const artifacts = listState.data?.artifacts || [];
  const artifact = detailState.data?.artifact;
  const relatedIocs = detailState.data?.relatedIocs || [];
  const revealed = Boolean(revealedIds[activeId]);
  const liveInspection = inspectionMap[activeId];

  return (
    <div className="space-y-4">
      <PageHeader
        title={env.useDemoData ? 'Digital Forensics Lab (Simulated)' : 'Digital Forensics Lab'}
        subtitle={
          env.useDemoData
            ? 'Inspect synthetic PCAP metadata, beacon jitter intervals, and seeded YARA rule matches'
            : 'Inspect stored evidence artifacts via FastAPI Scapy PCAP & YARA engines'
        }
        breadcrumbs={[{ label: 'Forensics' }, { label: 'Forensics' }]}
        actions={
          <RoleGate allowedRoles={['ADMIN', 'ANALYST', 'RESPONDER']}>
            <button
              type="button"
              disabled={scanning || !activeId}
              onClick={handleRunScan}
              className="inline-flex items-center gap-1.5 rounded-md border border-accent-secondary/60 bg-accent-secondary/15 px-3 py-1.5 text-xs font-semibold text-accent-secondary hover:bg-accent-secondary/25 disabled:opacity-50"
            >
              <Play size={14} aria-hidden="true" />
              <span>
                {scanning
                  ? `Running Scan (${scanProgress}%)`
                  : env.useDemoData
                    ? 'Run simulated scan'
                    : 'Run Forensic Inspection'}
              </span>
            </button>
          </RoleGate>
        }
      />

      {env.useDemoData && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-accent-secondary/50 bg-accent-secondary/10 px-4 py-2.5 text-xs text-text-primary">
          <div className="flex items-center gap-2">
            <SimulatedBadge label="SIMULATED SCAN, NOT REAL FORENSIC ANALYSIS" />
            <DemoBadge />
          </div>
          <span className="text-text-secondary">
            No local files are executed; PCAP and YARA results are seeded synthetic demonstrations.
          </span>
        </div>
      )}

      {/* Artifact Picker */}
      <div className="flex flex-wrap gap-2">
        {artifacts.map((art) => (
          <button
            key={art.id}
            type="button"
            onClick={() => {
              setSelectedId(art.id);
              setScanProgress(0);
            }}
            className={`inline-flex items-center gap-2 rounded-md border px-3 py-2 text-xs transition-colors duration-150 ${
              selectedId === art.id
                ? 'border-accent-primary bg-accent-primary/15 text-accent-primary'
                : 'border-border bg-bg-card text-text-secondary hover:text-text-primary'
            }`}
          >
            <Microscope size={14} aria-hidden="true" />
            <span className="font-mono font-semibold">{art.filename}</span>
            <span className="text-[10px] opacity-80">({art.incidentId})</span>
          </button>
        ))}
      </div>

      {detailState.error ? (
        <ErrorState error={detailState.error} onRetry={detailState.retry} />
      ) : detailState.loading || !artifact ? (
        <Loading cards={1} rows={5} />
      ) : (
        <>
          <section className="rounded-lg border border-border bg-bg-card p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-sm font-semibold text-text-primary">Artifact Metadata</h2>
              <div className="flex items-center gap-2">
                <Link
                  to={`/incidents/${artifact.incidentId}`}
                  className="font-mono text-xs text-accent-primary hover:underline"
                >
                  Incident {artifact.incidentId} →
                </Link>
                <DemoBadge />
              </div>
            </div>

            <KeyValueList
              items={[
                { label: 'Filename', value: artifact.filename, mono: true, copyValue: artifact.filename },
                { label: 'Artifact Type', value: artifact.artifactType || artifact.evidenceType, mono: true },
                { label: 'File Size', value: formatBytes(artifact.size), mono: true },
                { label: 'Magic Bytes', value: artifact.magicBytes || 'Server-verified', mono: true },
                { label: 'SHA-256', value: artifact.sha256, mono: true, copyValue: artifact.sha256 },
                { label: 'Collected At', value: formatTimestamp(artifact.collectedAt, useUtc) },
              ]}
            />
          </section>

          {liveInspection && (
            <section className="rounded-lg border border-accent-primary/40 bg-bg-card p-4 space-y-2 text-xs">
              <h2 className="text-sm font-semibold text-accent-primary">Live Backend Inspection Result</h2>
              <pre className="max-h-64 overflow-auto rounded border border-border bg-bg-surface p-3 font-mono text-[11px] text-text-primary">
                {JSON.stringify(liveInspection, null, 2)}
              </pre>
            </section>
          )}

          {revealed ? (
            <>
              <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                <ChartCard
                  title="PCAP Protocol Breakdown (Simulated)"
                  subtitle={`Total packets: ${artifact.pcapSummary?.totalPackets?.toLocaleString() || 0}`}
                  tableData={artifact.pcapSummary?.protocols || []}
                  tableColumns={[
                    { key: 'name', label: 'Protocol / Event' },
                    { key: 'count', label: 'Count' },
                  ]}
                  actions={<SimulatedBadge />}
                >
                  <div className="h-56">
                    <ResponsiveContainer width="100%" height="100%">
                      <BarChart data={artifact.pcapSummary?.protocols || []} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
                        <CartesianGrid stroke="var(--tn-border)" strokeDasharray="3 3" opacity={0.5} />
                        <XAxis dataKey="name" tick={{ fill: 'var(--tn-text-secondary)', fontSize: 10 }} />
                        <YAxis tick={{ fill: 'var(--tn-text-secondary)', fontSize: 11 }} />
                        <Tooltip
                          contentStyle={{
                            backgroundColor: 'var(--tn-bg-elevated)',
                            borderColor: 'var(--tn-border)',
                            color: 'var(--tn-text-primary)',
                            fontSize: '12px',
                          }}
                        />
                        <Bar dataKey="count" fill="var(--tn-accent-primary)" radius={[3, 3, 0, 0]} />
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                </ChartCard>

                <ChartCard
                  title="Beacon Interval Jitter (Simulated)"
                  subtitle="Observed inter-arrival interval across C2 flows (seconds)"
                  tableData={artifact.pcapSummary?.beaconIntervals || []}
                  tableColumns={[
                    { key: 'idx', label: 'Beacon #' },
                    { key: 'intervalSec', label: 'Interval (sec)' },
                  ]}
                  actions={<SimulatedBadge />}
                >
                  <div className="h-56">
                    <ResponsiveContainer width="100%" height="100%">
                      <LineChart data={artifact.pcapSummary?.beaconIntervals || []} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
                        <CartesianGrid stroke="var(--tn-border)" strokeDasharray="3 3" opacity={0.5} />
                        <XAxis dataKey="idx" tick={{ fill: 'var(--tn-text-secondary)', fontSize: 11 }} />
                        <YAxis tick={{ fill: 'var(--tn-text-secondary)', fontSize: 11 }} />
                        <Tooltip
                          contentStyle={{
                            backgroundColor: 'var(--tn-bg-elevated)',
                            borderColor: 'var(--tn-border)',
                            color: 'var(--tn-text-primary)',
                            fontSize: '12px',
                          }}
                          formatter={(v) => [`${v}s`, 'Interval']}
                        />
                        <Line type="monotone" dataKey="intervalSec" stroke="var(--tn-warning)" strokeWidth={2} dot />
                      </LineChart>
                    </ResponsiveContainer>
                  </div>
                </ChartCard>
              </div>

              <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                <section className="rounded-lg border border-border bg-bg-card p-4 space-y-3">
                  <div className="flex items-center justify-between">
                    <h2 className="text-sm font-semibold text-text-primary">Top Talkers &amp; DNS Queries</h2>
                    <SimulatedBadge />
                  </div>
                  <div className="space-y-2 text-xs">
                    {(artifact.pcapSummary?.topTalkers || []).map((t, idx) => (
                      <div key={idx} className="rounded border border-border/70 bg-bg-surface p-2.5 font-mono">
                        <div className="text-text-primary">
                          {t.src} → <span className="text-critical">{t.dst}</span>
                        </div>
                        <div className="mt-0.5 text-[11px] text-text-secondary">
                          {t.packets} packets • {t.bytes}
                        </div>
                      </div>
                    ))}
                    {(artifact.pcapSummary?.dnsQueries || []).map((d, idx) => (
                      <div key={idx} className="rounded border border-border/70 bg-bg-surface p-2.5 font-mono">
                        <span className="text-accent-primary">{d.query}</span> ({d.type}) → {d.resolvedTo} ({d.count}x)
                      </div>
                    ))}
                  </div>
                </section>

                <section className="rounded-lg border border-border bg-bg-card p-4 space-y-3">
                  <div className="flex items-center justify-between">
                    <h2 className="text-sm font-semibold text-text-primary">YARA Rule Matches (Simulated)</h2>
                    <SimulatedBadge />
                  </div>
                  <div className="space-y-2">
                    {(artifact.yaraMatches || []).map((y, idx) => (
                      <div key={idx} className="rounded border border-border/70 bg-bg-surface p-3 text-xs space-y-1.5">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono font-semibold text-text-primary">{y.ruleName}</span>
                          <SeverityBadge level={y.severity} />
                        </div>
                        <div className="font-mono text-[11px] text-text-secondary">Namespace: {y.namespace}</div>
                        <div className="flex flex-wrap gap-1.5">
                          {(y.matchedStrings || []).map((ms, mIdx) => (
                            <code key={mIdx} className="rounded bg-bg-card px-1.5 py-0.5 font-mono text-[11px] text-warning">
                              {ms}
                            </code>
                          ))}
                        </div>
                      </div>
                    ))}
                  </div>
                </section>
              </div>
            </>
          ) : (
            <div className="rounded-lg border border-dashed border-border bg-bg-card p-6 text-center text-xs text-text-secondary">
              Click <strong>Run simulated scan</strong> above to inspect the seeded PCAP &amp; YARA results for {artifact.filename}.
            </div>
          )}

          {/* Related IOCs & Production Architecture Note */}
          <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
            <section className="rounded-lg border border-border bg-bg-card p-4 space-y-2.5">
              <h2 className="text-sm font-semibold text-text-primary">Extracted Indicator Links</h2>
              <div className="space-y-2">
                {relatedIocs.map((ioc) => (
                  <Link
                    key={ioc.id}
                    to={`/iocs/${ioc.id}`}
                    className="flex items-center justify-between gap-2 rounded border border-border/70 bg-bg-surface px-3 py-2 text-xs hover:border-accent-primary"
                  >
                    <div className="flex items-center gap-2 min-w-0">
                      <IOCBadge type={ioc.type} />
                      <span className="truncate font-mono text-text-primary">{ioc.normalizedValue}</span>
                    </div>
                    <RiskBadge score={ioc.riskScore} />
                  </Link>
                ))}
              </div>
            </section>

            <section className="rounded-lg border border-border bg-bg-card p-4">
              <button
                type="button"
                onClick={() => setProdOpen((o) => !o)}
                aria-expanded={prodOpen}
                className="flex w-full items-center justify-between text-left text-xs font-semibold text-text-primary"
              >
                <span>How this works in production</span>
                {prodOpen ? <ChevronDown size={16} aria-hidden="true" /> : <ChevronRight size={16} aria-hidden="true" />}
              </button>
              {prodOpen && (
                <p className="mt-2.5 text-xs text-text-secondary">
                  In the full FastAPI backend, PCAP artifacts are parsed safely using <code className="font-mono">scapy</code>{' '}
                  in headers-only mode (no payload execution) inside an isolated worker, and static byte patterns are evaluated via{' '}
                  <code className="font-mono">yara-python</code> with strict per-artifact execution timeouts and size caps.
                </p>
              )}
            </section>
          </div>
        </>
      )}
    </div>
  );
}
