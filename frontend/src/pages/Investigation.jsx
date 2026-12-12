import { useMemo, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
import { CheckCircle2, Clock, Edit3, Plus, Sparkles, Trash2 } from 'lucide-react';
import { env } from '../config/env';
import { PLANES, RISK_CAPS } from '../config/scoringConfig';
import { ROUTES } from '../config/routes';
import { SCENARIO_META } from '../config/envHints';
import { useAuth } from '../context/AuthContext';
import { useTheme } from '../context/ThemeContext';
import { useToast } from '../context/ToastContext';
import { useAsync } from '../hooks/useAsync';
import { useDocumentTitle } from '../hooks/useDocumentTitle';
import { RoleGate } from '../routes/RoleGate';
import { services } from '../services';
import { formatPercent, formatTimestamp } from '../utils/format';
import {
  DemoBadge,
  IOCBadge,
  RiskBadge,
  SeverityBadge,
  SimulatedBadge,
  StatusBadge,
} from '../components/badges';
import {
  ErrorState,
  ExplainBar,
  Loading,
  SearchBar,
  Timeline,
} from '../components/common';
import { PageHeader } from '../components/layout';

const QUESTIONS = [
  { id: 'q1', num: 1, title: 'What happened' },
  { id: 'q2', num: 2, title: 'When' },
  { id: 'q3', num: 3, title: 'Which assets' },
  { id: 'q4', num: 4, title: 'Which users' },
  { id: 'q5', num: 5, title: 'Which IOCs' },
  { id: 'q6', num: 6, title: 'Which techniques' },
  { id: 'q7', num: 7, title: 'What evidence' },
  { id: 'q8', num: 8, title: 'What actions' },
];

export default function Investigation() {
  const { incidentId } = useParams();
  const navigate = useNavigate();
  const { user } = useAuth();
  const { useUtc } = useTheme();
  const { addToast } = useToast();

  const targetId = incidentId || (env.useDemoData ? SCENARIO_META.primaryIncidentId : '');
  const [aiResult, setAiResult] = useState(null);
  const [orchestrating, setOrchestrating] = useState(false);

  const { data, loading, error, retry } = useAsync(
    () => services.investigation.get(targetId),
    [targetId]
  );

  useDocumentTitle(data?.incident ? `Investigation ${data.incident.incidentId}` : 'Investigation');

  const [activeQ, setActiveQ] = useState('q1');
  const [timelineFilter, setTimelineFilter] = useState('');
  const [timeWindow, setTimeWindow] = useState('all'); // all | 3h | 1h
  const [selectedEvent, setSelectedEvent] = useState(null);

  const [noteText, setNoteText] = useState('');
  const [editingNoteId, setEditingNoteId] = useState(null);
  const [editingText, setEditingText] = useState('');
  const [savingNote, setSavingNote] = useState(false);

  const incident = data?.incident;

  const filteredTimeline = useMemo(() => {
    const items = incident?.timeline || [];
    const q = timelineFilter.trim().toLowerCase();
    const latestTs = items.length ? Math.max(...items.map((i) => new Date(i.timestamp).getTime())) : 0;
    const windowMs = timeWindow === '1h' ? 3600 * 1000 : timeWindow === '3h' ? 3 * 3600 * 1000 : Infinity;

    return items.filter((item) => {
      if (windowMs !== Infinity) {
        const diff = latestTs - new Date(item.timestamp).getTime();
        if (diff > windowMs) return false;
      }
      if (q) {
        return (
          item.action.toLowerCase().includes(q) ||
          (item.detail || '').toLowerCase().includes(q) ||
          (item.actor || '').toLowerCase().includes(q)
        );
      }
      return true;
    });
  }, [incident, timelineFilter, timeWindow]);

  const questionStatus = useMemo(() => {
    if (!data) return {};
    return {
      q1: Boolean(data.incident?.description),
      q2: (data.incident?.timeline || []).length > 0,
      q3: (data.assets || []).length > 0,
      q4: (data.users || []).length > 0,
      q5: (data.iocs || []).length > 0,
      q6: (data.techniques || []).length > 0,
      q7: (data.evidence || []).length > 0,
      q8: (data.incident?.responseActions || []).length > 0,
    };
  }, [data]);

  const handleAddNote = async (e) => {
    e.preventDefault();
    if (!noteText.trim() || !incident) return;
    setSavingNote(true);
    try {
      await services.incidents.addNote(incident.id, noteText, user);
      setNoteText('');
      addToast({ title: 'Note Saved', message: 'Investigation note persisted in sessionStorage.', tone: 'success' });
      retry();
    } catch (err) {
      addToast({ title: 'Failed to save note', message: err?.message || 'Error', tone: 'critical' });
    } finally {
      setSavingNote(false);
    }
  };

  const handleSaveEdit = async (noteId) => {
    if (!editingText.trim() || !incident) return;
    setSavingNote(true);
    try {
      await services.incidents.editNote(incident.id, noteId, editingText, user);
      setEditingNoteId(null);
      setEditingText('');
      addToast({ title: 'Note Updated', tone: 'success' });
      retry();
    } catch (err) {
      addToast({ title: 'Failed to update note', message: err?.message || 'Error', tone: 'critical' });
    } finally {
      setSavingNote(false);
    }
  };

  const handleDeleteNote = async (noteId) => {
    if (!incident) return;
    setSavingNote(true);
    try {
      await services.incidents.deleteNote(incident.id, noteId, user);
      addToast({ title: 'Note Deleted', tone: 'info' });
      retry();
    } catch (err) {
      addToast({ title: 'Failed to delete note', message: err?.message || 'Error', tone: 'critical' });
    } finally {
      setSavingNote(false);
    }
  };

  const handleOrchestrate = async () => {
    if (!incident || env.useDemoData) return;
    setOrchestrating(true);
    try {
      const res = await services.investigation.orchestrate(incident.incidentId, '');
      setAiResult(res);
      addToast({ title: 'AI Orchestration Complete', message: 'Partitioned workers returned verdicts.', tone: 'success' });
    } catch (err) {
      addToast({ title: 'Orchestration Failed', message: err?.message || 'Error', tone: 'critical' });
    } finally {
      setOrchestrating(false);
    }
  };

  if (error) return <ErrorState error={error} onRetry={retry} />;
  if (loading && !data) return <Loading cards={3} rows={6} />;

  const primaryIoc = data?.primaryIoc;
  const noisyOr = data?.noisyOr;

  return (
    <div className="space-y-4">
      <PageHeader
        title={`Investigation — ${incident.incidentId}`}
        subtitle={incident.title}
        breadcrumbs={[
          { label: 'Operate' },
          { label: 'Incidents', to: ROUTES.INCIDENTS },
          { label: incident.incidentId, to: `/incidents/${incident.id}` },
          { label: 'Investigation' },
        ]}
        actions={
          <>
            <SeverityBadge level={incident.severity} />
            <StatusBadge status={incident.status} />
            <label className="flex items-center gap-1.5 text-xs text-text-secondary">
              <span>Switch:</span>
              <select
                value={incident.id}
                onChange={(e) => navigate(`/investigation/${e.target.value}`)}
                aria-label="Select incident to investigate"
                className="rounded-md border border-border bg-bg-card px-2.5 py-1.5 font-mono text-xs text-text-primary focus:border-accent-primary focus:outline-none"
              >
                {(data.incidentsList || []).map((inc) => (
                  <option key={inc.id} value={inc.id}>
                    {inc.incidentId} ({inc.severity})
                  </option>
                ))}
              </select>
            </label>
          </>
        }
      />

      <section className="rounded-lg border border-accent-secondary/40 bg-accent-secondary/10 p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Sparkles size={16} className="text-accent-secondary" aria-hidden="true" />
            <h2 className="text-xs font-semibold uppercase tracking-wider text-accent-secondary">
              {data.aiVerdict?.label || 'MULTI-AGENT AI ORCHESTRATION & NOISY-OR CORRELATION'}
            </h2>
            {env.useDemoData && (
              <>
                <SimulatedBadge />
                <DemoBadge />
              </>
            )}
          </div>
          <div className="flex items-center gap-2">
            <span className="font-mono text-xs font-semibold text-text-primary">
              Corroboration P(incident): {noisyOr?.score ?? 0}%
            </span>
            {!env.useDemoData && (
              <RoleGate allowedRoles={['ADMIN', 'ANALYST', 'RESPONDER']}>
                <button
                  type="button"
                  disabled={orchestrating}
                  onClick={handleOrchestrate}
                  className="rounded border border-accent-secondary/60 bg-accent-secondary/20 px-2.5 py-1 text-[11px] font-semibold text-accent-secondary hover:bg-accent-secondary/30 disabled:opacity-50"
                >
                  {orchestrating ? 'Running Workers...' : 'Run AI Orchestrator'}
                </button>
              </RoleGate>
            )}
          </div>
        </div>
        {aiResult ? (
          <p className="mt-2 text-xs text-text-primary">
            Workers executed: {Object.keys(aiResult.workers || {}).join(', ')} — Verdict:{' '}
            <strong>{aiResult.workers?.IncidentTriage?.recommended_stage || 'Triaged'}</strong>
          </p>
        ) : (
          <p className="mt-2 text-xs text-text-primary">
            {data.aiVerdict?.summary || `Correlated ${data.iocs?.length || 0} IOC(s), ${data.assets?.length || 0} asset(s), and ${data.evidence?.length || 0} evidence artifact(s).`}
          </p>
        )}
      </section>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        {/* Left rail: 8 investigation questions */}
        <aside className="lg:col-span-3 space-y-2" aria-label="8 Investigation Questions">
          <div className="rounded-lg border border-border bg-bg-card p-3 space-y-1.5">
            <h2 className="mb-2 text-xs font-semibold uppercase tracking-wider text-text-secondary">
              8-Question Attack Context
            </h2>
            {QUESTIONS.map((q) => {
              const answered = questionStatus[q.id];
              const active = activeQ === q.id;
              return (
                <a
                  key={q.id}
                  href={`#${q.id}`}
                  onClick={() => setActiveQ(q.id)}
                  className={`flex items-center justify-between gap-2 rounded border px-2.5 py-2 text-xs transition-colors duration-150 ${
                    active
                      ? 'border-accent-primary bg-accent-primary/15 text-text-primary'
                      : 'border-border/70 bg-bg-surface/60 text-text-secondary hover:border-accent-primary/50 hover:text-text-primary'
                  }`}
                >
                  <span className="font-medium">
                    {q.num}. {q.title}
                  </span>
                  <span
                    className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[10px] font-semibold ${
                      answered ? 'bg-success/15 text-success' : 'bg-warning/15 text-warning'
                    }`}
                  >
                    {answered ? <CheckCircle2 size={14} aria-hidden="true" /> : <Clock size={14} aria-hidden="true" />}
                    {answered ? 'Answered' : 'Needs review'}
                  </span>
                </a>
              );
            })}
          </div>

          {selectedEvent && (
            <div className="rounded-lg border border-accent-primary/60 bg-accent-primary/10 p-3 text-xs space-y-1.5">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-accent-primary">Cross-Highlighting Active</span>
                <button
                  type="button"
                  onClick={() => setSelectedEvent(null)}
                  className="text-[11px] text-text-primary underline"
                >
                  Clear
                </button>
              </div>
              <p className="text-text-secondary">{selectedEvent.action}</p>
            </div>
          )}
        </aside>

        {/* Main Responsive Canvas */}
        <div className="lg:col-span-9 space-y-4">
          {/* Q1 & Risk Explanation + Noisy-OR */}
          <section id="q1" className="rounded-lg border border-border bg-bg-card p-4 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-sm font-semibold text-text-primary">
                1. What happened &amp; Risk Explanation
              </h2>
              <div className="flex items-center gap-2">
                {primaryIoc && <RiskBadge score={primaryIoc.riskScore} />}
                <DemoBadge />
              </div>
            </div>
            <p className="text-xs text-text-secondary">{incident.description}</p>

            {primaryIoc && (
              <ExplainBar
                breakdown={primaryIoc.riskBreakdown}
                caps={RISK_CAPS}
                totalScore={primaryIoc.riskScore}
              />
            )}

            {/* Noisy-OR 5-plane corroboration view */}
            <div className="rounded-md border border-border bg-bg-surface/70 p-3 space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <span className="font-semibold text-text-primary">
                  Multi-Plane Noisy-OR Corroboration (Threshold ≥ 75)
                </span>
                <span className="font-mono font-semibold text-accent-primary">
                  P(incident) = {noisyOr?.score}%
                </span>
              </div>
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-5">
                {PLANES.map((plane) => {
                  const match = noisyOr?.planeBreakdown?.find((p) => p.plane === plane);
                  return (
                    <div
                      key={plane}
                      className={`rounded border px-2.5 py-2 text-[11px] ${
                        match
                          ? 'border-accent-primary/50 bg-accent-primary/10 text-text-primary'
                          : 'border-border/60 bg-bg-card text-text-secondary opacity-55'
                      }`}
                    >
                      <div className="truncate font-semibold" title={plane}>{plane}</div>
                      <div className="mt-1 font-mono text-xs">
                        {match ? `p=${match.effectiveProb}` : 'No signal'}
                      </div>
                    </div>
                  );
                })}
              </div>
            </div>
          </section>

          {/* Q2: Timeline */}
          <section id="q2" className="rounded-lg border border-border bg-bg-card p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <h2 className="text-sm font-semibold text-text-primary">2. When (Interactive Timeline)</h2>
                <DemoBadge />
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <div className="inline-flex rounded border border-border bg-bg-surface p-0.5 text-[11px]">
                  {[
                    { id: 'all', label: 'Full window' },
                    { id: '3h', label: 'Last 3h' },
                    { id: '1h', label: 'Last 1h' },
                  ].map((w) => (
                    <button
                      key={w.id}
                      type="button"
                      onClick={() => setTimeWindow(w.id)}
                      className={`rounded px-2 py-0.5 ${
                        timeWindow === w.id ? 'bg-accent-primary/20 text-accent-primary' : 'text-text-secondary'
                      }`}
                    >
                      {w.label}
                    </button>
                  ))}
                </div>
                <SearchBar
                  value={timelineFilter}
                  onChange={setTimelineFilter}
                  placeholder="Filter timeline..."
                  ariaLabel="Filter timeline events"
                  className="w-48"
                />
              </div>
            </div>
            <p className="text-[11px] text-text-secondary">
              Click any timeline item to cross-highlight related IOCs, assets, and MITRE techniques below.
            </p>
            <Timeline
              items={filteredTimeline}
              selectedId={selectedEvent?.id}
              onSelect={(item) =>
                setSelectedEvent((prev) => (prev?.id === item.id ? null : item))
              }
            />
          </section>

          {/* Q3 & Q4: Assets & Users */}
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            <section id="q3" className="rounded-lg border border-border bg-bg-card p-4 space-y-2.5">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-text-primary">3. Which Assets ({data.assets?.length || 0})</h2>
                <DemoBadge />
              </div>
              <div className="space-y-2">
                {(data.assets || []).map((ast) => {
                  const highlighted = selectedEvent?.assetId === ast.id;
                  return (
                    <div
                      key={ast.id}
                      className={`rounded border p-2.5 text-xs ${
                        highlighted
                          ? 'border-accent-primary bg-accent-primary/15'
                          : 'border-border/70 bg-bg-surface/60'
                      }`}
                    >
                      <div className="flex items-center justify-between">
                        <span className="font-mono font-semibold text-text-primary">{ast.hostname}</span>
                        <span className="font-mono text-warning">Criticality {ast.criticality}</span>
                      </div>
                      <div className="mt-0.5 text-[11px] text-text-secondary">
                        {ast.ip} • {ast.os} • {ast.department}
                      </div>
                    </div>
                  );
                })}
              </div>
            </section>

            <section id="q4" className="rounded-lg border border-border bg-bg-card p-4 space-y-2.5">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-text-primary">4. Which Users ({data.users?.length || 0})</h2>
                <DemoBadge />
              </div>
              <div className="space-y-2">
                {(data.users || []).map((u) => (
                  <div key={u.id} className="rounded border border-border/70 bg-bg-surface/60 p-2.5 text-xs">
                    <div className="flex items-center justify-between">
                      <span className="font-mono font-semibold text-accent-primary">@{u.username}</span>
                      <span className="font-mono text-[11px] text-text-secondary">{u.role}</span>
                    </div>
                    <div className="mt-0.5 text-[11px] text-text-secondary">
                      {u.name} • {u.department}
                    </div>
                  </div>
                ))}
              </div>
            </section>
          </div>

          {/* Q5 & Q6: IOCs & MITRE Techniques + Compact Attack Graph links */}
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            <section id="q5" className="rounded-lg border border-border bg-bg-card p-4 space-y-2.5">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-text-primary">5. Which IOCs ({data.iocs?.length || 0})</h2>
                <Link
                  to={`${ROUTES.THREAT_GRAPH}?ioc=${encodeURIComponent(primaryIoc?.id || 'IOC-0001')}`}
                  className="text-xs text-accent-primary hover:underline"
                >
                  Open Threat Graph →
                </Link>
              </div>
              <div className="space-y-2">
                {(data.iocs || []).map((ioc) => {
                  const highlighted = selectedEvent?.iocId === ioc.id;
                  return (
                    <Link
                      key={ioc.id}
                      to={`/iocs/${ioc.id}`}
                      className={`flex items-center justify-between gap-2 rounded border p-2.5 text-xs ${
                        highlighted
                          ? 'border-accent-primary bg-accent-primary/15'
                          : 'border-border/70 bg-bg-surface/60 hover:border-accent-primary/60'
                      }`}
                    >
                      <div className="min-w-0 flex items-center gap-2">
                        <IOCBadge type={ioc.type} />
                        <span className="truncate font-mono font-semibold text-text-primary">
                          {ioc.normalizedValue}
                        </span>
                      </div>
                      <RiskBadge score={ioc.riskScore} />
                    </Link>
                  );
                })}
              </div>
            </section>

            <section id="q6" className="rounded-lg border border-border bg-bg-card p-4 space-y-2.5">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-text-primary">6. Which Techniques ({data.techniques?.length || 0})</h2>
                <Link
                  to={`${ROUTES.ATTACK_PATH}?incident=${encodeURIComponent(incident.id)}`}
                  className="text-xs text-accent-primary hover:underline"
                >
                  Open Attack Path DAG →
                </Link>
              </div>
              <div className="space-y-2">
                {(data.techniques || []).map((tech) => {
                  const highlighted = selectedEvent?.techniqueId === tech.id;
                  return (
                    <div
                      key={tech.id}
                      className={`rounded border p-2.5 text-xs ${
                        highlighted
                          ? 'border-accent-primary bg-accent-primary/15'
                          : 'border-border/70 bg-bg-surface/60'
                      }`}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono font-semibold text-accent-primary">
                          {tech.id} — {tech.name}
                        </span>
                        <span className="font-mono text-[11px] text-accent-secondary">
                          {formatPercent(tech.confidence)}
                        </span>
                      </div>
                      <div className="mt-0.5 text-[11px] text-text-secondary">
                        Tactic: {tech.tactic?.name || tech.tacticId}
                      </div>
                    </div>
                  );
                })}
              </div>
            </section>
          </div>

          {/* Q7 & Q8: Evidence & Actions */}
          <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
            <section id="q7" className="rounded-lg border border-border bg-bg-card p-4 space-y-2.5">
              <div className="flex items-center justify-between">
                <h2 className="text-sm font-semibold text-text-primary">7. What Evidence ({data.evidence?.length || 0})</h2>
                <Link to={ROUTES.EVIDENCE} className="text-xs text-accent-primary hover:underline">
                  Chain of Custody →
                </Link>
              </div>
              <div className="space-y-2">
                {(data.evidence || []).map((ev) => (
                  <div key={ev.id} className="rounded border border-border/70 bg-bg-surface/60 p-2.5 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-semibold text-text-primary">{ev.filename}</span>
                      <StatusBadge status={ev.integrityStatus} />
                    </div>
                    <div className="mt-1 truncate font-mono text-[11px] text-text-secondary">
                      SHA-256: {ev.sha256}
                    </div>
                  </div>
                ))}
              </div>
            </section>

            <section id="q8" className="rounded-lg border border-border bg-bg-card p-4 space-y-2.5">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <h2 className="text-sm font-semibold text-text-primary">8. What Actions</h2>
                  <SimulatedBadge />
                </div>
                <Link to={`/incidents/${incident.id}`} className="text-xs text-accent-primary hover:underline">
                  Lifecycle &amp; Playbooks →
                </Link>
              </div>
              <div className="space-y-2">
                {(incident.responseActions || []).map((act) => (
                  <div key={act.id} className="rounded border border-border/70 bg-bg-surface/60 p-2.5 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono font-semibold text-text-primary">{act.type}</span>
                      <StatusBadge status={act.status} />
                    </div>
                    <p className="mt-1 text-text-secondary">{act.description}</p>
                  </div>
                ))}
              </div>
            </section>
          </div>

          {/* Investigation Notes (persisted in sessionStorage, VIEWER read-only) */}
          <section className="rounded-lg border border-border bg-bg-card p-4 space-y-3">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-text-primary">Investigation Notes (Session-Persisted)</h2>
              <DemoBadge />
            </div>

            <RoleGate allowedRoles={['ADMIN', 'ANALYST']}>
              <form onSubmit={handleAddNote} className="flex flex-col gap-2 sm:flex-row">
                <input
                  type="text"
                  value={noteText}
                  onChange={(e) => setNoteText(e.target.value)}
                  placeholder="Record analyst finding or correlation hypothesis..."
                  aria-label="New investigation note"
                  className="flex-1 rounded-md border border-border bg-bg-surface px-3 py-2 text-xs text-text-primary focus:border-accent-primary focus:outline-none"
                />
                <button
                  type="submit"
                  disabled={!noteText.trim() || savingNote}
                  className="inline-flex items-center justify-center gap-1.5 rounded-md border border-accent-primary/60 bg-accent-primary/15 px-3 py-2 text-xs font-semibold text-accent-primary disabled:opacity-40"
                >
                  <Plus size={14} aria-hidden="true" />
                  <span>Add Note</span>
                </button>
              </form>
            </RoleGate>

            <div className="space-y-2">
              {(incident.notes || []).map((n) => (
                <div key={n.id} className="rounded border border-border/70 bg-bg-surface/60 p-3 text-xs">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-text-primary">{n.authorName}</span>
                    <div className="flex items-center gap-2">
                      <span className="font-mono text-[11px] text-text-secondary">
                        {formatTimestamp(n.createdAt, useUtc)}
                      </span>
                      <RoleGate allowedRoles={['ADMIN', 'ANALYST']} fallback={null}>
                        <button
                          type="button"
                          onClick={() => {
                            setEditingNoteId(n.id);
                            setEditingText(n.text);
                          }}
                          aria-label="Edit note"
                          className="rounded p-1 text-text-secondary hover:text-accent-primary"
                        >
                          <Edit3 size={14} aria-hidden="true" />
                        </button>
                        <button
                          type="button"
                          onClick={() => handleDeleteNote(n.id)}
                          aria-label="Delete note"
                          className="rounded p-1 text-text-secondary hover:text-critical"
                        >
                          <Trash2 size={14} aria-hidden="true" />
                        </button>
                      </RoleGate>
                    </div>
                  </div>

                  {editingNoteId === n.id ? (
                    <div className="mt-2 flex gap-2">
                      <input
                        type="text"
                        value={editingText}
                        onChange={(e) => setEditingText(e.target.value)}
                        className="flex-1 rounded border border-border bg-bg-card px-2.5 py-1 text-xs text-text-primary"
                      />
                      <button
                        type="button"
                        onClick={() => handleSaveEdit(n.id)}
                        className="rounded bg-accent-primary px-2.5 py-1 text-xs font-semibold text-bg-base"
                      >
                        Save
                      </button>
                      <button
                        type="button"
                        onClick={() => setEditingNoteId(null)}
                        className="rounded border border-border px-2.5 py-1 text-xs text-text-secondary"
                      >
                        Cancel
                      </button>
                    </div>
                  ) : (
                    <p className="mt-1 text-text-secondary">{n.text}</p>
                  )}
                </div>
              ))}
            </div>
          </section>
        </div>
      </div>
    </div>
  );
}
