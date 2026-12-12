import { useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { ArrowRight, CheckSquare, Plus, RotateCcw, SearchCode, Square } from 'lucide-react';
import { env } from '../config/env';
import { ROUTES } from '../config/routes';
import { useAuth } from '../context/AuthContext';
import { useTheme } from '../context/ThemeContext';
import { useToast } from '../context/ToastContext';
import { useAsync } from '../hooks/useAsync';
import { useDocumentTitle } from '../hooks/useDocumentTitle';
import { useIncidentLifecycle } from '../hooks/useIncidentLifecycle';
import { RoleGate } from '../routes/RoleGate';
import { services } from '../services';
import { formatTimestamp } from '../utils/format';
import { DemoBadge, IOCBadge, RiskBadge, SeverityBadge, SimulatedBadge, StatusBadge } from '../components/badges';
import {
  ConfirmationModal,
  ErrorState,
  Loading,
  Timeline,
} from '../components/common';
import { PageHeader } from '../components/layout';

export default function IncidentDetails() {
  const { id } = useParams();
  const { user } = useAuth();
  const { useUtc } = useTheme();
  const { addToast } = useToast();

  const { data, loading, error, retry } = useAsync(
    async () => {
      const [detail, rpts] = await Promise.all([
        services.incidents.get(id),
        services.reports.list(),
      ]);
      return { ...detail, reports: rpts.reports || [] };
    },
    [id]
  );

  const incident = data?.incident;
  useDocumentTitle(incident ? `Incident ${incident.incidentId}` : 'Incident Details');

  const lifecycle = useIncidentLifecycle({
    incident,
    iocs: data?.iocs || [],
    evidence: data?.evidence || [],
    reports: data?.reports || [],
  });

  const [confirmOpen, setConfirmOpen] = useState(false);
  const [reopenOpen, setReopenOpen] = useState(false);
  const [transitioning, setTransitioning] = useState(false);
  const [noteInput, setNoteInput] = useState('');

  const handleAdvance = async (comment) => {
    if (!incident || !lifecycle.nextStage) return;
    setTransitioning(true);
    try {
      await services.incidents.transition(incident.id, lifecycle.nextStage, {
        comment,
        actor: user,
      });
      addToast({
        title: 'Lifecycle Updated',
        message: `${incident.incidentId} transitioned to ${lifecycle.nextStage}.`,
        tone: 'success',
      });
      setConfirmOpen(false);
      retry();
    } catch (err) {
      addToast({ title: 'Transition Blocked', message: err?.message || 'Error', tone: 'critical' });
    } finally {
      setTransitioning(false);
    }
  };

  const handleReopen = async (reason) => {
    if (!incident) return;
    if (!String(reason || '').trim()) {
      addToast({ title: 'Reason Required', message: 'Provide a written reason to reopen a CLOSED incident.', tone: 'warning' });
      return;
    }
    setTransitioning(true);
    try {
      await services.incidents.transition(incident.id, 'INVESTIGATING', {
        reason,
        actor: user,
      });
      addToast({ title: 'Incident Reopened', message: `${incident.incidentId} returned to INVESTIGATING.`, tone: 'info' });
      setReopenOpen(false);
      retry();
    } catch (err) {
      addToast({ title: 'Reopen Failed', message: err?.message || 'Error', tone: 'critical' });
    } finally {
      setTransitioning(false);
    }
  };

  const handleTogglePlaybook = async (stepId) => {
    try {
      await services.incidents.togglePlaybookStep(incident.id, stepId, user);
      retry();
    } catch (err) {
      addToast({ title: 'Update Failed', message: err?.message || 'Error', tone: 'critical' });
    }
  };

  const handleSimulateAction = async (actionId) => {
    try {
      await services.incidents.applySimulatedAction(incident.id, actionId, user);
      addToast({ title: 'Simulated Action Executed', message: 'Containment action marked SIMULATED.', tone: 'info' });
      retry();
    } catch (err) {
      addToast({ title: 'Action Failed', message: err?.message || 'Error', tone: 'critical' });
    }
  };

  const handleAddNote = async (e) => {
    e.preventDefault();
    if (!noteInput.trim()) return;
    try {
      await services.incidents.addNote(incident.id, noteInput, user);
      setNoteInput('');
      addToast({ title: 'Note Added', tone: 'success' });
      retry();
    } catch (err) {
      addToast({ title: 'Error', message: err?.message || 'Could not add note', tone: 'critical' });
    }
  };

  if (error) return <ErrorState error={error} onRetry={retry} />;
  if (loading && !data) return <Loading cards={2} rows={6} />;

  return (
    <div className="space-y-5">
      <PageHeader
        title={`${incident.incidentId} — ${incident.title}`}
        subtitle={`Assigned to ${incident.assignedUser?.username || 'Unassigned'} • Priority P${incident.priority} • Updated ${formatTimestamp(incident.updatedAt, useUtc)}`}
        breadcrumbs={[
          { label: 'Operate' },
          { label: 'Incidents', to: ROUTES.INCIDENTS },
          { label: incident.incidentId },
        ]}
        actions={
          <>
            <SeverityBadge level={incident.severity} />
            <StatusBadge status={incident.status} />
            <RiskBadge score={incident.riskScore} />
            <Link
              to={`/investigation/${incident.id}`}
              className="inline-flex items-center gap-1.5 rounded-md border border-accent-primary/50 bg-accent-primary/15 px-3 py-1.5 text-xs font-semibold text-accent-primary hover:bg-accent-primary/25"
            >
              <SearchCode size={14} aria-hidden="true" />
              <span>Open in Investigation</span>
            </Link>
          </>
        }
      />

      {/* 7-Stage Lifecycle Stepper (§9.10) */}
      <section className="rounded-lg border border-border bg-bg-card p-4 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <h2 className="text-sm font-semibold text-text-primary">7-Stage Incident Lifecycle</h2>
            {env.useDemoData && <DemoBadge />}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {lifecycle.nextStage && (
              <RoleGate allowedRoles={['ADMIN', 'ANALYST', 'RESPONDER']}>
                <button
                  type="button"
                  disabled={env.useDemoData ? !lifecycle.canAdvance : transitioning}
                  onClick={() => setConfirmOpen(true)}
                  className="inline-flex items-center gap-1.5 rounded-md border border-accent-primary/60 bg-accent-primary px-3 py-1.5 text-xs font-semibold text-bg-base transition-colors duration-150 hover:bg-accent-primary/90 disabled:cursor-not-allowed disabled:opacity-40"
                >
                  <span>Advance to {lifecycle.nextStage}</span>
                  <ArrowRight size={14} aria-hidden="true" />
                </button>
              </RoleGate>
            )}

            {lifecycle.canReopen && (
              <RoleGate allowedRoles={['ADMIN', 'ANALYST', 'RESPONDER']}>
                <button
                  type="button"
                  onClick={() => setReopenOpen(true)}
                  className="inline-flex items-center gap-1.5 rounded-md border border-warning/60 bg-warning/15 px-3 py-1.5 text-xs font-semibold text-warning hover:bg-warning/25"
                >
                  <RotateCcw size={14} aria-hidden="true" />
                  <span>Reopen Incident</span>
                </button>
              </RoleGate>
            )}
          </div>
        </div>

        <ol className="grid grid-cols-2 gap-2 sm:grid-cols-4 lg:grid-cols-7" aria-label="Incident lifecycle stages">
          {lifecycle.stages.map((stage, idx) => {
            const isCurrent = idx === lifecycle.currentIndex;
            const isPast = idx < lifecycle.currentIndex;
            return (
              <li
                key={stage}
                aria-current={isCurrent ? 'step' : undefined}
                className={`rounded-md border px-3 py-2 text-center text-xs ${
                  isCurrent
                    ? 'border-accent-primary bg-accent-primary/20 font-semibold text-accent-primary'
                    : isPast
                      ? 'border-success/40 bg-success/10 text-success'
                      : 'border-border bg-bg-surface/60 text-text-secondary'
                }`}
              >
                <div className="font-mono text-[10px] opacity-75">STAGE {idx + 1}</div>
                <div className="mt-0.5 truncate">{stage}</div>
              </li>
            );
          })}
        </ol>

        {env.useDemoData && lifecycle.nextStage && !lifecycle.canAdvance && (
          <div className="rounded border border-warning/40 bg-warning/10 px-3 py-2 text-xs text-warning" role="status">
            <strong>Transition gate unmet for {lifecycle.nextStage}:</strong> {lifecycle.blockReason}
          </div>
        )}
      </section>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {/* Response Playbooks & Simulated Actions */}
        <section className="rounded-lg border border-border bg-bg-card p-4 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-text-primary">Response Playbooks &amp; Containment</h2>
            <SimulatedBadge />
          </div>

          <div className="space-y-2">
            {(incident.playbookSteps || []).map((step) => (
              <RoleGate key={step.id} allowedRoles={['ADMIN', 'ANALYST']}>
                <button
                  type="button"
                  disabled={!env.useDemoData}
                  title={!env.useDemoData ? 'Playbook step persistence is not implemented on backend (GAP-006)' : undefined}
                  onClick={() => handleTogglePlaybook(step.id)}
                  className="flex w-full items-center gap-2.5 rounded border border-border/70 bg-bg-surface/60 px-3 py-2 text-left text-xs hover:border-accent-primary/60 disabled:cursor-not-allowed disabled:opacity-70"
                >
                  {step.completed ? (
                    <CheckSquare size={16} className="shrink-0 text-success" aria-hidden="true" />
                  ) : (
                    <Square size={16} className="shrink-0 text-text-secondary" aria-hidden="true" />
                  )}
                  <span className={step.completed ? 'line-through text-text-secondary' : 'text-text-primary'}>
                    [{step.stage}] {step.label}
                  </span>
                </button>
              </RoleGate>
            ))}
          </div>

          <div className="border-t border-border pt-3 space-y-2">
            <h3 className="text-xs font-semibold uppercase tracking-wider text-text-secondary">
              Response Actions (Simulated)
            </h3>
            {(incident.responseActions || []).map((act) => (
              <div key={act.id} className="flex flex-wrap items-center justify-between gap-2 rounded border border-border/70 bg-bg-surface p-2.5 text-xs">
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-2">
                    <span className="font-mono font-semibold text-text-primary">{act.type}</span>
                    <StatusBadge status={act.status} />
                  </div>
                  <p className="mt-1 text-text-secondary">{act.description}</p>
                </div>
                {act.status === 'RECOMMENDED' && (
                  <RoleGate allowedRoles={['ADMIN', 'RESPONDER']}>
                    <button
                      type="button"
                      onClick={() => handleSimulateAction(act.id)}
                      className="rounded border border-accent-secondary/50 bg-accent-secondary/15 px-2.5 py-1 text-[11px] font-semibold text-accent-secondary hover:bg-accent-secondary/25"
                    >
                      Run Simulated Action
                    </button>
                  </RoleGate>
                )}
              </div>
            ))}
          </div>
        </section>

        {/* Timeline */}
        <section className="rounded-lg border border-border bg-bg-card p-4 space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-text-primary">Incident Timeline</h2>
            {env.useDemoData && <DemoBadge />}
          </div>
          <Timeline items={incident.timeline || []} />
        </section>
      </div>

      {/* Related IOCs, Assets, Evidence, Notes */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        <section className="rounded-lg border border-border bg-bg-card p-4 space-y-2.5">
          <h2 className="text-sm font-semibold text-text-primary">Linked IOCs ({data.iocs?.length || 0})</h2>
          <div className="space-y-2">
            {(data.iocs || []).map((ioc) => (
              <Link
                key={ioc.id}
                to={`/iocs/${ioc.id}`}
                className="flex items-center justify-between gap-2 rounded border border-border/70 bg-bg-surface px-3 py-2 text-xs hover:border-accent-primary"
              >
                <div className="min-w-0 flex items-center gap-2">
                  <IOCBadge type={ioc.type} />
                  <span className="truncate font-mono text-text-primary">{ioc.normalizedValue}</span>
                </div>
                <RiskBadge score={ioc.riskScore} />
              </Link>
            ))}
          </div>
        </section>

        <section className="rounded-lg border border-border bg-bg-card p-4 space-y-2.5">
          <h2 className="text-sm font-semibold text-text-primary">Affected Assets &amp; Evidence</h2>
          <div className="space-y-2">
            {(data.assets || []).map((a) => (
              <div key={a.id} className="rounded border border-border/70 bg-bg-surface px-3 py-2 text-xs">
                <div className="flex justify-between font-mono">
                  <span className="font-semibold text-text-primary">{a.hostname}</span>
                  <span className="text-warning">Crit {a.criticality}</span>
                </div>
                <div className="text-[11px] text-text-secondary">{a.ip} • {a.os}</div>
              </div>
            ))}
            {(data.evidence || []).map((ev) => (
              <Link
                key={ev.id}
                to={ROUTES.EVIDENCE}
                className="block rounded border border-border/70 bg-bg-surface px-3 py-2 text-xs hover:border-accent-primary"
              >
                <div className="flex items-center justify-between">
                  <span className="font-mono font-semibold text-accent-primary">{ev.filename}</span>
                  <StatusBadge status={ev.integrityStatus} />
                </div>
              </Link>
            ))}
          </div>
        </section>

        <section className="rounded-lg border border-border bg-bg-card p-4 space-y-2.5">
          <h2 className="text-sm font-semibold text-text-primary">Analyst Notes</h2>
          <RoleGate allowedRoles={['ADMIN', 'ANALYST']}>
            <form onSubmit={handleAddNote} className="flex gap-2">
              <input
                type="text"
                value={noteInput}
                onChange={(e) => setNoteInput(e.target.value)}
                placeholder="Add incident note..."
                aria-label="Add incident note"
                className="flex-1 rounded border border-border bg-bg-surface px-2.5 py-1.5 text-xs text-text-primary"
              />
              <button
                type="submit"
                disabled={!noteInput.trim()}
                className="inline-flex items-center gap-1 rounded border border-accent-primary/50 bg-accent-primary/15 px-2.5 py-1.5 text-xs font-semibold text-accent-primary disabled:opacity-40"
              >
                <Plus size={14} aria-hidden="true" />
                Add
              </button>
            </form>
          </RoleGate>
          <div className="space-y-2 max-h-56 overflow-y-auto">
            {(incident.notes || []).map((n) => (
              <div key={n.id} className="rounded border border-border/70 bg-bg-surface p-2.5 text-xs">
                <div className="flex justify-between text-[11px] text-text-secondary">
                  <strong className="text-text-primary">{n.authorName}</strong>
                  <span className="font-mono">{formatTimestamp(n.createdAt, useUtc)}</span>
                </div>
                <p className="mt-1 text-text-secondary">{n.text}</p>
              </div>
            ))}
          </div>
        </section>
      </div>

      {/* Advance Lifecycle Modal */}
      <ConfirmationModal
        open={confirmOpen}
        title={`Transition ${incident.incidentId} → ${lifecycle.nextStage}`}
        body={`Advance incident status from ${incident.status} to ${lifecycle.nextStage}. This action is recorded in the timeline and audit log.`}
        confirmLabel={`Confirm ${lifecycle.nextStage}`}
        tone={lifecycle.nextStage === 'CLOSED' ? 'warning' : 'primary'}
        requireText={lifecycle.nextStage === 'CLOSED' ? 'CLOSE' : ''}
        commentLabel="Transition comment (optional)"
        loading={transitioning}
        onConfirm={handleAdvance}
        onCancel={() => setConfirmOpen(false)}
      />

      {/* Reopen CLOSED Incident Modal */}
      <ConfirmationModal
        open={reopenOpen}
        title={`Reopen ${incident.incidentId}`}
        body="Reopening a CLOSED incident returns it to INVESTIGATING and requires a written rationale."
        confirmLabel="Reopen to INVESTIGATING"
        tone="warning"
        commentLabel="Written reason (required)"
        loading={transitioning}
        onConfirm={handleReopen}
        onCancel={() => setReopenOpen(false)}
      />
    </div>
  );
}
