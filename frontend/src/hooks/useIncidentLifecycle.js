import { useMemo } from 'react';
import { INCIDENT_LIFECYCLE, INCIDENT_THRESHOLD } from '../config/scoringConfig';

/**
 * Enforces the 7-stage incident lifecycle gates (§9.10).
 */
export function useIncidentLifecycle({ incident, iocs = [], evidence = [], reports = [] }) {
  return useMemo(() => {
    if (!incident) {
      return {
        stages: INCIDENT_LIFECYCLE,
        currentIndex: 0,
        nextStage: null,
        canAdvance: false,
        blockReason: 'No incident loaded',
        canReopen: false,
      };
    }

    const currentIndex = INCIDENT_LIFECYCLE.indexOf(incident.status);
    const nextStage =
      currentIndex >= 0 && currentIndex < INCIDENT_LIFECYCLE.length - 1
        ? INCIDENT_LIFECYCLE[currentIndex + 1]
        : null;

    let canAdvance = false;
    let blockReason = '';

    if (nextStage === 'TRIAGED') {
      const ok = Boolean(incident.assignedTo) || Number(incident.riskScore) >= INCIDENT_THRESHOLD;
      canAdvance = ok;
      if (!ok) blockReason = 'Requires an assigned analyst or risk score ≥ 75 (auto-triage).';
    } else if (nextStage === 'INVESTIGATING') {
      const ok = evidence.length >= 1 || (incident.eventIds || []).length >= 1;
      canAdvance = ok;
      if (!ok) blockReason = 'Requires at least 1 evidence item or correlated event.';
    } else if (nextStage === 'CONTAINED') {
      const ok = (incident.responseActions || []).some((a) => a.status === 'SIMULATED' || a.status === 'DONE');
      canAdvance = ok;
      if (!ok) blockReason = 'Requires at least one containment action marked SIMULATED or DONE.';
    } else if (nextStage === 'ERADICATED') {
      const hasLinked = iocs.length > 0;
      const allRemediated = !hasLinked || iocs.every((i) => i.tags?.includes('remediated') || incident.playbookSteps?.every((s) => s.completed));
      // Allow explicit playbook completion or remediated IOC tags
      const ok = allRemediated || (incident.playbookSteps || []).some((s) => s.stage === 'ERADICATED' && s.completed);
      canAdvance = ok;
      if (!ok) blockReason = 'Mark eradication playbook step complete (or remediate linked IOCs) before advancing.';
    } else if (nextStage === 'RECOVERED') {
      const hasVerifiedEvd = evidence.some((e) => e.integrityStatus === 'VERIFIED');
      const manualAttest = (incident.playbookSteps || []).some((s) => s.stage === 'RECOVERED' && s.completed);
      canAdvance = hasVerifiedEvd || manualAttest;
      if (!canAdvance) blockReason = 'Requires VERIFIED evidence integrity or completed recovery attestation step.';
    } else if (nextStage === 'CLOSED') {
      const hasReport = reports.some((r) => r.subjectId === incident.id || r.subjectId === incident.incidentId);
      const custodyFinalized =
        evidence.length === 0 ||
        evidence.every((e) => e.custodyChain?.some((c) => c.step === 'Preservation' && c.status === 'COMPLETE'));
      canAdvance = hasReport && custodyFinalized;
      if (!hasReport) blockReason = 'Generate an Incident/Forensic report before closing.';
      else if (!custodyFinalized) blockReason = 'All linked evidence items must complete Preservation custody step.';
    }

    return {
      stages: INCIDENT_LIFECYCLE,
      currentIndex,
      nextStage,
      canAdvance,
      blockReason,
      canReopen: incident.status === 'CLOSED',
    };
  }, [incident, iocs, evidence, reports]);
}
