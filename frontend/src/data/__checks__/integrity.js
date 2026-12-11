import { MITRE_TECHNIQUES } from '../mockMITRE';
import { MOCK_ASSETS } from '../mockAssets';
import { MOCK_USERS } from '../mockUsers';
import {
  SEEDED_EVENTS,
  SEEDED_EVIDENCE,
  SEEDED_INCIDENTS,
  SEEDED_IOCS,
  SEEDED_THREAT_INTEL,
} from '../scenario';

/**
 * Dev-only relational integrity verification (§6.1).
 * Asserts every foreign key across IOCs, Events, Incidents, Evidence, Assets, Users, and MITRE techniques resolves.
 * @returns {{ ok: boolean, errors: string[] }}
 */
export function verifyScenarioIntegrity() {
  const errors = [];
  const iocIds = new Set(SEEDED_IOCS.map((i) => i.id));
  const assetIds = new Set(MOCK_ASSETS.map((a) => a.id));
  const userIds = new Set(MOCK_USERS.map((u) => u.id));
  const eventIds = new Set(SEEDED_EVENTS.map((e) => e.id));
  const evidenceIds = new Set(SEEDED_EVIDENCE.map((ev) => ev.id));
  const incidentIds = new Set(SEEDED_INCIDENTS.map((inc) => inc.id));
  const techIds = new Set(MITRE_TECHNIQUES.map((t) => t.id));

  for (const ti of SEEDED_THREAT_INTEL) {
    if (!iocIds.has(ti.iocId)) errors.push(`ThreatIntel ${ti.id} -> missing IOC ${ti.iocId}`);
  }

  for (const evt of SEEDED_EVENTS) {
    if (!iocIds.has(evt.iocId)) errors.push(`Event ${evt.id} -> missing IOC ${evt.iocId}`);
    if (!assetIds.has(evt.assetId)) errors.push(`Event ${evt.id} -> missing Asset ${evt.assetId}`);
    if (!userIds.has(evt.userId)) errors.push(`Event ${evt.id} -> missing User ${evt.userId}`);
  }

  for (const evd of SEEDED_EVIDENCE) {
    if (!incidentIds.has(evd.incidentId)) errors.push(`Evidence ${evd.id} -> missing Incident ${evd.incidentId}`);
    if (!userIds.has(evd.uploadedBy)) errors.push(`Evidence ${evd.id} -> missing User ${evd.uploadedBy}`);
  }

  for (const inc of SEEDED_INCIDENTS) {
    if (inc.assignedTo && !userIds.has(inc.assignedTo)) {
      errors.push(`Incident ${inc.id} -> missing assigned User ${inc.assignedTo}`);
    }
    for (const id of inc.iocIds) if (!iocIds.has(id)) errors.push(`Incident ${inc.id} -> missing IOC ${id}`);
    for (const id of inc.assetIds) if (!assetIds.has(id)) errors.push(`Incident ${inc.id} -> missing Asset ${id}`);
    for (const id of inc.userIds) if (!userIds.has(id)) errors.push(`Incident ${inc.id} -> missing User ${id}`);
    for (const id of inc.eventIds) if (!eventIds.has(id)) errors.push(`Incident ${inc.id} -> missing Event ${id}`);
    for (const id of inc.techniqueIds) if (!techIds.has(id)) errors.push(`Incident ${inc.id} -> missing Technique ${id}`);
    for (const id of inc.evidenceIds) if (!evidenceIds.has(id)) errors.push(`Incident ${inc.id} -> missing Evidence ${id}`);
  }

  if (errors.length > 0 && typeof console !== 'undefined') {
    console.error('[ThreatNexus Integrity Check FAILED]', errors);
  }
  return { ok: errors.length === 0, errors };
}
