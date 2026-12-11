import { INCIDENT_LIFECYCLE, PLANES } from '../config/scoringConfig';
import {
  ANALYTICS_SERIES,
  ILLUSTRATIVE_MULTI_AGENT_DATA,
  MITRE_TACTICS,
  MITRE_TECHNIQUES,
  MOCK_ASSETS,
  MOCK_EVIDENCE,
  MOCK_FORENSICS_ARTIFACTS,
  MOCK_INCIDENTS,
  MOCK_IOCS,
  MOCK_REPORTS,
  MOCK_THREAT_INTEL,
  MOCK_USERS,
  SCENARIO_META,
  SCENARIO_NOW,
  SEEDED_AUDIT_LOGS,
  SEEDED_EVENTS,
  SIMULATED_FEEDS,
  SYNTHETIC_ACTORS,
  SYNTHETIC_CAMPAIGNS,
  SYNTHETIC_MALWARE,
} from '../data';
import { verifyScenarioIntegrity } from '../data/__checks__/integrity';
import { computeMitreConfidence, computeNoisyOr, evaluateIocRisk } from '../utils/scoring';
import { normalizeIoc } from '../utils/ioc';

// Run dev-mode scenario foreign-key check once on initialization
if (import.meta.env.DEV) {
  verifyScenarioIntegrity();
}

const NOTES_STORAGE_KEY = 'tn_investigation_notes_v1';
const SETTINGS_STORAGE_KEY = 'tn_settings_v1';
const ERROR_SIM_KEY = 'tn_simulate_error';

const DEMO_ACCOUNTS = [
  { email: 'admin@threatnexus.demo', password: 'Admin#Demo1', userId: 'USR-0001' },
  { email: 'analyst@threatnexus.demo', password: 'Analyst#Demo1', userId: 'USR-0002' },
  { email: 'viewer@threatnexus.demo', password: 'Viewer#Demo1', userId: 'USR-0003' },
];

// Mutable in-memory working copies for interactive demo mutations
let iocsStore = structuredClone(MOCK_IOCS);
let incidentsStore = structuredClone(MOCK_INCIDENTS);
let evidenceStore = structuredClone(MOCK_EVIDENCE);
let threatIntelStore = structuredClone(MOCK_THREAT_INTEL);
let feedsStore = structuredClone(SIMULATED_FEEDS);
let reportsStore = structuredClone(MOCK_REPORTS);
let auditLogStore = structuredClone(SEEDED_AUDIT_LOGS);

function loadStoredNotes() {
  try {
    const raw = sessionStorage.getItem(NOTES_STORAGE_KEY);
    return raw ? JSON.parse(raw) : {};
  } catch {
    return {};
  }
}

function saveStoredNotes(map) {
  try {
    sessionStorage.setItem(NOTES_STORAGE_KEY, JSON.stringify(map));
  } catch {
    // ignore storage errors
  }
}

// Reconcile persisted investigation notes into incidentsStore
const persistedNotes = loadStoredNotes();
incidentsStore = incidentsStore.map((inc) =>
  persistedNotes[inc.id] ? { ...inc, notes: persistedNotes[inc.id] } : inc
);

function shouldSimulateError() {
  if (typeof window === 'undefined') return false;
  try {
    const urlFlag = new URLSearchParams(window.location.search).get('mockError') === '1';
    const lsFlag = localStorage.getItem(ERROR_SIM_KEY) === 'true';
    return urlFlag || lsFlag;
  } catch {
    return false;
  }
}

function wait(ms = 320) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function simulateCall(fn, delayMs = 280) {
  await wait(delayMs);
  if (shouldSimulateError()) {
    const err = {
      status: 503,
      code: 'SIMULATED_SERVICE_ERROR',
      message: 'Simulated service failure enabled (disable via Settings or remove ?mockError=1).',
      details: null,
    };
    throw err;
  }
  return fn();
}

function buildFakeJwt(user) {
  const header = btoa(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const exp = Math.floor(Date.now() / 1000) + 4 * 3600;
  const payload = btoa(
    JSON.stringify({
      sub: user.id,
      email: user.email,
      role: user.role,
      exp,
      demo: true,
    })
  );
  return `${header}.${payload}.demo-signature-not-for-production`;
}

function appendAudit(actor, action, targetId, detail) {
  auditLogStore.unshift({
    id: `AUD-${String(auditLogStore.length + 1).padStart(4, '0')}`,
    actorId: actor?.id || 'USR-0002',
    actorName: actor?.username || 'analyst01',
    action,
    targetId,
    timestamp: new Date().toISOString(),
    detail,
  });
}

function filterSeriesByRange(range = '30d') {
  if (range === '24h') return ANALYTICS_SERIES.slice(-2);
  if (range === '7d') return ANALYTICS_SERIES.slice(-7);
  if (range === '30d') return ANALYTICS_SERIES.slice(-30);
  if (range === '90d') return ANALYTICS_SERIES;
  if (range && typeof range === 'object' && range.start && range.end) {
    return ANALYTICS_SERIES.filter((d) => d.date >= range.start && d.date <= range.end);
  }
  return ANALYTICS_SERIES.slice(-30);
}

export const mockServices = {
  auth: {
    async login({ email, password }) {
      return simulateCall(() => {
        const match = DEMO_ACCOUNTS.find(
          (a) => a.email.toLowerCase() === String(email || '').trim().toLowerCase() && a.password === password
        );
        if (!match) {
          throw {
            status: 401,
            code: 'INVALID_CREDENTIALS',
            message: 'Invalid demo credentials. Use one of the demo accounts listed below.',
            details: null,
          };
        }
        const user = MOCK_USERS.find((u) => u.id === match.userId);
        const token = buildFakeJwt(user);
        appendAudit(user, 'AUTH_LOGIN', user.id, 'Authenticated via synthetic demo session');
        return { user, token, loginAt: new Date().toISOString() };
      }, 360);
    },
    async logout(user) {
      return simulateCall(() => {
        appendAudit(user, 'AUTH_LOGOUT', user?.id || 'SESSION', 'Signed out of demo session');
        return { ok: true };
      }, 150);
    },
    async me(userId) {
      return simulateCall(() => MOCK_USERS.find((u) => u.id === userId) || null, 180);
    },
  },

  dashboard: {
    async getSummary(range = '30d') {
      return simulateCall(() => {
        const series = filterSeriesByRange(range);
        const activeIncidents = incidentsStore.filter((i) => i.status !== 'CLOSED');
        const criticalThreats = iocsStore.filter((i) => i.riskLevel === 'CRITICAL');
        const totalEventsCount = SEEDED_EVENTS.length;

        const severityCounts = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((level) => ({
          severity: level,
          incidents: incidentsStore.filter((i) => i.severity === level).length,
          iocs: iocsStore.filter((i) => i.riskLevel === level).length,
        }));

        const recentIncidents = [...incidentsStore].slice(0, 6).map((inc) => ({
          ...inc,
          assignedUser: MOCK_USERS.find((u) => u.id === inc.assignedTo) || null,
        }));

        const recentIocs = [...iocsStore].slice(0, 6);

        return {
          kpis: {
            totalEvents: totalEventsCount,
            activeIncidents: activeIncidents.length,
            criticalThreats: criticalThreats.length,
            iocCount: iocsStore.length,
            avgRiskScore: Math.round(
              iocsStore.reduce((acc, i) => acc + i.riskScore, 0) / Math.max(1, iocsStore.length)
            ),
          },
          series,
          severityCounts,
          recentIncidents,
          recentIocs,
          connectors: feedsStore,
          scenarioMeta: SCENARIO_META,
          isSynthetic: true,
        };
      });
    },
  },

  iocs: {
    async list(params = {}) {
      return simulateCall(() => {
        const {
          search = '',
          types = [],
          severities = [],
          category = '',
          sortBy = 'riskScore',
          sortDir = 'desc',
          page = 1,
          pageSize = 10,
        } = params;

        const q = String(search).trim().toLowerCase();
        const filtered = iocsStore.filter((ioc) => {
          if (q) {
            const hit =
              ioc.value.toLowerCase().includes(q) ||
              ioc.normalizedValue.toLowerCase().includes(q) ||
              ioc.threatCategory.toLowerCase().includes(q) ||
              ioc.tags.some((t) => t.toLowerCase().includes(q));
            if (!hit) return false;
          }
          if (types.length > 0 && !types.includes(ioc.type)) return false;
          if (severities.length > 0 && !severities.includes(ioc.riskLevel)) return false;
          if (category && ioc.threatCategory !== category) return false;
          return true;
        });

        filtered.sort((a, b) => {
          const av = a[sortBy] ?? '';
          const bv = b[sortBy] ?? '';
          if (typeof av === 'number' && typeof bv === 'number') {
            return sortDir === 'asc' ? av - bv : bv - av;
          }
          return sortDir === 'asc'
            ? String(av).localeCompare(String(bv))
            : String(bv).localeCompare(String(av));
        });

        const total = filtered.length;
        const start = (Math.max(1, page) - 1) * pageSize;
        const rows = filtered.slice(start, start + pageSize);
        const categories = Array.from(new Set(iocsStore.map((i) => i.threatCategory)));
        return { rows, total, page, pageSize, categories, isSynthetic: true };
      });
    },

    async get(id) {
      return simulateCall(() => {
        const ioc = iocsStore.find((i) => i.id === id || i.normalizedValue === id);
        if (!ioc) {
          throw { status: 404, code: 'IOC_NOT_FOUND', message: `IOC "${id}" not found.`, details: null };
        }
        const events = SEEDED_EVENTS.filter((e) => e.iocId === ioc.id).map((e) => ({
          ...e,
          asset: MOCK_ASSETS.find((a) => a.id === e.assetId) || null,
          user: MOCK_USERS.find((u) => u.id === e.userId) || null,
        }));
        const intel = threatIntelStore.filter((t) => t.iocId === ioc.id);
        const relatedIncidents = incidentsStore.filter((inc) => inc.iocIds.includes(ioc.id));
        const relatedAssets = MOCK_ASSETS.filter((a) => events.some((e) => e.assetId === a.id));
        const relatedUsers = MOCK_USERS.filter((u) => events.some((e) => e.userId === u.id));
        const techniqueIds = Array.from(new Set(relatedIncidents.flatMap((inc) => inc.techniqueIds)));
        const techniques = techniqueIds
          .map((tid) => {
            const tech = MITRE_TECHNIQUES.find((t) => t.id === tid);
            if (!tech) return null;
            return {
              ...tech,
              tactic: MITRE_TACTICS.find((tac) => tac.id === tech.tacticId),
              confidence: computeMitreConfidence({
                matchedRuleWeights: tech.ruleWeights,
                allRuleWeights: tech.ruleWeights,
                contextVector: [0.9, 0.85, 0.85, 0.9],
                techniqueVector: tech.vector,
              }),
            };
          })
          .filter(Boolean);

        return {
          ioc,
          events,
          intel,
          relatedIncidents,
          relatedAssets,
          relatedUsers,
          techniques,
          isSynthetic: true,
        };
      });
    },

    async add(rawInput, actor) {
      return simulateCall(() => {
        const norm = normalizeIoc(rawInput.value, rawInput.type || undefined);
        if (!norm.valid) {
          throw {
            status: 400,
            code: 'INVALID_IOC',
            message: norm.errors.join('; '),
            details: norm,
          };
        }
        const dup = iocsStore.find(
          (i) => i.normalizedValue === norm.normalizedValue && i.type === norm.type
        );
        if (dup) {
          throw {
            status: 409,
            code: 'DUPLICATE_IOC',
            message: `IOC "${norm.normalizedValue}" (${norm.type}) already exists as ${dup.id}.`,
            details: { existingId: dup.id },
          };
        }

        const riskInputs = {
          iocType: norm.type,
          confidence: Number(rawInput.confidence ?? 0.75),
          deltaDays: 0,
          deltaHours: 0.2,
          feedRecords: [{ weight: 0.8, confidence: 0.75, score: 0.65 }],
          assetCriticalities: [1.0],
          affectedHosts: 1,
          assetNames: ['Analyst Submission'],
          ewmaSeries: [],
          currentEventCount: 1,
          totalHosts: MOCK_ASSETS.length,
          hostsWithEntity: 1,
          distinctTargets: 1,
          hasMalwareFamily: false,
          hasActiveCampaign: false,
          hasSuspiciousTag: true,
          mitreConfidences: [],
        };
        const risk = evaluateIocRisk(riskInputs);
        const created = {
          id: `IOC-${String(iocsStore.length + 1).padStart(4, '0')}`,
          value: rawInput.value.trim(),
          normalizedValue: norm.normalizedValue,
          type: norm.type,
          confidence: Number(rawInput.confidence ?? 0.75),
          riskScore: risk.riskScore,
          riskLevel: risk.riskLevel,
          riskBreakdown: risk.breakdown,
          riskContributors: risk.contributors,
          riskDiagnostics: risk.diagnostics,
          riskInputs,
          firstSeen: new Date().toISOString(),
          lastSeen: new Date().toISOString(),
          sightingCount: 1,
          threatCategory: rawInput.threatCategory || 'Analyst Submitted (Synthetic)',
          tags: rawInput.tags?.length ? rawInput.tags : ['analyst-submitted', 'synthetic'],
          isPrivate: norm.isPrivate,
          parentIocIds: [],
          normalizationSteps: norm.steps,
          metadata: { submittedBy: actor?.username || 'analyst01', synthetic: true },
        };
        iocsStore.unshift(created);
        appendAudit(actor, 'IOC_CREATED', created.id, `Added ${created.normalizedValue} (${created.type})`);
        return created;
      });
    },

    async getRelated(id) {
      return simulateCall(() => {
        const linkedIncidents = incidentsStore.filter((inc) => inc.iocIds.includes(id));
        const relatedIocIds = new Set(linkedIncidents.flatMap((inc) => inc.iocIds));
        relatedIocIds.delete(id);
        return iocsStore.filter((i) => relatedIocIds.has(i.id));
      });
    },
  },

  threats: {
    async getOverview() {
      return simulateCall(() => ({
        feeds: feedsStore,
        actors: SYNTHETIC_ACTORS,
        malware: SYNTHETIC_MALWARE,
        campaigns: SYNTHETIC_CAMPAIGNS,
        enrichments: threatIntelStore.map((t) => ({
          ...t,
          ioc: iocsStore.find((i) => i.id === t.iocId) || null,
        })),
        isSynthetic: true,
      }));
    },
    async simulateSync(actor) {
      return simulateCall(() => {
        const now = new Date().toISOString();
        feedsStore = feedsStore.map((f) => ({
          ...f,
          lastSync: now,
          recordCount: f.recordCount + 4,
          health: 'HEALTHY',
        }));
        const extraIoc = iocsStore[Math.min(iocsStore.length - 1, 15)];
        if (extraIoc && !threatIntelStore.some((t) => t.id === `TI-SIM-${threatIntelStore.length + 1}`)) {
          threatIntelStore.unshift({
            id: `TI-SIM-${threatIntelStore.length + 1}`,
            iocId: extraIoc.id,
            provider: 'DEMO / SYNTHETIC INTELLIGENCE (Simulated Sync)',
            threatType: extraIoc.threatCategory,
            malwareFamily: 'GlassBeacon (synthetic)',
            threatActor: 'APT-DEMO-07',
            campaign: 'Operation Glass Harbor (synthetic)',
            confidence: extraIoc.confidence,
            reputationScore: 76,
            country: 'XX (Synthetic)',
            asn: 'AS64599 (Synthetic)',
            organization: 'Simulated Feed Sync Record',
            tlp: 'TLP:GREEN',
            isSynthetic: true,
            rawData: { syncedAt: now, simulated: true },
          });
        }
        appendAudit(actor, 'THREAT_FEED_SYNC_SIMULATED', 'ALL_FEEDS', 'Simulated threat feed sync');
        return { feeds: feedsStore, addedCount: 1, syncedAt: now };
      }, 650);
    },
  },

  graph: {
    async getThreatGraph(iocId = SCENARIO_META.primaryIocId) {
      return simulateCall(() => {
        const ioc = iocsStore.find((i) => i.id === iocId || i.normalizedValue === iocId) || iocsStore[0];
        const events = SEEDED_EVENTS.filter((e) => e.iocId === ioc.id);
        const linkedIncidents = incidentsStore.filter((inc) => inc.iocIds.includes(ioc.id));
        const intel = threatIntelStore.filter((t) => t.iocId === ioc.id);

        const assetIds = Array.from(
          new Set([...events.map((e) => e.assetId), ...linkedIncidents.flatMap((inc) => inc.assetIds)])
        );
        const userIds = Array.from(
          new Set([...events.map((e) => e.userId), ...linkedIncidents.flatMap((inc) => inc.userIds)])
        );

        const nodes = [];
        const edges = [];

        nodes.push({
          id: ioc.id,
          type: 'socNode',
          position: { x: 420, y: 210 },
          data: {
            entityType: 'IOC',
            label: ioc.normalizedValue,
            sublabel: `${ioc.type.toUpperCase()} • Risk ${ioc.riskScore} ${ioc.riskLevel}`,
            severity: ioc.riskLevel,
            linkTo: `/iocs/${ioc.id}`,
            details: {
              Type: ioc.type,
              Risk: `${ioc.riskScore} (${ioc.riskLevel})`,
              Confidence: `${Math.round(ioc.confidence * 100)}%`,
              Sightings: ioc.sightingCount,
            },
          },
        });

        intel.forEach((ti, idx) => {
          nodes.push({
            id: ti.id,
            type: 'socNode',
            position: { x: 420, y: 30 + idx * 95 },
            data: {
              entityType: 'ThreatIntel',
              label: ti.threatActor,
              sublabel: `${ti.malwareFamily} • ${Math.round(ti.confidence * 100)}% conf`,
              severity: 'HIGH',
              linkTo: '/threat-intelligence',
              details: {
                Provider: ti.provider,
                Campaign: ti.campaign,
                Malware: ti.malwareFamily,
                TLP: ti.tlp,
              },
            },
          });
          edges.push({ id: `e-${ioc.id}-${ti.id}`, source: ioc.id, target: ti.id, label: 'enriched_by' });
        });

        if (events.length > 0) {
          const eventGroupId = `EVTGRP-${ioc.id}`;
          nodes.push({
            id: eventGroupId,
            type: 'socNode',
            position: { x: 140, y: 210 },
            data: {
              entityType: 'Event',
              label: `${events.length} Correlated Event(s)`,
              sublabel: events[0].eventType,
              severity: events[0].severity,
              linkTo: `/iocs/${ioc.id}?tab=events`,
              details: {
                Count: events.length,
                Latest: events[0].timestamp,
                EWMA_Z: events[0].metadata?.ewmaZScore ?? 'N/A',
                Sample: events[0].message,
              },
            },
          });
          edges.push({ id: `e-${eventGroupId}-${ioc.id}`, source: eventGroupId, target: ioc.id, label: 'beaconed_to' });

          assetIds.slice(0, 4).forEach((aid, idx) => {
            const ast = MOCK_ASSETS.find((a) => a.id === aid);
            if (!ast) return;
            nodes.push({
              id: ast.id,
              type: 'socNode',
              position: { x: 40, y: 40 + idx * 115 },
              data: {
                entityType: 'Asset',
                label: ast.hostname,
                sublabel: `Crit ${ast.criticality} • ${ast.ip}`,
                severity: ast.criticality >= 1.7 ? 'CRITICAL' : 'HIGH',
                linkTo: `/investigation`,
                details: { OS: ast.os, Owner: ast.owner, Department: ast.department, Status: ast.status },
              },
            });
            edges.push({ id: `e-${ast.id}-${eventGroupId}`, source: ast.id, target: eventGroupId, label: 'observed_on' });
          });

          userIds.slice(0, 3).forEach((uid, idx) => {
            const usr = MOCK_USERS.find((u) => u.id === uid);
            if (!usr) return;
            nodes.push({
              id: usr.id,
              type: 'socNode',
              position: { x: 140, y: 390 + idx * 95 },
              data: {
                entityType: 'User',
                label: usr.username,
                sublabel: `${usr.role} • ${usr.department}`,
                severity: 'MEDIUM',
                linkTo: `/investigation`,
                details: { Name: usr.name, Email: usr.email, Role: usr.role },
              },
            });
            edges.push({ id: `e-${usr.id}-${eventGroupId}`, source: usr.id, target: eventGroupId, label: 'performed_by' });
          });
        }

        linkedIncidents.forEach((inc, idx) => {
          nodes.push({
            id: inc.id,
            type: 'socNode',
            position: { x: 740, y: 210 + idx * 130 },
            data: {
              entityType: 'Incident',
              label: inc.incidentId,
              sublabel: `${inc.status} • ${inc.severity}`,
              severity: inc.severity,
              linkTo: `/incidents/${inc.id}`,
              details: { Title: inc.title, Status: inc.status, Priority: `P${inc.priority}`, Risk: inc.riskScore },
            },
          });
          edges.push({ id: `e-${ioc.id}-${inc.id}`, source: ioc.id, target: inc.id, label: 'part_of' });
        });

        return {
          focusIoc: ioc,
          allIocs: iocsStore.slice(0, 20),
          nodes,
          edges,
          isSynthetic: true,
        };
      });
    },
  },

  attackPath: {
    async get(incidentId = SCENARIO_META.primaryIncidentId) {
      return simulateCall(() => {
        const inc = incidentsStore.find((i) => i.id === incidentId) || incidentsStore[0];
        const incTechniques = inc.techniqueIds
          .map((tid) => MITRE_TECHNIQUES.find((t) => t.id === tid))
          .filter(Boolean)
          .map((tech) => {
            const tactic = MITRE_TACTICS.find((tac) => tac.id === tech.tacticId);
            const confidence = computeMitreConfidence({
              matchedRuleWeights: tech.ruleWeights,
              allRuleWeights: tech.ruleWeights,
              contextVector: [0.9, 0.85, 0.85, 0.9],
              techniqueVector: tech.vector,
            });
            return {
              ...tech,
              tactic,
              confidence,
              evidence: evidenceStore.filter((e) => e.incidentId === inc.id),
              iocs: iocsStore.filter((i) => inc.iocIds.includes(i.id)),
              assets: MOCK_ASSETS.filter((a) => inc.assetIds.includes(a.id)),
            };
          })
          .sort((a, b) => (a.tactic?.order || 99) - (b.tactic?.order || 99));

        return {
          incident: inc,
          incidentsList: incidentsStore.map((i) => ({ id: i.id, incidentId: i.incidentId, title: i.title, severity: i.severity })),
          tactics: MITRE_TACTICS,
          techniques: incTechniques,
          isSynthetic: true,
        };
      });
    },
  },

  incidents: {
    async list(params = {}) {
      return simulateCall(() => {
        const {
          search = '',
          severities = [],
          statuses = [],
          priority = '',
          assignedTo = '',
          sortBy = 'createdAt',
          sortDir = 'desc',
          page = 1,
          pageSize = 10,
        } = params;

        const q = String(search).trim().toLowerCase();
        const filtered = incidentsStore.filter((inc) => {
          if (q) {
            const hit =
              inc.incidentId.toLowerCase().includes(q) ||
              inc.title.toLowerCase().includes(q) ||
              inc.description.toLowerCase().includes(q);
            if (!hit) return false;
          }
          if (severities.length > 0 && !severities.includes(inc.severity)) return false;
          if (statuses.length > 0 && !statuses.includes(inc.status)) return false;
          if (priority && String(inc.priority) !== String(priority)) return false;
          if (assignedTo && inc.assignedTo !== assignedTo) return false;
          return true;
        });

        filtered.sort((a, b) => {
          const av = a[sortBy] ?? '';
          const bv = b[sortBy] ?? '';
          if (typeof av === 'number' && typeof bv === 'number') {
            return sortDir === 'asc' ? av - bv : bv - av;
          }
          return sortDir === 'asc'
            ? String(av).localeCompare(String(bv))
            : String(bv).localeCompare(String(av));
        });

        const total = filtered.length;
        const start = (Math.max(1, page) - 1) * pageSize;
        const rows = filtered.slice(start, start + pageSize).map((inc) => ({
          ...inc,
          assignedUser: MOCK_USERS.find((u) => u.id === inc.assignedTo) || null,
        }));
        return { rows, total, page, pageSize, users: MOCK_USERS, isSynthetic: true };
      });
    },

    async get(id) {
      return simulateCall(() => {
        const inc = incidentsStore.find((i) => i.id === id || i.incidentId === id);
        if (!inc) {
          throw { status: 404, code: 'INCIDENT_NOT_FOUND', message: `Incident "${id}" not found.`, details: null };
        }
        return {
          incident: {
            ...inc,
            assignedUser: MOCK_USERS.find((u) => u.id === inc.assignedTo) || null,
          },
          iocs: iocsStore.filter((i) => inc.iocIds.includes(i.id)),
          assets: MOCK_ASSETS.filter((a) => inc.assetIds.includes(a.id)),
          users: MOCK_USERS.filter((u) => inc.userIds.includes(u.id)),
          events: SEEDED_EVENTS.filter((e) => inc.eventIds.includes(e.id)),
          evidence: evidenceStore.filter((ev) => inc.evidenceIds.includes(ev.id) || ev.incidentId === inc.id),
          techniques: inc.techniqueIds
            .map((tid) => {
              const tech = MITRE_TECHNIQUES.find((t) => t.id === tid);
              return tech ? { ...tech, tactic: MITRE_TACTICS.find((ta) => ta.id === tech.tacticId) } : null;
            })
            .filter(Boolean),
          auditLogs: auditLogStore.filter((a) => a.targetId === inc.id),
          isSynthetic: true,
        };
      });
    },

    async transition(id, nextStatus, { comment = '', reason = '', actor } = {}) {
      return simulateCall(() => {
        const idx = incidentsStore.findIndex((i) => i.id === id);
        if (idx === -1) {
          throw { status: 404, code: 'INCIDENT_NOT_FOUND', message: `Incident "${id}" not found.`, details: null };
        }
        const inc = incidentsStore[idx];
        const currPos = INCIDENT_LIFECYCLE.indexOf(inc.status);
        const nextPos = INCIDENT_LIFECYCLE.indexOf(nextStatus);

        if (inc.status === 'CLOSED' && nextStatus === 'INVESTIGATING') {
          if (!String(reason).trim()) {
            throw { status: 400, code: 'REOPEN_REASON_REQUIRED', message: 'Reopening a CLOSED incident requires a written reason.', details: null };
          }
        } else if (nextPos !== currPos + 1) {
          throw {
            status: 400,
            code: 'INVALID_TRANSITION',
            message: `Invalid status transition from ${inc.status} to ${nextStatus}. Only one step forward is allowed.`,
            details: null,
          };
        }

        const updated = {
          ...inc,
          status: nextStatus,
          updatedAt: new Date().toISOString(),
          timeline: [
            ...inc.timeline,
            {
              id: `TL-${Date.now()}`,
              timestamp: new Date().toISOString(),
              actor: actor?.username || 'analyst01',
              action: `Lifecycle Transition: ${inc.status} → ${nextStatus}`,
              detail: reason || comment || `Transitioned incident to ${nextStatus}`,
            },
          ],
        };
        incidentsStore[idx] = updated;
        appendAudit(actor, `INCIDENT_${nextStatus}`, inc.id, reason || comment || `Transitioned ${inc.status} -> ${nextStatus}`);
        return updated;
      });
    },

    async togglePlaybookStep(id, stepId, actor) {
      return simulateCall(() => {
        const idx = incidentsStore.findIndex((i) => i.id === id);
        if (idx === -1) throw { status: 404, code: 'INCIDENT_NOT_FOUND', message: 'Incident not found', details: null };
        const inc = incidentsStore[idx];
        const updatedSteps = inc.playbookSteps.map((s) =>
          s.id === stepId ? { ...s, completed: !s.completed } : s
        );
        const updated = { ...inc, playbookSteps: updatedSteps, updatedAt: new Date().toISOString() };
        incidentsStore[idx] = updated;
        appendAudit(actor, 'PLAYBOOK_STEP_TOGGLED', inc.id, `Toggled ${stepId} (simulated)`);
        return updated;
      }, 150);
    },

    async applySimulatedAction(id, actionId, actor) {
      return simulateCall(() => {
        const idx = incidentsStore.findIndex((i) => i.id === id);
        if (idx === -1) throw { status: 404, code: 'INCIDENT_NOT_FOUND', message: 'Incident not found', details: null };
        const inc = incidentsStore[idx];
        const updatedActions = inc.responseActions.map((a) =>
          a.id === actionId ? { ...a, status: 'SIMULATED' } : a
        );
        const updated = {
          ...inc,
          responseActions: updatedActions,
          updatedAt: new Date().toISOString(),
          timeline: [
            ...inc.timeline,
            {
              id: `TL-ACT-${Date.now()}`,
              timestamp: new Date().toISOString(),
              actor: actor?.username || 'analyst01',
              action: 'Simulated Response Action Executed',
              detail: `Action ${actionId} marked SIMULATED`,
            },
          ],
        };
        incidentsStore[idx] = updated;
        appendAudit(actor, 'RESPONSE_ACTION_SIMULATED', inc.id, `Simulated action ${actionId}`);
        return updated;
      }, 240);
    },

    async addNote(id, text, actor) {
      return simulateCall(() => {
        const idx = incidentsStore.findIndex((i) => i.id === id);
        if (idx === -1) throw { status: 404, code: 'INCIDENT_NOT_FOUND', message: 'Incident not found', details: null };
        const inc = incidentsStore[idx];
        const note = {
          id: `NOTE-${Date.now()}`,
          authorId: actor?.id || 'USR-0002',
          authorName: actor?.name || 'analyst01',
          text: String(text).trim(),
          createdAt: new Date().toISOString(),
        };
        const nextNotes = [note, ...inc.notes];
        incidentsStore[idx] = { ...inc, notes: nextNotes, updatedAt: new Date().toISOString() };
        const map = loadStoredNotes();
        map[id] = nextNotes;
        saveStoredNotes(map);
        appendAudit(actor, 'INCIDENT_NOTE_ADDED', inc.id, 'Added investigation note');
        return incidentsStore[idx];
      }, 180);
    },

    async editNote(id, noteId, text, actor) {
      return simulateCall(() => {
        const idx = incidentsStore.findIndex((i) => i.id === id);
        if (idx === -1) throw { status: 404, code: 'INCIDENT_NOT_FOUND', message: 'Incident not found', details: null };
        const inc = incidentsStore[idx];
        const nextNotes = inc.notes.map((n) => (n.id === noteId ? { ...n, text: String(text).trim() } : n));
        incidentsStore[idx] = { ...inc, notes: nextNotes };
        const map = loadStoredNotes();
        map[id] = nextNotes;
        saveStoredNotes(map);
        appendAudit(actor, 'INCIDENT_NOTE_EDITED', inc.id, `Edited note ${noteId}`);
        return incidentsStore[idx];
      }, 150);
    },

    async deleteNote(id, noteId, actor) {
      return simulateCall(() => {
        const idx = incidentsStore.findIndex((i) => i.id === id);
        if (idx === -1) throw { status: 404, code: 'INCIDENT_NOT_FOUND', message: 'Incident not found', details: null };
        const inc = incidentsStore[idx];
        const nextNotes = inc.notes.filter((n) => n.id !== noteId);
        incidentsStore[idx] = { ...inc, notes: nextNotes };
        const map = loadStoredNotes();
        map[id] = nextNotes;
        saveStoredNotes(map);
        appendAudit(actor, 'INCIDENT_NOTE_DELETED', inc.id, `Deleted note ${noteId}`);
        return incidentsStore[idx];
      }, 150);
    },
  },

  investigation: {
    async get(incidentId = SCENARIO_META.primaryIncidentId) {
      return simulateCall(() => {
        const inc = incidentsStore.find((i) => i.id === incidentId || i.incidentId === incidentId) || incidentsStore[0];
        const iocs = iocsStore.filter((i) => inc.iocIds.includes(i.id));
        const primaryIoc = iocs[0] || iocsStore[0];
        const assets = MOCK_ASSETS.filter((a) => inc.assetIds.includes(a.id));
        const users = MOCK_USERS.filter((u) => inc.userIds.includes(u.id));
        const events = SEEDED_EVENTS.filter((e) => inc.eventIds.includes(e.id));
        const evidence = evidenceStore.filter((ev) => inc.evidenceIds.includes(ev.id) || ev.incidentId === inc.id);
        const intel = threatIntelStore.filter((t) => inc.iocIds.includes(t.iocId));
        const techniques = inc.techniqueIds
          .map((tid) => {
            const tech = MITRE_TECHNIQUES.find((t) => t.id === tid);
            if (!tech) return null;
            return {
              ...tech,
              tactic: MITRE_TACTICS.find((ta) => ta.id === tech.tacticId),
              confidence: computeMitreConfidence({
                matchedRuleWeights: tech.ruleWeights,
                allRuleWeights: tech.ruleWeights,
                contextVector: [0.9, 0.85, 0.85, 0.9],
                techniqueVector: tech.vector,
              }),
            };
          })
          .filter(Boolean);

        const noisyOr = computeNoisyOr(
          inc.signals?.length
            ? inc.signals
            : PLANES.slice(0, 2).map((plane) => ({ plane, prob: 0.45 }))
        );

        return {
          incident: inc,
          incidentsList: incidentsStore.map((i) => ({ id: i.id, incidentId: i.incidentId, title: i.title, severity: i.severity })),
          primaryIoc,
          iocs,
          assets,
          users,
          events,
          evidence,
          intel,
          techniques,
          noisyOr,
          aiVerdict: {
            label: 'SIMULATED AI (DEMO / SYNTHETIC INTELLIGENCE)',
            confidence: Math.round(noisyOr.probability * 100),
            summary: `Correlated ${events.length} telemetry event(s) linking ${primaryIoc?.normalizedValue} to ${assets[0]?.hostname || 'target asset'} (${users[0]?.username || 'unknown user'}) across ${techniques.length} MITRE ATT&CK technique(s).`,
            recommendedNext: inc.responseActions[0]?.description || 'Review timeline and preserve evidence.',
          },
          isSynthetic: true,
        };
      });
    },
  },

  forensics: {
    async list() {
      return simulateCall(() => ({
        artifacts: MOCK_FORENSICS_ARTIFACTS,
        isSynthetic: true,
      }));
    },
    async getArtifact(id) {
      return simulateCall(() => {
        const item = MOCK_FORENSICS_ARTIFACTS.find((a) => a.id === id) || MOCK_FORENSICS_ARTIFACTS[0];
        return {
          artifact: item,
          relatedIocs: iocsStore.filter((i) => item.relatedIocs.includes(i.id)),
          isSynthetic: true,
        };
      });
    },
    async simulateScan(id, actor) {
      return simulateCall(() => {
        const item = MOCK_FORENSICS_ARTIFACTS.find((a) => a.id === id) || MOCK_FORENSICS_ARTIFACTS[0];
        appendAudit(actor, 'FORENSIC_SCAN_SIMULATED', item.id, `Simulated PCAP/YARA inspection on ${item.filename}`);
        return {
          artifact: item,
          scannedAt: new Date().toISOString(),
          simulated: true,
        };
      }, 650);
    },
  },

  evidence: {
    async list() {
      return simulateCall(() => ({
        rows: evidenceStore.map((ev) => ({
          ...ev,
          uploader: MOCK_USERS.find((u) => u.id === ev.uploadedBy) || null,
        })),
        isSynthetic: true,
      }));
    },
    async get(id) {
      return simulateCall(() => {
        const ev = evidenceStore.find((e) => e.id === id || e.evidenceId === id);
        if (!ev) throw { status: 404, code: 'EVIDENCE_NOT_FOUND', message: 'Evidence item not found', details: null };
        return { ...ev, uploader: MOCK_USERS.find((u) => u.id === ev.uploadedBy) || null };
      });
    },
    async verify(id, { computedHash, matched, actor } = {}) {
      return simulateCall(() => {
        const idx = evidenceStore.findIndex((e) => e.id === id || e.evidenceId === id);
        if (idx === -1) throw { status: 404, code: 'EVIDENCE_NOT_FOUND', message: 'Evidence item not found', details: null };
        const ev = evidenceStore[idx];
        const status = matched === false ? 'INTEGRITY CHECK FAILED' : 'VERIFIED';
        const entry = {
          step: 'Verification',
          actor: actor?.username || 'analyst01',
          timestamp: new Date().toISOString(),
          status: matched === false ? 'FAILED' : 'COMPLETE',
          notes: computedHash
            ? `Browser Web Crypto SHA-256 comparison: ${status} (${computedHash.slice(0, 16)}...)`
            : `Simulated integrity check completed: ${status}`,
        };
        const updated = {
          ...ev,
          integrityStatus: status,
          custodyChain: [...ev.custodyChain, entry],
        };
        evidenceStore[idx] = updated;
        appendAudit(actor, 'EVIDENCE_VERIFIED', ev.evidenceId, entry.notes);
        return updated;
      }, 420);
    },
  },

  mitre: {
    async getMatrix() {
      return simulateCall(() => {
        const incidentCounts = {};
        const iocCounts = {};
        for (const inc of incidentsStore) {
          for (const tid of inc.techniqueIds) {
            incidentCounts[tid] = (incidentCounts[tid] || 0) + 1;
            iocCounts[tid] = (iocCounts[tid] || 0) + inc.iocIds.length;
          }
        }
        const techniques = MITRE_TECHNIQUES.map((t) => ({
          ...t,
          observedCount: incidentCounts[t.id] || 0,
          relatedIocCount: iocCounts[t.id] || 0,
          relatedIncidents: incidentsStore
            .filter((inc) => inc.techniqueIds.includes(t.id))
            .map((inc) => ({ id: inc.id, incidentId: inc.incidentId, title: inc.title, severity: inc.severity })),
        }));
        return {
          tactics: MITRE_TACTICS,
          techniques,
          isSynthetic: true,
        };
      });
    },
  },

  reports: {
    async list() {
      return simulateCall(() => ({
        reports: reportsStore.map((r) => ({
          ...r,
          author: MOCK_USERS.find((u) => u.id === r.generatedBy) || null,
        })),
        incidents: incidentsStore.map((i) => ({ id: i.id, incidentId: i.incidentId, title: i.title })),
        isSynthetic: true,
      }));
    },
    async buildPayload(type, subjectId) {
      return simulateCall(() => {
        const inc = incidentsStore.find((i) => i.id === subjectId) || incidentsStore[0];
        const iocs = iocsStore.filter((i) => inc.iocIds.includes(i.id));
        const assets = MOCK_ASSETS.filter((a) => inc.assetIds.includes(a.id));
        const evidence = evidenceStore.filter((e) => inc.evidenceIds.includes(e.id) || e.incidentId === inc.id);
        const techniques = inc.techniqueIds
          .map((tid) => MITRE_TECHNIQUES.find((t) => t.id === tid))
          .filter(Boolean);
        return {
          type,
          incident: inc,
          iocs,
          assets,
          evidence,
          techniques,
          generatedAt: SCENARIO_NOW,
          isSynthetic: true,
        };
      }, 220);
    },
    async generate(type, subjectId, actor) {
      return simulateCall(() => {
        const inc = incidentsStore.find((i) => i.id === subjectId) || incidentsStore[0];
        const newReport = {
          id: `RPT-${new Date().getFullYear()}-${String(reportsStore.length + 43).padStart(4, '0')}`,
          type,
          title: `${type} Report — ${inc.incidentId}`,
          subjectId: inc.id,
          generatedBy: actor?.id || 'USR-0002',
          generatedAt: new Date().toISOString(),
          status: 'READY',
          isSynthetic: true,
        };
        reportsStore.unshift(newReport);
        appendAudit(actor, 'REPORT_GENERATED', newReport.id, `Generated ${type} PDF for ${inc.incidentId}`);
        return newReport;
      }, 360);
    },
  },

  analytics: {
    async get(view = 'overview', range = '30d') {
      return simulateCall(() => {
        const series = filterSeriesByRange(range);
        const iocTypeCounts = Object.entries(
          iocsStore.reduce((acc, i) => {
            acc[i.type] = (acc[i.type] || 0) + 1;
            return acc;
          }, {})
        ).map(([type, count]) => ({ type: type.toUpperCase(), count }));

        const severityCounts = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((sev) => ({
          severity: sev,
          incidents: incidentsStore.filter((i) => i.severity === sev).length,
          iocs: iocsStore.filter((i) => i.riskLevel === sev).length,
        }));

        const intelProviders = Object.entries(
          threatIntelStore.reduce((acc, t) => {
            acc[t.threatActor] = (acc[t.threatActor] || 0) + 1;
            return acc;
          }, {})
        ).map(([actor, records]) => ({ actor, records }));

        const analystWorkload = MOCK_USERS.filter((u) => u.role !== 'VIEWER').map((u) => ({
          analyst: u.username,
          assigned: incidentsStore.filter((i) => i.assignedTo === u.id).length,
          closed: incidentsStore.filter((i) => i.assignedTo === u.id && i.status === 'CLOSED').length,
        }));

        return {
          view,
          series,
          iocTypeCounts,
          severityCounts,
          intelProviders,
          analystWorkload,
          illustrativeMultiAgent: ILLUSTRATIVE_MULTI_AGENT_DATA,
          isSynthetic: true,
        };
      });
    },
  },

  settings: {
    async get(user) {
      return simulateCall(() => {
        let saved = {};
        try {
          const raw = localStorage.getItem(SETTINGS_STORAGE_KEY);
          if (raw) saved = JSON.parse(raw);
        } catch {
          saved = {};
        }
        return {
          profile: {
            name: saved.profile?.name || user?.name || 'analyst01 (Marcus Cole)',
            avatarInitials: saved.profile?.avatarInitials || user?.avatarInitials || 'MC',
          },
          notifications: saved.notifications || {
            criticalAlerts: true,
            incidentTransitions: true,
            simulatedFeedSync: false,
            minSeverity: 'HIGH',
          },
          apiConfig: saved.apiConfig || {
            baseUrl: '/api',
            useMocks: true,
            timeoutMs: 15000,
            maskedKey: 'tnx_••••••••3f9a',
          },
          security: saved.security || {
            sessionTimeoutMin: 240,
            requireReauthDestructive: true,
            utcTimestamps: false,
          },
          simulateError: shouldSimulateError(),
          auditLogs: auditLogStore,
          isSynthetic: true,
        };
      }, 200);
    },

    async save(payload, actor) {
      return simulateCall(() => {
        try {
          localStorage.setItem(SETTINGS_STORAGE_KEY, JSON.stringify(payload));
          if (typeof payload.simulateError === 'boolean') {
            localStorage.setItem(ERROR_SIM_KEY, String(payload.simulateError));
          }
        } catch {
          // ignore storage failures
        }
        appendAudit(actor, 'SETTINGS_UPDATED', 'SYSTEM_SETTINGS', 'Saved SOC console settings');
        return { ok: true, savedAt: new Date().toISOString() };
      }, 220);
    },

    async rotateMockKey(actor) {
      return simulateCall(() => {
        const suffix = Math.floor(1000 + Math.random() * 9000).toString(16).slice(0, 4).padEnd(4, 'a');
        const fullSyntheticKey = `tnx_demo_synthetic_0000_${suffix}`;
        const maskedKey = `tnx_••••••••${suffix}`;
        appendAudit(actor, 'DEMO_API_KEY_ROTATED', 'API_KEY', `Rotated synthetic masked key to ${maskedKey}`);
        return { maskedKey, oneTimeDemoToken: fullSyntheticKey };
      }, 240);
    },
  },
};
