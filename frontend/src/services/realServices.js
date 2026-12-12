import {
  mapAuditLog,
  mapEvidence,
  mapIncident,
  mapIoc,
  mapMitreTactic,
  mapMitreTechnique,
  mapThreatIntel,
  mapUser,
} from '../adapters';
import { env } from '../config/env';
import { computeMitreConfidence } from '../utils/scoring';
import { apiClient, setAuthToken } from './api';

const SETTINGS_STORAGE_KEY = 'tn_settings_v1';
const SESSION_REPORTS_KEY = 'tn_session_reports_v1';

function readSessionReports() {
  try {
    const raw = sessionStorage.getItem(SESSION_REPORTS_KEY);
    return raw ? JSON.parse(raw) : [];
  } catch {
    return [];
  }
}

function writeSessionReports(items) {
  try {
    sessionStorage.setItem(SESSION_REPORTS_KEY, JSON.stringify(items.slice(0, 20)));
  } catch {
    // ignore storage errors
  }
}

function sanitizeFilename(name, fallback = 'threatnexus_report.pdf') {
  const cleaned = String(name || '')
    .replace(/[/\\?%*:|"<>]/g, '_')
    .replace(/\.\./g, '_')
    .trim();
  return cleaned || fallback;
}

function parseContentDispositionFilename(headerValue, fallback) {
  if (!headerValue) return fallback;
  const match = /filename\*?=(?:UTF-8''|")?([^";\n]+)"?/i.exec(headerValue);
  return match?.[1] ? sanitizeFilename(decodeURIComponent(match[1]), fallback) : fallback;
}

function triggerBlobDownload(blob, filename) {
  if (typeof window === 'undefined' || typeof document === 'undefined') return;
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = sanitizeFilename(filename);
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

export const realServices = {
  auth: {
    async login({ email, password }) {
      const data = await apiClient.post('/auth/login', { email, password });
      setAuthToken(data.access_token);
      return {
        user: mapUser(data.user),
        token: data.access_token,
        expiresAt: data.expires_at,
        loginAt: new Date().toISOString(),
      };
    },

    async logout() {
      try {
        await apiClient.post('/auth/logout');
      } finally {
        setAuthToken(null);
      }
      return { ok: true };
    },

    async me() {
      const data = await apiClient.get('/auth/me');
      return mapUser(data);
    },
  },

  dashboard: {
    async getSummary() {
      const [overview, incRes, iocRes] = await Promise.all([
        apiClient.get('/analytics/overview'),
        apiClient.get('/incidents'),
        apiClient.get('/iocs', { params: { page: 1, page_size: 20 } }),
      ]);

      const incidents = (incRes?.rows || []).map((r) => mapIncident(r));
      const iocs = (iocRes?.rows || []).map(mapIoc);
      const activeIncidents = incidents.filter((i) => i.status !== 'CLOSED');
      const criticalThreats = iocs.filter((i) => i.riskLevel === 'CRITICAL');

      const iocBySev = overview?.ioc_by_severity || {};
      const incBySev = overview?.incidents_by_severity || {};
      const severityCounts = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((sev) => ({
        severity: sev,
        incidents: Number(incBySev[sev] || 0),
        iocs: Number(iocBySev[sev] || 0),
      }));

      return {
        kpis: {
          totalEvents: Number(overview?.counts?.events ?? 0),
          activeIncidents: activeIncidents.length,
          criticalThreats: Number(iocBySev.CRITICAL ?? criticalThreats.length),
          iocCount: Number(overview?.counts?.iocs ?? iocs.length),
          avgRiskScore: Math.round(Number(overview?.avg_ioc_risk ?? 0)),
        },
        series: [], // GAP-002: no historical time-series endpoint
        severityCounts,
        recentIncidents: incidents.slice(0, 6),
        recentIocs: iocs.slice(0, 6),
        connectors: [],
        isSynthetic: false,
        gaps: {
          trends: 'GET /api/analytics/trends',
          realtime: 'WS /api/ws/alerts',
          feeds: 'GET /api/intelligence/feeds',
        },
      };
    },
  },

  iocs: {
    async list(params = {}, config = {}) {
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

      const queryParams = {
        q: search || '',
        page,
        page_size: pageSize,
      };
      if (types.length === 1) queryParams.ioc_type = types[0];
      if (severities.length === 1) queryParams.risk_level = severities[0];

      const res = await apiClient.get('/iocs', { params: queryParams, signal: config.signal });
      let rows = (res?.rows || []).map(mapIoc);

      if (types.length > 1) {
        rows = rows.filter((r) => types.includes(r.type));
      }
      if (severities.length > 1) {
        rows = rows.filter((r) => severities.includes(r.riskLevel));
      }
      if (category) {
        rows = rows.filter((r) => r.threatCategory === category);
      }

      rows.sort((a, b) => {
        const av = a[sortBy] ?? '';
        const bv = b[sortBy] ?? '';
        if (typeof av === 'number' && typeof bv === 'number') {
          return sortDir === 'asc' ? av - bv : bv - av;
        }
        return sortDir === 'asc'
          ? String(av).localeCompare(String(bv))
          : String(bv).localeCompare(String(av));
      });

      const categories = Array.from(new Set(rows.map((r) => r.threatCategory).filter(Boolean)));
      return {
        rows,
        total: Number(res?.total ?? rows.length),
        page: Number(res?.page ?? page),
        pageSize: Number(res?.page_size ?? pageSize),
        categories,
        isSynthetic: false,
        partialNotice:
          types.length > 1 || severities.length > 1 || category
            ? 'Client-side filter/sort applied to the fetched page (GAP-005).'
            : null,
      };
    },

    async get(id) {
      const [iocDto, intelDtos, incRes, mitreRes] = await Promise.all([
        apiClient.get(`/iocs/${encodeURIComponent(id)}`),
        apiClient.get('/intelligence', { params: { limit: 200 } }).catch(() => []),
        apiClient.get('/incidents').catch(() => ({ rows: [] })),
        apiClient.get('/mitre/matrix').catch(() => ({ tactics: [], techniques: [] })),
      ]);

      const ioc = mapIoc(iocDto);
      const intel = (Array.isArray(intelDtos) ? intelDtos : [])
        .map(mapThreatIntel)
        .filter((t) => t.iocId === ioc.id);
      const relatedIncidents = (incRes?.rows || [])
        .map((r) => mapIncident(r))
        .filter((inc) => inc.iocIds.includes(ioc.id));

      const tacticMap = new Map((mitreRes?.tactics || []).map((t) => [t.id, mapMitreTactic(t)]));
      const techById = new Map(
        (mitreRes?.techniques || []).map((t) => {
          const mapped = mapMitreTechnique(t, tacticMap);
          return [mapped.id, mapped];
        })
      );
      const techIds = Array.from(new Set(relatedIncidents.flatMap((inc) => inc.techniqueIds)));
      const techniques = techIds
        .map((tid) => techById.get(tid))
        .filter(Boolean)
        .map((tech) => ({
          ...tech,
          confidence: computeMitreConfidence({
            matchedRuleWeights: tech.ruleWeights,
            allRuleWeights: tech.ruleWeights,
            contextVector: [0.9, 0.85, 0.85, 0.9],
            techniqueVector: tech.vector,
          }),
        }));

      return {
        ioc,
        events: [], // GAP-003: GET /api/iocs/{id}/events not implemented
        intel,
        relatedIncidents,
        relatedAssets: [],
        relatedUsers: [],
        techniques,
        isSynthetic: intel.some((t) => t.isSynthetic),
        eventsGap: 'GET /api/iocs/{ioc_id}/events',
      };
    },

    async add(rawInput) {
      const res = await apiClient.post('/iocs', {
        value: rawInput.value,
        type: rawInput.type || null,
        confidence: Number(rawInput.confidence ?? 0.75),
        threat_category: rawInput.threatCategory || null,
        tags: rawInput.tags || [],
      });
      return mapIoc(res.ioc);
    },

    async normalize(value, type = null) {
      return apiClient.post('/iocs/normalize', { value, type });
    },

    async evaluateRisk(payload) {
      return apiClient.post('/analytics/risk-evaluate', payload);
    },
  },

  threats: {
    async getOverview() {
      const [intelDtos, iocRes] = await Promise.all([
        apiClient.get('/intelligence', { params: { limit: 200 } }),
        apiClient.get('/iocs', { params: { page: 1, page_size: 200 } }),
      ]);
      const iocMap = new Map((iocRes?.rows || []).map((dto) => {
        const mapped = mapIoc(dto);
        return [mapped.id, mapped];
      }));
      const enrichments = (Array.isArray(intelDtos) ? intelDtos : []).map((dto) => {
        const mapped = mapThreatIntel(dto);
        return { ...mapped, ioc: iocMap.get(mapped.iocId) || null };
      });

      const actorMap = new Map();
      const malwareMap = new Map();
      const campaignMap = new Map();
      const providerMap = new Map();

      for (const rec of enrichments) {
        if (rec.threatActor && rec.threatActor !== 'Unattributed') {
          const cur = actorMap.get(rec.threatActor) || {
            id: rec.threatActor,
            name: rec.threatActor,
            description: `Observed in ${rec.provider}`,
            motivation: 'Not specified by feed',
            confidence: rec.confidence ?? 0.5,
            techniques: [],
            campaigns: new Set(),
            recordCount: 0,
            isSynthetic: rec.isSynthetic,
          };
          cur.recordCount += 1;
          cur.confidence = Math.max(cur.confidence, rec.confidence ?? 0.5);
          if (rec.campaign && rec.campaign !== 'Unattributed') cur.campaigns.add(rec.campaign);
          actorMap.set(rec.threatActor, cur);
        }

        if (rec.malwareFamily && rec.malwareFamily !== 'Unknown') {
          const cur = malwareMap.get(rec.malwareFamily) || {
            id: rec.malwareFamily,
            name: rec.malwareFamily,
            family: rec.threatType,
            recordCount: 0,
            isSynthetic: rec.isSynthetic,
          };
          cur.recordCount += 1;
          malwareMap.set(rec.malwareFamily, cur);
        }

        if (rec.campaign && rec.campaign !== 'Unattributed') {
          const cur = campaignMap.get(rec.campaign) || {
            id: rec.campaign,
            name: rec.campaign,
            actor: rec.threatActor,
            recordCount: 0,
            isSynthetic: rec.isSynthetic,
          };
          cur.recordCount += 1;
          campaignMap.set(rec.campaign, cur);
        }

        const p = providerMap.get(rec.provider) || {
          id: rec.provider,
          name: rec.provider,
          type: rec.isSynthetic ? 'Synthetic Fallback' : 'External Feed',
          recordCount: 0,
          lastSync: rec.collectedAt,
          health: 'HEALTHY',
          isSynthetic: rec.isSynthetic,
        };
        p.recordCount += 1;
        providerMap.set(rec.provider, p);
      }

      return {
        feeds: Array.from(providerMap.values()),
        actors: Array.from(actorMap.values()).map((a) => ({ ...a, campaigns: Array.from(a.campaigns) })),
        malware: Array.from(malwareMap.values()),
        campaigns: Array.from(campaignMap.values()),
        enrichments,
        isSynthetic: enrichments.some((e) => e.isSynthetic),
        feedsGap: 'GET /api/intelligence/feeds',
      };
    },

    async simulateSync() {
      const res = await apiClient.post('/intelligence/sync', {
        sources: ['misp', 'stix_taxii', 'feed'],
      });
      return {
        feeds: [],
        addedCount: Number(res?.stored_intel ?? res?.persisted_iocs ?? 0),
        usedFallback: Boolean(res?.used_synthetic_fallback),
        syncedAt: new Date().toISOString(),
        raw: res,
      };
    },
  },

  graph: {
    async getThreatGraph(iocId = null) {
      const iocListRes = await apiClient.get('/iocs', { params: { page: 1, page_size: 50 } });
      const allIocs = (iocListRes?.rows || []).map(mapIoc);
      const focusIoc =
        (iocId && allIocs.find((i) => i.id === iocId || i.normalizedValue === iocId || i.iocCode === iocId)) ||
        allIocs[0] ||
        null;

      if (!focusIoc) {
        return { focusIoc: null, allIocs: [], nodes: [], edges: [], isSynthetic: false };
      }

      const [intelDtos, incRes] = await Promise.all([
        apiClient.get('/intelligence', { params: { limit: 200 } }).catch(() => []),
        apiClient.get('/incidents').catch(() => ({ rows: [] })),
      ]);

      const intel = (Array.isArray(intelDtos) ? intelDtos : [])
        .map(mapThreatIntel)
        .filter((t) => t.iocId === focusIoc.id);
      const linkedIncidents = (incRes?.rows || [])
        .map((r) => mapIncident(r))
        .filter((inc) => inc.iocIds.includes(focusIoc.id));

      const nodes = [];
      const edges = [];

      nodes.push({
        id: focusIoc.id,
        type: 'socNode',
        position: { x: 420, y: 210 },
        data: {
          entityType: 'IOC',
          label: focusIoc.normalizedValue,
          sublabel: `${focusIoc.type.toUpperCase()} • Risk ${focusIoc.riskScore} ${focusIoc.riskLevel}`,
          severity: focusIoc.riskLevel,
          linkTo: `/iocs/${focusIoc.id}`,
          details: {
            Type: focusIoc.type,
            Risk: `${focusIoc.riskScore} (${focusIoc.riskLevel})`,
            Confidence: `${Math.round(focusIoc.confidence * 100)}%`,
            Sightings: focusIoc.sightingCount,
          },
        },
      });

      intel.forEach((ti, idx) => {
        nodes.push({
          id: ti.id,
          type: 'socNode',
          position: { x: 420, y: 20 + idx * 95 },
          data: {
            entityType: 'ThreatIntel',
            label: ti.threatActor,
            sublabel: `${ti.malwareFamily} • ${Math.round(ti.confidence * 100)}% conf`,
            severity: ti.isSynthetic ? 'MEDIUM' : 'HIGH',
            linkTo: '/threat-intelligence',
            details: {
              Provider: ti.provider,
              Campaign: ti.campaign,
              Malware: ti.malwareFamily,
              TLP: ti.tlp,
              Synthetic: ti.isSynthetic ? 'Yes' : 'No',
            },
          },
        });
        edges.push({ id: `e-${focusIoc.id}-${ti.id}`, source: focusIoc.id, target: ti.id, label: 'enriched_by' });
      });

      const invContexts = await Promise.all(
        linkedIncidents.slice(0, 3).map((inc) =>
          apiClient.get(`/investigation/${encodeURIComponent(inc.incidentId)}`).catch(() => null)
        )
      );

      const addedAssets = new Set();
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
            linkTo: `/incidents/${inc.incidentId}`,
            details: { Title: inc.title, Status: inc.status, Priority: `P${inc.priority}`, Risk: inc.riskScore },
          },
        });
        edges.push({ id: `e-${focusIoc.id}-${inc.id}`, source: focusIoc.id, target: inc.id, label: 'part_of' });

        const ctx = invContexts[idx];
        (ctx?.assets || []).forEach((ast, aIdx) => {
          if (!addedAssets.has(ast.id)) {
            addedAssets.add(ast.id);
            nodes.push({
              id: ast.id,
              type: 'socNode',
              position: { x: 60, y: 60 + aIdx * 115 },
              data: {
                entityType: 'Asset',
                label: ast.hostname,
                sublabel: `Crit ${ast.criticality} • ${ast.ip_address || ''}`,
                severity: ast.criticality >= 1.7 ? 'CRITICAL' : 'HIGH',
                linkTo: `/investigation/${inc.incidentId}`,
                details: { IP: ast.ip_address || 'N/A', Criticality: ast.criticality },
              },
            });
          }
          edges.push({ id: `e-${ast.id}-${inc.id}`, source: ast.id, target: inc.id, label: 'affected_in' });
        });
      });

      return {
        focusIoc,
        allIocs,
        nodes,
        edges,
        isSynthetic: intel.some((t) => t.isSynthetic),
        graphGap: 'GET /api/graph/ioc/{ioc_id}',
      };
    },
  },

  attackPath: {
    async get(incidentIdentifier = null) {
      const incRes = await apiClient.get('/incidents');
      const incidentsList = (incRes?.rows || []).map((r) => mapIncident(r));
      const target =
        (incidentIdentifier &&
          incidentsList.find((i) => i.id === incidentIdentifier || i.incidentId === incidentIdentifier)) ||
        incidentsList[0] ||
        null;

      const mitreRes = await apiClient.get('/mitre/matrix');
      const tactics = (mitreRes?.tactics || []).map(mapMitreTactic);
      const tacticMap = new Map(tactics.map((t) => [t.id, t]));
      const allTechs = (mitreRes?.techniques || []).map((t) => mapMitreTechnique(t, tacticMap));

      if (!target) {
        return { incident: null, incidentsList: [], tactics, techniques: [], isSynthetic: false };
      }

      const invCtx = await apiClient
        .get(`/investigation/${encodeURIComponent(target.incidentId)}`)
        .catch(() => null);

      const evidencedIds = new Set(target.techniqueIds || []);
      const techniques = allTechs
        .filter((t) => evidencedIds.has(t.id))
        .map((tech) => ({
          ...tech,
          confidence: computeMitreConfidence({
            matchedRuleWeights: tech.ruleWeights,
            allRuleWeights: tech.ruleWeights,
            contextVector: [0.9, 0.85, 0.85, 0.9],
            techniqueVector: tech.vector,
          }),
          evidence: (invCtx?.evidence || []).map((e) => ({
            id: e.id,
            evidenceId: e.evidence_code || e.id,
            filename: e.filename,
            integrityStatus: e.integrity_status,
          })),
          iocs: (invCtx?.iocs || []).map((i) => ({
            id: i.id,
            normalizedValue: i.normalized_value,
            type: i.type,
            riskScore: i.risk_score,
          })),
          assets: (invCtx?.assets || []).map((a) => ({
            id: a.id,
            hostname: a.hostname,
            criticality: a.criticality,
          })),
        }))
        .sort((a, b) => (a.tactic?.order || 99) - (b.tactic?.order || 99));

      return {
        incident: target,
        incidentsList: incidentsList.map((i) => ({
          id: i.id,
          incidentId: i.incidentId,
          title: i.title,
          severity: i.severity,
        })),
        tactics,
        techniques,
        isSynthetic: false,
      };
    },
  },

  incidents: {
    async list(params = {}) {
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

      const queryParams = {};
      if (statuses.length === 1) queryParams.status = statuses[0];
      if (severities.length === 1) queryParams.severity = severities[0];

      const res = await apiClient.get('/incidents', { params: queryParams });
      let rows = (res?.rows || []).map((r) => mapIncident(r));

      const q = String(search).trim().toLowerCase();
      if (q) {
        rows = rows.filter(
          (inc) =>
            inc.incidentId.toLowerCase().includes(q) ||
            inc.title.toLowerCase().includes(q) ||
            inc.description.toLowerCase().includes(q)
        );
      }
      if (statuses.length > 1) rows = rows.filter((inc) => statuses.includes(inc.status));
      if (severities.length > 1) rows = rows.filter((inc) => severities.includes(inc.severity));
      if (priority) rows = rows.filter((inc) => String(inc.priority) === String(priority));
      if (assignedTo) rows = rows.filter((inc) => inc.assignedTo === assignedTo);

      rows.sort((a, b) => {
        const av = a[sortBy] ?? '';
        const bv = b[sortBy] ?? '';
        if (typeof av === 'number' && typeof bv === 'number') {
          return sortDir === 'asc' ? av - bv : bv - av;
        }
        return sortDir === 'asc'
          ? String(av).localeCompare(String(bv))
          : String(bv).localeCompare(String(av));
      });

      const total = rows.length;
      const start = (Math.max(1, page) - 1) * pageSize;
      return {
        rows: rows.slice(start, start + pageSize),
        total,
        page,
        pageSize,
        users: [],
        isSynthetic: false,
        partialNotice: 'Search, multi-filter, sort, and pagination operate on fetched backend rows (GAP-004).',
      };
    },

    async get(id) {
      const detail = await apiClient.get(`/incidents/${encodeURIComponent(id)}`);
      const incident = mapIncident(detail.incident, detail.response_actions || []);
      const [invCtx, mitreRes] = await Promise.all([
        apiClient.get(`/investigation/${encodeURIComponent(incident.incidentId)}`).catch(() => null),
        apiClient.get('/mitre/matrix').catch(() => ({ tactics: [], techniques: [] })),
      ]);

      const tacticMap = new Map((mitreRes?.tactics || []).map((t) => [t.id, mapMitreTactic(t)]));
      const techMap = new Map(
        (mitreRes?.techniques || []).map((t) => {
          const m = mapMitreTechnique(t, tacticMap);
          return [m.id, m];
        })
      );

      const iocs = (invCtx?.iocs || []).map((i) => ({
        id: i.id,
        normalizedValue: i.normalized_value,
        type: i.type,
        riskScore: i.risk_score,
        riskLevel: i.risk_level,
      }));
      const assets = (invCtx?.assets || []).map((a) => ({
        id: a.id,
        hostname: a.hostname,
        criticality: a.criticality,
        ip: a.ip_address || '',
      }));
      const evidence = (invCtx?.evidence || []).map((e) => ({
        id: e.id,
        evidenceId: e.evidence_code || e.id,
        filename: e.filename,
        integrityStatus: e.integrity_status,
        custodyChain: [],
      }));

      return {
        incident,
        iocs,
        assets,
        users: [],
        events: [],
        evidence,
        techniques: (incident.techniqueIds || []).map((tid) => techMap.get(tid)).filter(Boolean),
        auditLogs: [],
        isSynthetic: false,
      };
    },

    async transition(id, nextStatus, { comment = '', reason = '' } = {}) {
      const updated = await apiClient.post(`/incidents/${encodeURIComponent(id)}/transition`, {
        next_status: nextStatus,
        comment: comment || '',
        reason: reason || '',
      });
      return mapIncident(updated);
    },

    async applySimulatedAction(id, actionId) {
      const updated = await apiClient.post(
        `/incidents/${encodeURIComponent(id)}/actions/${encodeURIComponent(actionId)}`,
        { status: 'SIMULATED' }
      );
      return updated;
    },

    async addNote(id, text) {
      const updated = await apiClient.post(`/incidents/${encodeURIComponent(id)}/notes`, { text });
      return mapIncident(updated);
    },

    async togglePlaybookStep() {
      const err = new Error('Playbook step persistence endpoint is not implemented (GAP-006).');
      err.code = 'BACKEND_GAP';
      throw err;
    },

    async editNote() {
      const err = new Error('Note editing endpoint PATCH /api/incidents/{id}/notes/{note_id} is not implemented (GAP-006).');
      err.code = 'BACKEND_GAP';
      throw err;
    },

    async deleteNote() {
      const err = new Error('Note deletion endpoint DELETE /api/incidents/{id}/notes/{note_id} is not implemented (GAP-006).');
      err.code = 'BACKEND_GAP';
      throw err;
    },
  },

  investigation: {
    async get(incidentIdentifier = null) {
      const incRes = await apiClient.get('/incidents');
      const incidentsList = (incRes?.rows || []).map((r) => mapIncident(r));
      const target =
        (incidentIdentifier &&
          incidentsList.find((i) => i.id === incidentIdentifier || i.incidentId === incidentIdentifier)) ||
        incidentsList[0] ||
        null;

      if (!target) {
        return {
          incident: null,
          incidentsList: [],
          primaryIoc: null,
          iocs: [],
          assets: [],
          users: [],
          events: [],
          evidence: [],
          intel: [],
          techniques: [],
          noisyOr: null,
          aiVerdict: null,
          isSynthetic: false,
        };
      }

      const [invCtx, detailRes, mitreRes, intelDtos] = await Promise.all([
        apiClient.get(`/investigation/${encodeURIComponent(target.incidentId)}`),
        apiClient.get(`/incidents/${encodeURIComponent(target.incidentId)}`),
        apiClient.get('/mitre/matrix').catch(() => ({ tactics: [], techniques: [] })),
        apiClient.get('/intelligence', { params: { limit: 200 } }).catch(() => []),
      ]);

      const incident = mapIncident(detailRes.incident, detailRes.response_actions || []);
      const iocs = (invCtx?.iocs || []).map((i) => ({
        id: i.id,
        normalizedValue: i.normalized_value,
        type: i.type,
        riskScore: i.risk_score,
        riskLevel: i.risk_level,
      }));
      const primaryIoc = iocs[0] || null;
      const assets = (invCtx?.assets || []).map((a) => ({
        id: a.id,
        hostname: a.hostname,
        criticality: a.criticality,
        ip: a.ip_address || '',
      }));
      const evidence = (invCtx?.evidence || []).map((e) => ({
        id: e.id,
        evidenceId: e.evidence_code || e.id,
        filename: e.filename,
        integrityStatus: e.integrity_status,
      }));
      const tacticMap = new Map((mitreRes?.tactics || []).map((t) => [t.id, mapMitreTactic(t)]));
      const techMap = new Map(
        (mitreRes?.techniques || []).map((t) => {
          const m = mapMitreTechnique(t, tacticMap);
          return [m.id, m];
        })
      );
      const techniques = (incident.techniqueIds || [])
        .map((tid) => techMap.get(tid))
        .filter(Boolean)
        .map((tech) => ({
          ...tech,
          confidence: computeMitreConfidence({
            matchedRuleWeights: tech.ruleWeights,
            allRuleWeights: tech.ruleWeights,
            contextVector: [0.9, 0.85, 0.85, 0.9],
            techniqueVector: tech.vector,
          }),
        }));

      const iocIdsSet = new Set(iocs.map((i) => i.id));
      const intel = (Array.isArray(intelDtos) ? intelDtos : [])
        .map(mapThreatIntel)
        .filter((t) => iocIdsSet.has(t.iocId));

      return {
        incident,
        incidentsList: incidentsList.map((i) => ({
          id: i.id,
          incidentId: i.incidentId,
          title: i.title,
          severity: i.severity,
        })),
        primaryIoc,
        iocs,
        assets,
        users: [],
        events: [],
        evidence,
        intel,
        techniques,
        noisyOr: invCtx?.noisy_or || null,
        aiVerdict: null,
        isSynthetic: false,
      };
    },

    async orchestrate(incidentId, advisoryText = '') {
      return apiClient.post(`/investigation/${encodeURIComponent(incidentId)}/orchestrate`, {
        advisory_text: advisoryText,
      });
    },
  },

  forensics: {
    async list() {
      const res = await apiClient.get('/evidence');
      const artifacts = (res?.rows || []).map((dto) => {
        const mapped = mapEvidence(dto);
        return {
          ...mapped,
          type: mapped.evidenceType,
          yaraMatches: [],
          pcapSummary: null,
          beaconIntervalsSec: [],
          relatedIocs: [],
        };
      });
      return { artifacts, isSynthetic: false };
    },

    async getArtifact(id) {
      if (!id) return { artifact: null, relatedIocs: [], isSynthetic: false };
      const dto = await apiClient.get(`/evidence/${encodeURIComponent(id)}`);
      const artifact = mapEvidence(dto);
      return {
        artifact: {
          ...artifact,
          type: artifact.evidenceType,
          yaraMatches: [],
          pcapSummary: null,
          beaconIntervalsSec: [],
          relatedIocs: [],
        },
        relatedIocs: [],
        isSynthetic: false,
      };
    },

    async simulateScan(id) {
      const res = await apiClient.post(`/forensics/inspect/${encodeURIComponent(id)}`);
      return {
        inspection: res,
        scannedAt: new Date().toISOString(),
        simulated: false,
      };
    },

    async parseLogs(rawText, parserHint = 'auto') {
      return apiClient.post('/forensics/parse', { raw_text: rawText, parser_hint: parserHint });
    },
  },

  evidence: {
    async list() {
      const [evdRes, incRes] = await Promise.all([
        apiClient.get('/evidence'),
        apiClient.get('/incidents').catch(() => ({ rows: [] })),
      ]);
      const rows = (evdRes?.rows || []).map(mapEvidence);
      const incidents = (incRes?.rows || []).map((r) => mapIncident(r));
      return { rows, incidents, isSynthetic: false };
    },

    async get(id) {
      const dto = await apiClient.get(`/evidence/${encodeURIComponent(id)}`);
      return mapEvidence(dto);
    },

    async upload({ incidentId, evidenceType = 'ARTIFACT', source = 'SOC Upload', file }) {
      const form = new globalThis.FormData();
      form.append('incident_id', incidentId);
      form.append('evidence_type', evidenceType);
      form.append('source', source);
      form.append('file', file);
      const dto = await apiClient.post('/evidence/upload', form, {
        headers: { 'Content-Type': 'multipart/form-data' },
      });
      return mapEvidence(dto);
    },

    async verify(id, { computedHash = null } = {}) {
      const body = computedHash ? { sha256: computedHash } : undefined;
      const dto = await apiClient.post(`/evidence/${encodeURIComponent(id)}/verify`, body);
      return mapEvidence(dto);
    },
  },

  mitre: {
    async getMatrix() {
      const [matrix, incRes] = await Promise.all([
        apiClient.get('/mitre/matrix'),
        apiClient.get('/incidents').catch(() => ({ rows: [] })),
      ]);
      const tactics = (matrix?.tactics || []).map(mapMitreTactic);
      const tacticMap = new Map(tactics.map((t) => [t.id, t]));
      const incidents = (incRes?.rows || []).map((r) => mapIncident(r));

      const techniques = (matrix?.techniques || []).map((dto) => {
        const mapped = mapMitreTechnique(dto, tacticMap);
        const matchingIncidents = incidents.filter((inc) => inc.techniqueIds.includes(mapped.id));
        return {
          ...mapped,
          observedCount: matchingIncidents.length,
          relatedIocCount: matchingIncidents.reduce((acc, inc) => acc + inc.iocIds.length, 0),
          relatedIncidents: matchingIncidents.map((inc) => ({
            id: inc.id,
            incidentId: inc.incidentId,
            title: inc.title,
            severity: inc.severity,
          })),
        };
      });

      return { tactics, techniques, isSynthetic: false };
    },

    async mapText(text) {
      return apiClient.post('/mitre/map', { text });
    },
  },

  reports: {
    async list() {
      const incRes = await apiClient.get('/incidents');
      const incidents = (incRes?.rows || []).map((r) => mapIncident(r));
      return {
        reports: readSessionReports(),
        incidents: incidents.map((i) => ({ id: i.id, incidentId: i.incidentId, title: i.title })),
        isSynthetic: false,
        historyGap: 'GET /api/reports',
      };
    },

    async buildPayload(type, subjectId) {
      if (!subjectId) return null;
      const [incDetail, invCtx, mitreRes] = await Promise.all([
        apiClient.get(`/incidents/${encodeURIComponent(subjectId)}`),
        apiClient.get(`/investigation/${encodeURIComponent(subjectId)}`).catch(() => null),
        apiClient.get('/mitre/matrix').catch(() => ({ tactics: [], techniques: [] })),
      ]);
      const incident = mapIncident(incDetail.incident, incDetail.response_actions || []);
      const tacticMap = new Map((mitreRes?.tactics || []).map((t) => [t.id, mapMitreTactic(t)]));
      const techMap = new Map(
        (mitreRes?.techniques || []).map((t) => {
          const m = mapMitreTechnique(t, tacticMap);
          return [m.id, m];
        })
      );

      return {
        type,
        incident,
        iocs: (invCtx?.iocs || []).map((i) => ({
          id: i.id,
          normalizedValue: i.normalized_value,
          type: i.type,
          riskScore: i.risk_score,
          riskLevel: i.risk_level,
          confidence: 0,
          threatCategory: '',
        })),
        assets: (invCtx?.assets || []).map((a) => ({
          id: a.id,
          hostname: a.hostname,
          ip: a.ip_address || '',
          criticality: a.criticality,
          os: '',
          status: 'ACTIVE',
        })),
        evidence: (invCtx?.evidence || []).map((e) => ({
          id: e.id,
          evidenceId: e.evidence_code || e.id,
          filename: e.filename,
          integrityStatus: e.integrity_status,
          sha256: '',
        })),
        techniques: (incident.techniqueIds || []).map((tid) => techMap.get(tid)).filter(Boolean),
        generatedAt: new Date().toISOString(),
        isSynthetic: false,
      };
    },

    async generate(type, subjectId, actor) {
      const response = await apiClient.request({
        url: `/reports/incident/${encodeURIComponent(subjectId)}`,
        method: 'POST',
        responseType: 'blob',
        transformResponse: [(data) => data],
      });
      // Because apiClient response interceptor returns response.data, `response` is a Blob here.
      const blob = response instanceof Blob ? response : new Blob([response], { type: 'application/pdf' });
      if (!blob || blob.size === 0) {
        throw new Error('Backend returned an empty PDF dossier.');
      }
      const headerText = await blob.slice(0, 4).text();
      if (!headerText.startsWith('%PDF')) {
        throw new Error('Backend response did not start with %PDF signature.');
      }

      const filename = parseContentDispositionFilename(null, `${subjectId}_dossier.pdf`);
      triggerBlobDownload(blob, filename);

      const record = {
        id: `RPT-${Date.now()}`,
        type,
        title: `${type} Dossier — ${subjectId}`,
        subjectId,
        filename,
        bytes: blob.size,
        generatedBy: actor?.username || 'analyst',
        generatedAt: new Date().toISOString(),
        status: 'READY',
        author: actor || null,
        isSessionOnly: true,
      };
      const existing = readSessionReports();
      writeSessionReports([record, ...existing]);
      return record;
    },
  },

  analytics: {
    async get(view = 'overview') {
      const [overview, incRes, intelDtos] = await Promise.all([
        apiClient.get('/analytics/overview'),
        apiClient.get('/incidents'),
        apiClient.get('/intelligence', { params: { limit: 200 } }).catch(() => []),
      ]);

      const incidents = (incRes?.rows || []).map((r) => mapIncident(r));
      const intel = (Array.isArray(intelDtos) ? intelDtos : []).map(mapThreatIntel);

      const iocTypeCounts = Object.entries(overview?.ioc_by_type || {}).map(([type, count]) => ({
        type: type.toUpperCase(),
        count: Number(count),
      }));
      const iocSev = overview?.ioc_by_severity || {};
      const incSev = overview?.incidents_by_severity || {};
      const severityCounts = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((sev) => ({
        severity: sev,
        incidents: Number(incSev[sev] || 0),
        iocs: Number(iocSev[sev] || 0),
      }));

      const intelProviders = Object.entries(
        intel.reduce((acc, t) => {
          acc[t.threatActor] = (acc[t.threatActor] || 0) + 1;
          return acc;
        }, {})
      ).map(([actor, records]) => ({ actor, records }));

      const workloadMap = new Map();
      for (const inc of incidents) {
        const key = inc.assignedTo ? inc.assignedTo.slice(0, 8) : 'Unassigned';
        const cur = workloadMap.get(key) || { analyst: key, assigned: 0, closed: 0 };
        cur.assigned += 1;
        if (inc.status === 'CLOSED') cur.closed += 1;
        workloadMap.set(key, cur);
      }

      return {
        view,
        overview,
        series: [], // GAP-002: historical time-series endpoint absent
        iocTypeCounts,
        severityCounts,
        intelProviders,
        analystWorkload: Array.from(workloadMap.values()),
        isSynthetic: false,
        trendsGap: 'GET /api/analytics/trends',
      };
    },
  },

  settings: {
    async get(user) {
      let saved = {};
      try {
        const raw = localStorage.getItem(SETTINGS_STORAGE_KEY);
        if (raw) saved = JSON.parse(raw);
      } catch {
        saved = {};
      }

      const [health, auditRes] = await Promise.all([
        apiClient.get('/health').catch(() => null),
        apiClient.get('/audit-logs', { params: { limit: 50 } }).catch(() => null),
      ]);

      const auditLogs = Array.isArray(auditRes) ? auditRes.map(mapAuditLog) : [];

      return {
        profile: {
          name: saved.profile?.name || user?.name || user?.username || '',
          avatarInitials: saved.profile?.avatarInitials || user?.avatarInitials || 'TN',
        },
        notifications: saved.notifications || {
          criticalAlerts: true,
          incidentTransitions: true,
          simulatedFeedSync: false,
          minSeverity: 'HIGH',
        },
        apiConfig: {
          baseUrl: env.apiBaseUrl,
          useMocks: false,
          timeoutMs: env.requestTimeoutMs,
          maskedKey: null, // GAP-009: no server API key management endpoint
        },
        security: saved.security || {
          sessionTimeoutMin: 240,
          requireReauthDestructive: true,
          utcTimestamps: false,
        },
        health,
        auditLogs,
        auditRestricted: auditRes === null,
        isSynthetic: false,
        settingsGap: 'GET / PUT /api/settings',
      };
    },

    async save(payload) {
      try {
        localStorage.setItem(SETTINGS_STORAGE_KEY, JSON.stringify(payload));
      } catch {
        // ignore storage errors
      }
      return { ok: true, savedAt: new Date().toISOString(), storedLocallyOnly: true };
    },

    async rotateMockKey() {
      const err = new Error('Server API key rotation endpoint is not implemented (GAP-009).');
      err.code = 'BACKEND_GAP';
      throw err;
    },
  },
};
