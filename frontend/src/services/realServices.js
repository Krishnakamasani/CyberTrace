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

function mapTrendPoint(pt) {
  return {
    date: pt.date,
    critical: Number(pt.critical || 0),
    high: Number(pt.high || 0),
    medium: Number(pt.medium || 0),
    low: Number(pt.low || 0),
    totalEvents: Number(pt.total_events || 0),
    incidentsOpened: Number(pt.incidents_opened || 0),
    incidentsClosed: Number(pt.incidents_closed || 0),
    avgRisk: Number(pt.avg_risk || 0),
    mttdMinutes: Number(pt.mttd_minutes || 0),
    mttrHours: Number(pt.mttr_hours || 0),
  };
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
    async getSummary(range = '30d') {
      const trendParams =
        range && typeof range === 'object' && range.start && range.end
          ? { from: range.start, to: range.end, bucket: 'day' }
          : { range: typeof range === 'string' ? range : '30d', bucket: range === '24h' ? 'hour' : 'day' };

      const [overview, incRes, iocRes, trendsRes, feedsRes] = await Promise.all([
        apiClient.get('/analytics/overview'),
        apiClient.get('/incidents', { params: { page: 1, page_size: 20, sort_by: 'priority', sort_dir: 'asc' } }),
        apiClient.get('/iocs', { params: { page: 1, page_size: 20 } }),
        apiClient.get('/analytics/trends', { params: trendParams }).catch(() => null),
        apiClient.get('/intelligence/feeds').catch(() => null),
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

      const connectors = (feedsRes?.rows || []).map((c) => ({
        id: c.id,
        name: c.name,
        type: c.type,
        recordCount: Number(c.record_count || 0),
        lastSync: c.last_sync || '',
        health: c.health,
        isSynthetic: Boolean(c.is_synthetic),
      }));

      return {
        kpis: {
          totalEvents: Number(overview?.counts?.events ?? 0),
          activeIncidents: activeIncidents.length,
          criticalThreats: Number(iocBySev.CRITICAL ?? criticalThreats.length),
          iocCount: Number(overview?.counts?.iocs ?? iocs.length),
          avgRiskScore: Math.round(Number(overview?.avg_ioc_risk ?? 0)),
        },
        series: (trendsRes?.series || []).map(mapTrendPoint),
        severityCounts,
        recentIncidents: incidents.slice(0, 6),
        recentIocs: iocs.slice(0, 6),
        connectors,
        isSynthetic: connectors.some((c) => c.isSynthetic),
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

      const sortMap = {
        riskScore: 'risk_score',
        confidence: 'confidence',
        sightingCount: 'sighting_count',
        firstSeen: 'first_seen',
        lastSeen: 'last_seen',
        normalizedValue: 'normalized_value',
        type: 'type',
      };

      const queryParams = {
        q: search || '',
        page,
        page_size: pageSize,
        sort_by: sortMap[sortBy] || 'risk_score',
        sort_dir: sortDir === 'asc' ? 'asc' : 'desc',
      };
      if (types.length > 0) queryParams.types = types.join(',');
      if (severities.length > 0) queryParams.risk_levels = severities.join(',');
      if (category) queryParams.category = category;

      const res = await apiClient.get('/iocs', { params: queryParams, signal: config.signal });
      const rows = (res?.rows || []).map(mapIoc);
      const categories =
        res?.categories || Array.from(new Set(rows.map((r) => r.threatCategory).filter(Boolean)));
      return {
        rows,
        total: Number(res?.total ?? rows.length),
        page: Number(res?.page ?? page),
        pageSize: Number(res?.page_size ?? pageSize),
        categories,
        isSynthetic: false,
      };
    },

    async get(id) {
      const [iocDto, intelDtos, incRes, mitreRes, eventsRes] = await Promise.all([
        apiClient.get(`/iocs/${encodeURIComponent(id)}`),
        apiClient.get('/intelligence', { params: { limit: 200 } }).catch(() => []),
        apiClient.get('/incidents').catch(() => ({ rows: [] })),
        apiClient.get('/mitre/matrix').catch(() => ({ tactics: [], techniques: [] })),
        apiClient.get(`/iocs/${encodeURIComponent(id)}/events`, { params: { page: 1, page_size: 50 } }).catch(() => ({ rows: [] })),
      ]);

      const ioc = mapIoc(iocDto);
      const intel = (Array.isArray(intelDtos) ? intelDtos : [])
        .map(mapThreatIntel)
        .filter((t) => t.iocId === ioc.id);
      const relatedIncidents = (incRes?.rows || [])
        .map((r) => mapIncident(r))
        .filter((inc) => inc.iocIds.includes(ioc.id));

      const rawEvents = eventsRes?.rows || [];
      const events = rawEvents.map((e) => ({
        id: e.id,
        eventCode: e.event_code,
        eventType: e.event_type,
        timestamp: e.timestamp,
        severity: e.severity,
        source: e.source,
        message: e.message,
        plane: e.plane,
        asset: e.asset ? { id: e.asset.id, hostname: e.asset.hostname, ip: e.asset.ip_address, criticality: e.asset.criticality } : null,
        user: e.user ? { id: e.user.id, username: e.user.username, name: e.user.full_name } : null,
      }));
      const assetMap = new Map();
      const userMap = new Map();
      for (const e of events) {
        if (e.asset) assetMap.set(e.asset.id, e.asset);
        if (e.user) userMap.set(e.user.id, e.user);
      }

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
        events,
        intel,
        relatedIncidents,
        relatedAssets: Array.from(assetMap.values()),
        relatedUsers: Array.from(userMap.values()),
        techniques,
        isSynthetic: intel.some((t) => t.isSynthetic),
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
      const [intelDtos, iocRes, feedsRes, actorsRes, malwareRes, campaignsRes] = await Promise.all([
        apiClient.get('/intelligence', { params: { limit: 200 } }),
        apiClient.get('/iocs', { params: { page: 1, page_size: 200 } }),
        apiClient.get('/intelligence/feeds').catch(() => null),
        apiClient.get('/intelligence/actors').catch(() => null),
        apiClient.get('/intelligence/malware').catch(() => null),
        apiClient.get('/intelligence/campaigns').catch(() => null),
      ]);
      const iocMap = new Map((iocRes?.rows || []).map((dto) => {
        const mapped = mapIoc(dto);
        return [mapped.id, mapped];
      }));
      const enrichments = (Array.isArray(intelDtos) ? intelDtos : []).map((dto) => {
        const mapped = mapThreatIntel(dto);
        return { ...mapped, ioc: iocMap.get(mapped.iocId) || null };
      });

      const feeds = (feedsRes?.rows || []).map((f) => ({
        id: f.id,
        name: f.name,
        type: f.type,
        recordCount: Number(f.record_count || 0),
        lastSync: f.last_sync || '',
        health: f.health,
        detail: f.detail,
        isSynthetic: Boolean(f.is_synthetic),
      }));

      const actors = (actorsRes?.rows || []).map((a) => ({
        id: a.name,
        name: a.name,
        description: `Providers: ${(a.providers || []).join(', ')}`,
        motivation: 'Tracked via threat intelligence',
        confidence: a.confidence ?? 0.5,
        techniques: [],
        campaigns: [],
        recordCount: a.record_count,
        iocCount: a.ioc_count,
        isSynthetic: Boolean(a.is_synthetic),
      }));

      const malware = (malwareRes?.rows || []).map((m) => ({
        id: m.name,
        name: m.name,
        family: 'Classified Malware',
        recordCount: m.record_count,
        iocCount: m.ioc_count,
        isSynthetic: Boolean(m.is_synthetic),
      }));

      const campaigns = (campaignsRes?.rows || []).map((c) => ({
        id: c.name,
        name: c.name,
        actor: 'Tracked',
        recordCount: c.record_count,
        iocCount: c.ioc_count,
        isSynthetic: Boolean(c.is_synthetic),
      }));

      return {
        feeds,
        actors,
        malware,
        campaigns,
        enrichments,
        isSynthetic: enrichments.some((e) => e.isSynthetic) || feeds.some((f) => f.isSynthetic),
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

      const graphDto = await apiClient.get(`/graph/ioc/${encodeURIComponent(focusIoc.id)}`, {
        params: { depth: 2, max_nodes: 50 },
      });

      const columnX = { Asset: 60, User: 60, Event: 250, IOC: 460, ThreatIntel: 460, Incident: 740, Evidence: 960 };
      const colCounters = {};
      const nodes = (graphDto?.nodes || []).map((n) => {
        const t = n.entity_type || 'IOC';
        const rowIdx = colCounters[t] || 0;
        colCounters[t] = rowIdx + 1;
        const linkTo =
          t === 'IOC'
            ? `/iocs/${n.id}`
            : t === 'Incident'
              ? `/incidents/${n.label}`
              : t === 'ThreatIntel'
                ? '/threat-intelligence'
                : t === 'Evidence'
                  ? '/evidence'
                  : `/iocs/${focusIoc.id}`;

        return {
          id: n.id,
          type: 'socNode',
          position: { x: columnX[t] ?? 460, y: t === 'IOC' ? 210 : 40 + rowIdx * 110 },
          data: {
            entityType: t,
            label: n.label,
            sublabel: n.sublabel,
            severity: n.severity || 'MEDIUM',
            linkTo,
            details: n.details || {},
          },
        };
      });

      const edges = (graphDto?.edges || []).map((e) => ({
        id: e.id,
        source: e.source,
        target: e.target,
        label: e.label,
      }));

      return {
        focusIoc,
        allIocs,
        nodes,
        edges,
        isSynthetic: nodes.some((n) => n.data?.details?.Synthetic === true),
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
        sortBy = 'priority',
        sortDir = 'asc',
        page = 1,
        pageSize = 10,
      } = params;

      const sortMap = {
        createdAt: 'created_at',
        updatedAt: 'updated_at',
        priority: 'priority',
        riskScore: 'risk_score',
        severity: 'severity',
        status: 'status',
        incidentId: 'incident_id',
      };

      const queryParams = {
        q: search || '',
        page,
        page_size: pageSize,
        sort_by: sortMap[sortBy] || 'priority',
        sort_dir: sortDir === 'desc' ? 'desc' : 'asc',
      };
      if (statuses.length > 0) queryParams.status = statuses.join(',');
      if (severities.length > 0) queryParams.severity = severities.join(',');
      if (priority) queryParams.priority = Number(priority);
      if (assignedTo) queryParams.assigned_to = assignedTo;

      const res = await apiClient.get('/incidents', { params: queryParams });
      const rows = (res?.rows || []).map((r) => mapIncident(r));
      return {
        rows,
        total: Number(res?.total ?? rows.length),
        page: Number(res?.page ?? page),
        pageSize: Number(res?.page_size ?? pageSize),
        users: [],
        isSynthetic: false,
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

    async patch(id, patch) {
      const updated = await apiClient.patch(`/incidents/${encodeURIComponent(id)}`, patch);
      return mapIncident(updated);
    },

    async togglePlaybookStep(id, stepId, completed = true) {
      const updated = await apiClient.patch(
        `/incidents/${encodeURIComponent(id)}/playbooks/${encodeURIComponent(stepId)}`,
        { completed: Boolean(completed) }
      );
      return mapIncident(updated);
    },

    async editNote(id, noteId, text) {
      const updated = await apiClient.patch(
        `/incidents/${encodeURIComponent(id)}/notes/${encodeURIComponent(noteId)}`,
        { text }
      );
      return mapIncident(updated);
    },

    async deleteNote(id, noteId) {
      const updated = await apiClient.delete(
        `/incidents/${encodeURIComponent(id)}/notes/${encodeURIComponent(noteId)}`
      );
      return mapIncident(updated);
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
      const [rptRes, incRes] = await Promise.all([
        apiClient.get('/reports', { params: { page: 1, page_size: 50 } }).catch(() => null),
        apiClient.get('/incidents'),
      ]);
      const incidents = (incRes?.rows || []).map((r) => mapIncident(r));
      const reports = (rptRes?.rows || []).map((r) => ({
        id: r.report_code || r.id,
        uuid: r.id,
        type: r.report_type,
        title: r.title,
        subjectId: r.subject_id,
        filename: r.filename,
        bytes: r.size_bytes,
        sha256: r.sha256,
        generatedBy: r.created_by || 'analyst',
        generatedAt: r.created_at,
        status: 'READY',
        isSynthetic: Boolean(r.is_synthetic),
      }));
      return {
        reports: reports.length > 0 ? reports : readSessionReports(),
        incidents: incidents.map((i) => ({ id: i.id, incidentId: i.incidentId, title: i.title })),
        isSynthetic: false,
      };
    },

    async download(reportId, fallbackName = 'threatnexus_report.pdf') {
      const response = await apiClient.request({
        url: `/reports/${encodeURIComponent(reportId)}/download`,
        method: 'GET',
        responseType: 'blob',
        transformResponse: [(data) => data],
      });
      const blob = response instanceof Blob ? response : new Blob([response], { type: 'application/pdf' });
      const headerText = await blob.slice(0, 4).text();
      if (!headerText.startsWith('%PDF')) {
        throw new Error('Downloaded report did not start with %PDF signature.');
      }
      triggerBlobDownload(blob, fallbackName);
      return { ok: true, bytes: blob.size };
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
    async get(view = 'overview', range = '30d') {
      const trendParams =
        range && typeof range === 'object' && range.start && range.end
          ? { from: range.start, to: range.end, bucket: 'day' }
          : { range: typeof range === 'string' ? range : '30d', bucket: range === '24h' ? 'hour' : 'day' };

      const [overview, incRes, intelDtos, trendsRes] = await Promise.all([
        apiClient.get('/analytics/overview'),
        apiClient.get('/incidents'),
        apiClient.get('/intelligence', { params: { limit: 200 } }).catch(() => []),
        apiClient.get('/analytics/trends', { params: trendParams }).catch(() => null),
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
        series: (trendsRes?.series || []).map(mapTrendPoint),
        totals: trendsRes?.totals || null,
        iocTypeCounts,
        severityCounts,
        intelProviders,
        analystWorkload: Array.from(workloadMap.values()),
        isSynthetic: false,
      };
    },
  },

  settings: {
    async get(user) {
      const [settingsRes, health, auditRes] = await Promise.all([
        apiClient.get('/settings').catch(() => null),
        apiClient.get('/health').catch(() => null),
        apiClient.get('/audit-logs', { params: { limit: 50 } }).catch(() => null),
      ]);

      const auditLogs = Array.isArray(auditRes)
        ? auditRes.map(mapAuditLog)
        : Array.isArray(auditRes?.rows)
          ? auditRes.rows.map(mapAuditLog)
          : [];

      const activeKey = (settingsRes?.api_keys || []).find((k) => !k.is_revoked);
      const maskedKey = activeKey ? `${activeKey.key_prefix}••••••••${activeKey.last4}` : null;

      return {
        profile: {
          name: user?.name || user?.username || '',
          avatarInitials: user?.avatarInitials || 'TN',
        },
        notifications: settingsRes?.user_settings?.notifications || {
          criticalAlerts: true,
          incidentTransitions: true,
          simulatedFeedSync: false,
          minSeverity: 'HIGH',
        },
        apiConfig: {
          baseUrl: env.apiBaseUrl,
          useMocks: false,
          timeoutMs: settingsRes?.org_settings?.api_timeout_ms ?? env.requestTimeoutMs,
          maskedKey,
          apiKeys: settingsRes?.api_keys || [],
        },
        security: {
          sessionTimeoutMin: 240,
          requireReauthDestructive: settingsRes?.org_settings?.require_reauth_destructive ?? true,
          utcTimestamps: settingsRes?.user_settings?.utc_timestamps ?? false,
        },
        health,
        auditLogs,
        auditRestricted: auditRes === null,
        isSynthetic: false,
      };
    },

    async save(payload) {
      const body = {
        user_settings: {
          theme: payload.theme || 'dark',
          utc_timestamps: Boolean(payload.security?.utcTimestamps),
          notifications: payload.notifications || {},
        },
      };
      if (payload.includeOrgSettings) {
        body.org_settings = {
          api_timeout_ms: Number(payload.apiConfig?.timeoutMs ?? 15000),
          min_alert_severity: payload.notifications?.minSeverity || 'HIGH',
          require_reauth_destructive: Boolean(payload.security?.requireReauthDestructive ?? true),
        };
      }
      const res = await apiClient.put('/settings', body);
      try {
        localStorage.setItem(SETTINGS_STORAGE_KEY, JSON.stringify(payload));
      } catch {
        // ignore storage errors
      }
      return { ok: true, savedAt: new Date().toISOString(), res };
    },

    async rotateMockKey() {
      const res = await apiClient.post('/settings/api-keys/rotate', { name: 'primary' });
      return {
        maskedKey: res.masked_key,
        oneTimeToken: res.one_time_token,
        oneTimeDemoToken: res.one_time_token,
        apiKey: res.api_key,
      };
    },

    async revokeApiKey(keyId) {
      return apiClient.delete(`/settings/api-keys/${encodeURIComponent(keyId)}`);
    },
  },
};
