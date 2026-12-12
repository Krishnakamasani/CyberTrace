import { getSeverityLevel } from '../utils/scoring';

/**
 * Single boundary mapping FastAPI DTOs -> ThreatNexus UI models.
 * Handles missing/null fields gracefully without inventing data.
 */

export function mapUser(dto) {
  if (!dto) return null;
  const username = dto.username || 'unknown';
  return {
    id: String(dto.id),
    userCode: dto.user_code || null,
    username,
    email: dto.email || '',
    name: dto.full_name || username,
    role: dto.role || 'VIEWER',
    department: dto.department || 'SOC',
    avatarInitials: dto.avatar_initials || username.slice(0, 2).toUpperCase(),
    isActive: dto.is_active ?? true,
    createdAt: dto.created_at || null,
  };
}

export function mapIoc(dto) {
  if (!dto) return null;
  const meta = dto.metadata || {};
  const score = Number(dto.risk_score ?? 0);
  const rawBreakdown = meta.risk_breakdown || null;
  const riskBreakdown = rawBreakdown
    ? {
        rep: Number(rawBreakdown.rep ?? 0),
        asset: Number(rawBreakdown.asset ?? 0),
        corr: Number(rawBreakdown.corr ?? 0),
        mal: Number(rawBreakdown.mal ?? 0),
        rec: Number(rawBreakdown.rec ?? 0),
        mitre: Number(rawBreakdown.mitre ?? 0),
      }
    : null;

  return {
    id: String(dto.id),
    iocCode: dto.ioc_code || null,
    value: dto.value || dto.normalized_value || '',
    normalizedValue: dto.normalized_value || dto.value || '',
    type: dto.type || 'unknown',
    confidence: Number(dto.confidence ?? 0),
    riskScore: score,
    riskLevel: dto.risk_level || getSeverityLevel(score),
    riskBreakdown,
    riskContributors: Array.isArray(meta.risk_contributors) ? meta.risk_contributors : [],
    riskDiagnostics: meta.risk_diagnostics || null,
    riskInputs: meta.risk_inputs || null,
    firstSeen: dto.first_seen || null,
    lastSeen: dto.last_seen || null,
    sightingCount: Number(dto.sighting_count ?? 1),
    threatCategory: dto.threat_category || 'Uncategorized',
    tags: Array.isArray(dto.tags) ? dto.tags : [],
    isPrivate: Boolean(dto.is_private),
    parentIocIds: Array.isArray(meta.parent_ioc_ids) ? meta.parent_ioc_ids : [],
    normalizationSteps: Array.isArray(meta.normalization_steps) ? meta.normalization_steps : [],
    metadata: meta,
  };
}

export function mapResponseAction(dto) {
  if (!dto) return null;
  return {
    id: String(dto.id),
    actionCode: dto.action_code || null,
    incidentId: String(dto.incident_id),
    type: dto.action_type || 'ACTION',
    status: dto.status || 'RECOMMENDED',
    description: dto.description || '',
    createdAt: dto.created_at || null,
  };
}

export function mapIncident(dto, responseActions = []) {
  if (!dto) return null;
  const meta = dto.metadata || {};
  return {
    id: String(dto.id),
    incidentId: dto.incident_id || String(dto.id),
    title: dto.title || 'Untitled Incident',
    description: dto.description || '',
    severity: dto.severity || getSeverityLevel(Number(dto.risk_score ?? 0)),
    status: dto.status || 'NEW',
    priority: Number(dto.priority ?? 3),
    riskScore: Number(dto.risk_score ?? 0),
    assignedTo: dto.assigned_to ? String(dto.assigned_to) : null,
    assignedUser: null,
    iocIds: Array.isArray(meta.ioc_ids) ? meta.ioc_ids.map(String) : [],
    assetIds: Array.isArray(meta.asset_ids) ? meta.asset_ids.map(String) : [],
    userIds: Array.isArray(meta.user_ids) ? meta.user_ids.map(String) : [],
    eventIds: Array.isArray(meta.event_ids) ? meta.event_ids.map(String) : [],
    techniqueIds: Array.isArray(meta.technique_ids) ? meta.technique_ids : [],
    evidenceIds: Array.isArray(meta.evidence_ids) ? meta.evidence_ids.map(String) : [],
    signals: Array.isArray(meta.signals) ? meta.signals : [],
    noisyOr: meta.noisy_or || null,
    playbookSteps: Array.isArray(meta.playbook_steps) ? meta.playbook_steps : [],
    notes: Array.isArray(meta.notes)
      ? meta.notes.map((n) => ({
          id: n.id,
          authorId: n.author_id || n.authorId || '',
          authorName: n.author || n.author_name || n.authorName || 'analyst',
          text: n.text || '',
          createdAt: n.created_at || n.createdAt || null,
        }))
      : [],
    timeline: Array.isArray(meta.timeline) ? meta.timeline : [],
    responseActions: responseActions.map(mapResponseAction),
    createdAt: dto.created_at || null,
    updatedAt: dto.updated_at || null,
    metadata: meta,
  };
}

export function mapEvidence(dto) {
  if (!dto) return null;
  return {
    id: String(dto.id),
    evidenceId: dto.evidence_code || String(dto.id),
    incidentId: String(dto.incident_id),
    filename: dto.filename || 'artifact.bin',
    evidenceType: dto.evidence_type || 'ARTIFACT',
    source: dto.source || 'SOC Upload',
    sha256: dto.sha256 || '',
    size: Number(dto.size_bytes ?? 0),
    integrityStatus: dto.integrity_status || 'PENDING',
    uploadedBy: dto.collected_by ? String(dto.collected_by) : null,
    custodyChain: Array.isArray(dto.custody_chain) ? dto.custody_chain : [],
    collectedAt: dto.collected_at || null,
  };
}

export function mapThreatIntel(dto) {
  if (!dto) return null;
  const raw = dto.raw_data || {};
  return {
    id: String(dto.id),
    intelCode: dto.intel_code || null,
    iocId: String(dto.ioc_id),
    provider: dto.provider || 'Unknown Provider',
    threatType: dto.threat_type || 'Indicator',
    malwareFamily: dto.malware_family || 'Unknown',
    threatActor: dto.threat_actor || 'Unattributed',
    campaign: dto.campaign || 'Unattributed',
    confidence: Number(dto.confidence ?? 0.5),
    reputationScore: dto.reputation_score ?? 0,
    country: raw.country || 'N/A',
    asn: raw.asn || 'N/A',
    organization: raw.organization || dto.provider || 'N/A',
    tlp: dto.tlp || 'TLP:AMBER',
    isSynthetic: Boolean(dto.is_synthetic),
    rawData: raw,
    collectedAt: dto.collected_at || null,
  };
}

export function mapMitreTactic(dto) {
  return {
    id: dto.id,
    name: dto.name,
    order: dto.order,
  };
}

export function mapMitreTechnique(dto, tacticMap = new Map()) {
  const tactic = tacticMap.get(dto.tactic_id) || { id: dto.tactic_id, name: dto.tactic_id, order: 99 };
  return {
    id: dto.technique_id || dto.id,
    name: dto.name || '',
    tacticId: dto.tactic_id || tactic.id,
    tactic,
    parentId: dto.parent_id || (String(dto.technique_id || '').includes('.') ? String(dto.technique_id).split('.')[0] : undefined),
    description: dto.description || '',
    platforms: Array.isArray(dto.platforms) ? dto.platforms : [],
    vector: Array.isArray(dto.vector) ? dto.vector : [],
    ruleWeights: Array.isArray(dto.rule_weights) ? dto.rule_weights : [],
  };
}

export function mapAuditLog(dto) {
  if (!dto) return null;
  return {
    id: String(dto.id),
    actorId: dto.actor_id ? String(dto.actor_id) : null,
    actorName: dto.actor_username || 'system',
    actorRole: dto.actor_role || 'UNKNOWN',
    action: dto.action || '',
    targetId: dto.resource_id || dto.resource_type || '-',
    timestamp: dto.created_at || null,
    detail: dto.detail || '',
  };
}
