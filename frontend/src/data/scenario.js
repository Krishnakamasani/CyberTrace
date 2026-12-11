import { INCIDENT_LIFECYCLE } from '../config/scoringConfig';
import { mulberry32, createSeqId } from '../utils/ids';
import { normalizeIoc } from '../utils/ioc';
import { computeMitreConfidence, evaluateIocRisk, getSeverityLevel } from '../utils/scoring';
import { MOCK_ASSETS } from './mockAssets';
import { MITRE_TACTICS, MITRE_TECHNIQUES } from './mockMITRE';
import { MOCK_USERS } from './mockUsers';

/**
 * Canonical anchor timestamp so all seeded relative times are deterministic across reloads.
 */
export const SCENARIO_NOW = '2026-12-11T12:00:00.000Z';

function isoHoursAgo(hours) {
  const base = new Date(SCENARIO_NOW).getTime();
  return new Date(base - hours * 3600 * 1000).toISOString();
}

function isoDaysAgo(days) {
  const base = new Date(SCENARIO_NOW).getTime();
  return new Date(base - days * 86400 * 1000).toISOString();
}

// ---------------------------------------------------------------------------
// Synthetic Threat Actors, Malware Families, Campaigns (§6.1 minimums: >=6 actors, >=8 malware, >=5 campaigns)
// ---------------------------------------------------------------------------
export const SYNTHETIC_ACTORS = [
  { id: 'ACT-01', name: 'APT-DEMO-07', origin: 'Synthetic Region A', motivation: 'Financial / Espionage', confidence: 0.92, techniques: ['T1566.001', 'T1059.001', 'T1547.001', 'T1003.001', 'T1071.001', 'T1041'], description: 'Fictional adversary group driving Operation Glass Harbor (synthetic).' },
  { id: 'ACT-02', name: 'FIN-SIM-12', origin: 'Synthetic Region B', motivation: 'Credential Theft', confidence: 0.84, techniques: ['T1566.002', 'T1110', 'T1555'], description: 'Synthetic phishing cluster targeting finance portals.' },
  { id: 'ACT-03', name: 'CRIME-SYNTH-03', origin: 'Synthetic Region C', motivation: 'Ransomware Extortion', confidence: 0.88, techniques: ['T1059.001', 'T1486', 'T1490', 'T1021.002'], description: 'Simulated ransomware affiliate operating lock-and-exfiltrate playbooks.' },
  { id: 'ACT-04', name: 'CLOUD-DRIFT-DEMO', origin: 'Synthetic Region D', motivation: 'SaaS Account Takeover', confidence: 0.79, techniques: ['T1078', 'T1110', 'T1087'], description: 'Fictional identity-focused intruder abusing valid credentials.' },
  { id: 'ACT-05', name: 'LOADER-LAB-09', origin: 'Synthetic Region E', motivation: 'Botnet Staging', confidence: 0.74, techniques: ['T1204', 'T1105', 'T1573'], description: 'Simulated commodity loader distribution network.' },
  { id: 'ACT-06', name: 'EDGE-PROBE-SIM', origin: 'Synthetic Region F', motivation: 'Perimeter Reconnaissance', confidence: 0.65, techniques: ['T1595.002', 'T1190', 'T1046'], description: 'Automated synthetic vulnerability scanner cluster.' },
];

export const SYNTHETIC_MALWARE = [
  { id: 'MAL-01', name: 'GlassBeacon (synthetic)', family: 'C2 Implant', severity: 'CRITICAL', yaraRule: 'rule_glassbeacon_c2_tls', platforms: ['Windows'], description: 'Simulated HTTPS C2 implant communicating over T1071.001.' },
  { id: 'MAL-02', name: 'HarborDropper (synthetic)', family: 'Downloader', severity: 'HIGH', yaraRule: 'rule_harbordropper_ps', platforms: ['Windows'], description: 'Macro-staged PowerShell loader.' },
  { id: 'MAL-03', name: 'VaultCrypt-Sim', family: 'Ransomware', severity: 'CRITICAL', yaraRule: 'rule_vaultcrypt_sim', platforms: ['Windows', 'Linux'], description: 'Simulated encryption binary targeting shadow copies.' },
  { id: 'MAL-04', name: 'CredentialHarvest-Mock', family: 'Infostealer', severity: 'HIGH', yaraRule: 'rule_credharvest_mock', platforms: ['Windows'], description: 'Synthetic browser and LSASS credential collector.' },
  { id: 'MAL-05', name: 'CronPivot-Demo', family: 'Backdoor', severity: 'MEDIUM', yaraRule: 'rule_cronpivot_elf', platforms: ['Linux'], description: 'Simulated Linux persistence implant.' },
  { id: 'MAL-06', name: 'PhishKit-Alpha (synthetic)', family: 'Phishing Kit', severity: 'HIGH', yaraRule: 'rule_phishkit_html', platforms: ['SaaS'], description: 'Synthetic reverse-proxy login template.' },
  { id: 'MAL-07', name: 'TunnelDNS-Mock', family: 'Covert Channel', severity: 'MEDIUM', yaraRule: 'rule_tunneldns_txt', platforms: ['Windows', 'Linux'], description: 'Simulated DNS TXT exfiltration agent.' },
  { id: 'MAL-08', name: 'NetScanBot-Demo', family: 'Scanner', severity: 'LOW', yaraRule: 'rule_netscan_demo', platforms: ['Linux'], description: 'Low-noise synthetic port enumeration agent.' },
];

export const SYNTHETIC_CAMPAIGNS = [
  { id: 'CMP-01', name: 'Operation Glass Harbor (synthetic)', actor: 'APT-DEMO-07', status: 'ACTIVE', startDate: isoDaysAgo(12), targetSector: 'Corporate Finance', confidence: 0.92 },
  { id: 'CMP-02', name: 'Invoice Lure Wave Q4 (synthetic)', actor: 'FIN-SIM-12', status: 'ACTIVE', startDate: isoDaysAgo(21), targetSector: 'Accounts Payable', confidence: 0.83 },
  { id: 'CMP-03', name: 'ShadowLock Drill (synthetic)', actor: 'CRIME-SYNTH-03', status: 'CONTAINED', startDate: isoDaysAgo(34), targetSector: 'Core Storage', confidence: 0.89 },
  { id: 'CMP-04', name: 'Token Spray Pulse (synthetic)', actor: 'CLOUD-DRIFT-DEMO', status: 'ACTIVE', startDate: isoDaysAgo(16), targetSector: 'Remote Identity', confidence: 0.77 },
  { id: 'CMP-05', name: 'Edge Probe Sweep (synthetic)', actor: 'EDGE-PROBE-SIM', status: 'MONITORING', startDate: isoDaysAgo(45), targetSector: 'Perimeter Gateway', confidence: 0.64 },
];

export const SIMULATED_FEEDS = [
  { id: 'FEED-01', name: 'Synthetic MISP Core Feed', type: 'MISP', status: 'SIMULATED', lastSync: isoHoursAgo(0.4), recordCount: 1420, health: 'HEALTHY' },
  { id: 'FEED-02', name: 'Synthetic STIX/TAXII C2 Stream', type: 'STIX/TAXII', status: 'SIMULATED', lastSync: isoHoursAgo(0.8), recordCount: 890, health: 'HEALTHY' },
  { id: 'FEED-03', name: 'Synthetic Phish & URL Corpus', type: 'HTTP/JSON', status: 'SIMULATED', lastSync: isoHoursAgo(1.5), recordCount: 3110, health: 'HEALTHY' },
  { id: 'FEED-04', name: 'Synthetic Malware Hash Registry', type: 'HASH_FEED', status: 'SIMULATED', lastSync: isoHoursAgo(2.2), recordCount: 2045, health: 'DEGRADED' },
];

// ---------------------------------------------------------------------------
// Primary Scenario IOC + Supporting >= 60 IOCs scored by the REAL riskEngine
// ---------------------------------------------------------------------------
const PRIMARY_TECH_CONFS = ['T1566.001', 'T1059.001', 'T1547.001', 'T1003.001', 'T1071.001', 'T1041'].map(
  (tid) => {
    const tech = MITRE_TECHNIQUES.find((t) => t.id === tid);
    return {
      techniqueId: tid,
      confidence: computeMitreConfidence({
        matchedRuleWeights: tech.ruleWeights,
        allRuleWeights: tech.ruleWeights,
        contextVector: [0.9, 0.9, 0.9, 0.95],
        techniqueVector: tech.vector,
      }),
    };
  }
);

function buildPrimaryIoc() {
  const norm = normalizeIoc('185.234.72.19');
  const riskInputs = {
    iocType: 'ipv4',
    confidence: 0.92,
    deltaDays: 1.25,
    deltaHours: 2,
    feedRecords: [
      { weight: 1.0, confidence: 0.92, score: 0.95 },
      { weight: 0.9, confidence: 0.9, score: 0.92 },
    ],
    assetCriticalities: [1.8, 1.3, 1.5],
    affectedHosts: 3,
    assetNames: ['FINANCE-WKS-07', 'FINANCE-WKS-03', 'GW-EDGE-01'],
    ewmaSeries: [2, 3, 1, 4, 2, 3, 2, 5, 2, 3, 2, 4],
    currentEventCount: 14,
    priorMean: 2.5,
    priorVar: 1.2,
    totalHosts: 16,
    hostsWithEntity: 1,
    distinctTargets: 4,
    hasYaraMatch: true,
    hasMalwareFamily: true,
    hasActiveCampaign: true,
    hasSuspiciousTag: true,
    mitreConfidences: PRIMARY_TECH_CONFS.map((t) => t.confidence),
  };

  const risk = evaluateIocRisk(riskInputs);
  return {
    id: 'IOC-0001',
    value: '185.234.72.19',
    normalizedValue: norm.normalizedValue,
    type: norm.type,
    confidence: 0.92,
    riskScore: risk.riskScore,
    riskLevel: risk.riskLevel,
    riskBreakdown: risk.breakdown,
    riskContributors: risk.contributors,
    riskDiagnostics: risk.diagnostics,
    riskInputs,
    firstSeen: isoDaysAgo(4),
    lastSeen: isoHoursAgo(2),
    sightingCount: 14,
    threatCategory: 'C2 Infrastructure',
    tags: ['c2-beacon', 'glass-harbor-synthetic', 'outbound-https', 't1071.001'],
    isPrivate: false,
    parentIocIds: [],
    normalizationSteps: norm.steps,
    metadata: {
      asn: 'AS64512 (Synthetic)',
      country: 'XX (Synthetic)',
      ewmaZScore: 4.1,
      primaryScenario: true,
    },
  };
}

const SUPPORTING_SEEDS = [
  // Curated supporting IOCs across all types
  { val: 'c2-relay.glassharbor.example', cat: 'C2 Domain', tags: ['c2', 'apt-demo-07'], mal: true, camp: true, yara: true, conf: 0.91, dtDays: 1.2, dtHrs: 4, evCount: 9, hosts: ['AST-0001', 'AST-0003'], mitre: ['T1071.001', 'T1583.001'] },
  { val: 'hxxps://cdn-update.glassharbor[.]example/stage2.bin', cat: 'Payload Delivery URL', tags: ['staging', 'glass-harbor'], mal: true, camp: true, yara: true, conf: 0.89, dtDays: 1.5, dtHrs: 5, evCount: 6, hosts: ['AST-0001', 'AST-0002'], mitre: ['T1105', 'T1059.001'] },
  { val: 'e4d909c290d0fb1ca068ffaddf22cbd0', cat: 'Malware Dropper', tags: ['dropper', 'md5'], mal: true, camp: true, yara: true, conf: 0.88, dtDays: 2, dtHrs: 6, evCount: 4, hosts: ['AST-0001'], mitre: ['T1566.001'] },
  { val: '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08', cat: 'C2 Implant Binary', tags: ['glassbeacon', 'sha256'], mal: true, camp: true, yara: true, conf: 0.94, dtDays: 0.8, dtHrs: 3, evCount: 5, hosts: ['AST-0001', 'AST-0011'], mitre: ['T1547.001', 'T1027'] },
  { val: 'a94a8fe5ccb19ba61c4c0873d391e987982fbbd3', cat: 'Credential Dumper', tags: ['lsass', 'sha1'], mal: true, camp: false, yara: true, conf: 0.82, dtDays: 3, dtHrs: 12, evCount: 5, hosts: ['AST-0001', 'AST-0004'], mitre: ['T1003.001'] },
  { val: 'invoice-verify@pay-portal-demo.example', cat: 'Phishing Sender', tags: ['phishing', 'spearphish'], mal: false, camp: true, yara: false, conf: 0.85, dtDays: 2.5, dtHrs: 8, evCount: 7, hosts: ['AST-0009', 'AST-0002'], mitre: ['T1566.002'] },
  { val: 'hxxps://login-sso-verify[.]example/auth', cat: 'Credential Harvesting', tags: ['phishkit', 'sso-lure'], mal: true, camp: true, yara: false, conf: 0.86, dtDays: 2.1, dtHrs: 9, evCount: 11, hosts: ['AST-0009', 'AST-0015'], mitre: ['T1566.002', 'T1078'] },
  { val: '203.0.113.44', cat: 'Brute Force Source', tags: ['ssh-spray', 'auth-anomaly'], mal: false, camp: false, yara: false, conf: 0.78, dtDays: 1, dtHrs: 6, evCount: 18, hosts: ['AST-0010', 'AST-0008'], mitre: ['T1110', 'T1078'] },
  { val: '198.51.100.77', cat: 'Ransomware Relay', tags: ['vaultcrypt-sim', 'smb'], mal: true, camp: true, yara: true, conf: 0.93, dtDays: 4, dtHrs: 18, evCount: 12, hosts: ['AST-0005', 'AST-0013', 'AST-0004'], mitre: ['T1486', 'T1490', 'T1021.002'] },
  { val: '2001:db8:dead:beef::42', cat: 'IPv6 Exfiltration Relay', tags: ['ipv6', 'exfil-sim'], mal: true, camp: false, yara: false, conf: 0.74, dtDays: 5, dtHrs: 24, evCount: 5, hosts: ['AST-0003'], mitre: ['T1048'] },
];

function buildAllIocs() {
  const rand = mulberry32(20260823);
  const iocs = [buildPrimaryIoc()];

  const categories = [
    'C2 Infrastructure',
    'Phishing Infrastructure',
    'Malware Delivery',
    'Credential Stuffing',
    'Data Exfiltration',
    'Scanner / Reconnaissance',
  ];

  const generatedInputs = [...SUPPORTING_SEEDS];

  // Generate 54 more deterministic IOCs across ipv4, ipv6, domain, url, md5, sha1, sha256, email (total 65 >= 60)
  for (let i = 0; i < 54; i += 1) {
    const kindIdx = i % 8;
    const octetA = 192 + (i % 3) * 6;
    const hostPick = [MOCK_ASSETS[i % MOCK_ASSETS.length].id];
    if (i % 4 === 0) hostPick.push(MOCK_ASSETS[(i + 3) % MOCK_ASSETS.length].id);

    let val = '';
    if (kindIdx === 0) val = `198.51.100.${10 + i}`;
    else if (kindIdx === 1) val = `2001:db8:85a3::${(100 + i).toString(16)}`;
    else if (kindIdx === 2) val = `beacon-${i + 10}.synthetic-intel.example`;
    else if (kindIdx === 3) val = `hxxps://node-${i + 10}.synthetic-cdn[.]example/api/v1/sync`;
    else if (kindIdx === 4) val = `${(i + 10).toString(16).padStart(4, '0')}`.repeat(8);
    else if (kindIdx === 5) val = `${(i + 20).toString(16).padStart(4, '0')}`.repeat(10);
    else if (kindIdx === 6) val = `${(i + 30).toString(16).padStart(4, '0')}`.repeat(16);
    else val = `alerts-${i}@vendor-verify-demo.example`;

    const r = rand();
    const isHigh = r > 0.62;
    const isMed = r > 0.28 && r <= 0.62;

    generatedInputs.push({
      val,
      cat: categories[i % categories.length],
      tags: isHigh ? ['suspicious', 'correlated-sim'] : isMed ? ['watchlist', 'synthetic'] : ['low-noise', 'benign-probe'],
      mal: isHigh,
      camp: isHigh && i % 2 === 0,
      yara: isHigh && i % 3 === 0,
      conf: Number((0.45 + rand() * 0.5).toFixed(2)),
      dtDays: Number((0.5 + rand() * 45).toFixed(1)),
      dtHrs: Math.round(2 + rand() * 140),
      evCount: isHigh ? Math.round(4 + rand() * 10) : isMed ? Math.round(1 + rand() * 4) : 0,
      hosts: hostPick,
      mitre: isHigh ? ['T1071', 'T1059'] : isMed ? ['T1595'] : [],
    });
  }

  generatedInputs.forEach((seed, idx) => {
    const norm = normalizeIoc(seed.val);
    const assetObjs = seed.hosts.map((id) => MOCK_ASSETS.find((a) => a.id === id)).filter(Boolean);
    const maxScoreBase = seed.mal ? 0.88 : seed.tags.includes('watchlist') ? 0.55 : 0.22;
    const riskInputs = {
      iocType: norm.type || 'domain',
      confidence: seed.conf,
      deltaDays: seed.dtDays,
      deltaHours: seed.dtHrs,
      feedRecords: [
        { weight: 0.9, confidence: seed.conf, score: maxScoreBase },
        { weight: 0.7, confidence: Math.max(0.4, seed.conf - 0.1), score: Math.max(0.1, maxScoreBase - 0.08) },
      ],
      assetCriticalities: assetObjs.map((a) => a.criticality),
      affectedHosts: assetObjs.length,
      assetNames: assetObjs.map((a) => a.hostname),
      ewmaSeries: seed.evCount > 0 ? [1, 1, 2, 1, 1, 2, 1, 1, 1, 2] : [],
      currentEventCount: seed.evCount,
      priorMean: 1.5,
      priorVar: 1.0,
      totalHosts: MOCK_ASSETS.length,
      hostsWithEntity: Math.max(1, assetObjs.length),
      distinctTargets: seed.evCount > 0 ? Math.min(6, Math.ceil(seed.evCount / 3)) : 0,
      hasYaraMatch: seed.yara,
      hasMalwareFamily: seed.mal,
      hasActiveCampaign: seed.camp,
      hasSuspiciousTag: seed.tags.length > 0,
      mitreConfidences: seed.mitre.map((tid) => {
        const t = MITRE_TECHNIQUES.find((x) => x.id === tid);
        return t
          ? computeMitreConfidence({
              matchedRuleWeights: t.ruleWeights,
              allRuleWeights: t.ruleWeights,
              contextVector: [0.6, 0.5, 0.5, 0.5],
              techniqueVector: t.vector,
            })
          : 0.5;
      }),
    };

    const risk = evaluateIocRisk(riskInputs);
    iocs.push({
      id: createSeqId('IOC', idx + 2),
      value: seed.val,
      normalizedValue: norm.normalizedValue,
      type: norm.type || 'domain',
      confidence: seed.conf,
      riskScore: risk.riskScore,
      riskLevel: risk.riskLevel,
      riskBreakdown: risk.breakdown,
      riskContributors: risk.contributors,
      riskDiagnostics: risk.diagnostics,
      riskInputs,
      firstSeen: isoDaysAgo(seed.dtDays + 6),
      lastSeen: isoHoursAgo(seed.dtHrs),
      sightingCount: Math.max(1, seed.evCount || 1),
      threatCategory: seed.cat,
      tags: seed.tags,
      isPrivate: norm.isPrivate,
      parentIocIds: idx === 1 ? ['IOC-0001'] : [],
      normalizationSteps: norm.steps,
      metadata: {
        asn: `AS645${13 + (idx % 40)} (Synthetic)`,
        country: ['US', 'DE', 'NL', 'SG', 'XX'][idx % 5] + ' (Synthetic)',
        primaryScenario: idx < 4,
      },
    });
  });

  return iocs;
}

export const SEEDED_IOCS = buildAllIocs();

// ---------------------------------------------------------------------------
// Threat Intelligence Enrichment Records
// ---------------------------------------------------------------------------
export const SEEDED_THREAT_INTEL = SEEDED_IOCS.slice(0, 28).map((ioc, idx) => {
  const actor = SYNTHETIC_ACTORS[idx % SYNTHETIC_ACTORS.length];
  const malware = SYNTHETIC_MALWARE[idx % SYNTHETIC_MALWARE.length];
  const campaign = SYNTHETIC_CAMPAIGNS[idx % SYNTHETIC_CAMPAIGNS.length];
  return {
    id: createSeqId('TI', idx + 1),
    iocId: ioc.id,
    provider: idx === 0 ? 'DEMO / SYNTHETIC INTELLIGENCE (MISP Sim)' : SIMULATED_FEEDS[idx % SIMULATED_FEEDS.length].name,
    threatType: ioc.threatCategory,
    malwareFamily: idx === 0 ? 'GlassBeacon (synthetic)' : malware.name,
    threatActor: idx === 0 ? 'APT-DEMO-07' : actor.name,
    campaign: idx === 0 ? 'Operation Glass Harbor (synthetic)' : campaign.name,
    confidence: ioc.confidence,
    reputationScore: Math.round((ioc.riskBreakdown.rep / 30) * 100),
    country: ioc.metadata.country,
    asn: ioc.metadata.asn,
    organization: idx === 0 ? 'Synthetic Bulletproof Transit Ltd.' : `Synthetic Hosting ASN-${idx + 10}`,
    tlp: idx < 5 ? 'TLP:AMBER' : 'TLP:GREEN',
    isSynthetic: true,
    rawData: {
      disclaimer: 'DEMO / SYNTHETIC INTELLIGENCE — Not queried from live external APIs',
      firstSeen: ioc.firstSeen,
      lastSeen: ioc.lastSeen,
      sightings: ioc.sightingCount,
    },
  };
});

// ---------------------------------------------------------------------------
// Events (including 14 outbound beacon events for primary scenario 185.234.72.19)
// ---------------------------------------------------------------------------
function buildEvents() {
  const events = [];
  // 14 primary outbound beacons from FINANCE-WKS-07 (AST-0001) & analyst01 (USR-0002) -> 185.234.72.19 (IOC-0001)
  for (let i = 0; i < 14; i += 1) {
    events.push({
      id: createSeqId('EVT', i + 1),
      eventType: i === 0 ? 'TLS_C2_HANDSHAKE' : 'OUTBOUND_C2_BEACON',
      timestamp: isoHoursAgo(5 - i * 0.22),
      severity: i >= 10 ? 'CRITICAL' : 'HIGH',
      source: 'Endpoint EDR & NetFlow (Synthetic)',
      message: `Outbound HTTPS beacon #${i + 1} from FINANCE-WKS-07 (analyst01) to 185.234.72.19:443 (64s jitter interval)`,
      iocId: 'IOC-0001',
      assetId: 'AST-0001',
      userId: 'USR-0002',
      plane: i % 2 === 0 ? 'NetworkFlow' : 'EndpointProcess',
      signalProb: i >= 10 ? 0.82 : 0.68,
      metadata: {
        dstPort: 443,
        bytesOut: 4280 + i * 190,
        process: 'powershell.exe',
        ewmaZScore: 4.1,
      },
    });
  }

  // Supporting events for other IOCs & incidents
  const planes = ['ThreatIntel', 'EndpointProcess', 'NetworkFlow', 'MITRE Chain', 'AIVerdict'];
  for (let i = 0; i < 36; i += 1) {
    const ioc = SEEDED_IOCS[(i % 18) + 1];
    const asset = MOCK_ASSETS[(i * 3) % MOCK_ASSETS.length];
    const user = MOCK_USERS[(i * 2) % MOCK_USERS.length];
    events.push({
      id: createSeqId('EVT', 15 + i),
      eventType: ['DNS_QUERY_MATCH', 'PHISH_URL_CLICK', 'PROCESS_EXECUTION', 'AUTH_FAILURE_BURST', 'SMB_LATERAL_PROBE', 'HASH_EXECUTION_MATCH'][i % 6],
      timestamp: isoHoursAgo(6 + i * 3),
      severity: ioc.riskLevel,
      source: 'SIEM Correlation Bus (Synthetic)',
      message: `Observed ${ioc.type.toUpperCase()} indicator ${ioc.normalizedValue} on ${asset.hostname} (${user.username})`,
      iocId: ioc.id,
      assetId: asset.id,
      userId: user.id,
      plane: planes[i % planes.length],
      signalProb: Number(Math.min(0.84, Math.max(0.25, ioc.riskScore / 110)).toFixed(2)),
      metadata: {
        process: i % 2 === 0 ? 'svchost.exe' : 'chrome.exe',
        synthetic: true,
      },
    });
  }

  return events;
}

export const SEEDED_EVENTS = buildEvents();

// ---------------------------------------------------------------------------
// Evidence Items (>= 6 items, incl. network_capture.pcap for INC-2026-0042)
// ---------------------------------------------------------------------------
export const SEEDED_EVIDENCE = [
  {
    id: 'EVD-0001',
    evidenceId: 'EVD-2026-0042-01',
    incidentId: 'INC-2026-0042',
    filename: 'network_capture.pcap',
    evidenceType: 'PCAP_CAPTURE',
    source: 'GW-EDGE-01 SPAN Port',
    sha256: '4f8b9c21d4e7a03582c1f904b6d8e12a7c3f5904e18b2d6f3a90c14e7b52d810',
    size: 14829440,
    uploadedBy: 'USR-0005',
    collectedAt: isoHoursAgo(3.5),
    integrityStatus: 'VERIFIED',
    custodyChain: [
      { step: 'Registration', actor: 'stakahashi', timestamp: isoHoursAgo(3.6), status: 'COMPLETE', notes: 'Registered capture from GW-EDGE-01 sensor' },
      { step: 'Collection', actor: 'stakahashi', timestamp: isoHoursAgo(3.5), status: 'COMPLETE', notes: 'Captured 14 beacon flows to 185.234.72.19' },
      { step: 'Acquisition', actor: 'stakahashi', timestamp: isoHoursAgo(3.3), status: 'COMPLETE', notes: 'Transferred to immutable forensic staging bucket' },
      { step: 'Analysis', actor: 'analyst01', timestamp: isoHoursAgo(2.9), status: 'COMPLETE', notes: 'Simulated PCAP & YARA inspection completed' },
      { step: 'Verification', actor: 'stakahashi', timestamp: isoHoursAgo(2.4), status: 'COMPLETE', notes: 'SHA-256 baseline verified (synthetic)' },
      { step: 'Preservation', actor: 'admin', timestamp: isoHoursAgo(2.1), status: 'COMPLETE', notes: 'Locked under INC-2026-0042 custody seal' },
    ],
  },
  {
    id: 'EVD-0002',
    evidenceId: 'EVD-2026-0042-02',
    incidentId: 'INC-2026-0042',
    filename: 'finance_wks_07_sysmon.evtx.json',
    evidenceType: 'ENDPOINT_LOG',
    source: 'FINANCE-WKS-07 EDR Agent',
    sha256: '7c91a34b8e2f6019d5a4c78e0b219f63a84d10e5c7b2f938a014d6e8f2c3b719',
    size: 3842100,
    uploadedBy: 'USR-0002',
    collectedAt: isoHoursAgo(3.0),
    integrityStatus: 'VERIFIED',
    custodyChain: [
      { step: 'Registration', actor: 'analyst01', timestamp: isoHoursAgo(3.1), status: 'COMPLETE', notes: 'Exported Sysmon ProcessCreate + NetworkConnect events' },
      { step: 'Collection', actor: 'analyst01', timestamp: isoHoursAgo(3.0), status: 'COMPLETE', notes: 'Captured powershell.exe parent-child tree' },
      { step: 'Acquisition', actor: 'stakahashi', timestamp: isoHoursAgo(2.8), status: 'COMPLETE', notes: 'Stored read-only JSON artifact' },
      { step: 'Analysis', actor: 'stakahashi', timestamp: isoHoursAgo(2.5), status: 'COMPLETE', notes: 'Mapped T1059.001 & T1547.001' },
      { step: 'Verification', actor: 'stakahashi', timestamp: isoHoursAgo(2.2), status: 'COMPLETE', notes: 'SHA-256 baseline verified (synthetic)' },
      { step: 'Preservation', actor: 'stakahashi', timestamp: isoHoursAgo(2.0), status: 'PENDING', notes: 'Awaiting final incident closure seal' },
    ],
  },
  {
    id: 'EVD-0003',
    evidenceId: 'EVD-2026-0041-01',
    incidentId: 'INC-2026-0041',
    filename: 'phish_email_headers.eml',
    evidenceType: 'EMAIL_ARTIFACT',
    source: 'MAIL-RELAY-01 Quarantine',
    sha256: 'a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef0',
    size: 84210,
    uploadedBy: 'USR-0006',
    collectedAt: isoDaysAgo(1.2),
    integrityStatus: 'VERIFIED',
    custodyChain: [
      { step: 'Registration', actor: 'loconnor', timestamp: isoDaysAgo(1.3), status: 'COMPLETE', notes: 'Quarantined inbound invoice lure' },
      { step: 'Collection', actor: 'loconnor', timestamp: isoDaysAgo(1.2), status: 'COMPLETE', notes: 'Extracted SPF/DKIM headers and URL' },
      { step: 'Acquisition', actor: 'loconnor', timestamp: isoDaysAgo(1.1), status: 'COMPLETE', notes: 'Archived raw MIME artifact' },
      { step: 'Analysis', actor: 'dbrooks', timestamp: isoDaysAgo(1.0), status: 'COMPLETE', notes: 'Confirmed T1566.002 indicator match' },
      { step: 'Verification', actor: 'stakahashi', timestamp: isoDaysAgo(0.9), status: 'COMPLETE', notes: 'Hash verified' },
      { step: 'Preservation', actor: 'stakahashi', timestamp: isoDaysAgo(0.8), status: 'COMPLETE', notes: 'Sealed in evidence vault' },
    ],
  },
  {
    id: 'EVD-0004',
    evidenceId: 'EVD-2026-0040-01',
    incidentId: 'INC-2026-0040',
    filename: 'vaultcrypt_sample_meta.json',
    evidenceType: 'FILE_METADATA',
    source: 'LAB-SANDBOX-09 Static Inspector',
    sha256: 'b9e41d7f2a08c635e19d4f7a2c8b0516e3d97a4f2c8b1e06d5a9f3c7b2e84019',
    size: 512400,
    uploadedBy: 'USR-0005',
    collectedAt: isoDaysAgo(3),
    integrityStatus: 'VERIFIED',
    custodyChain: [
      { step: 'Registration', actor: 'stakahashi', timestamp: isoDaysAgo(3.1), status: 'COMPLETE', notes: 'Static PE header metadata extracted safely' },
      { step: 'Collection', actor: 'stakahashi', timestamp: isoDaysAgo(3.0), status: 'COMPLETE', notes: 'No execution performed' },
      { step: 'Acquisition', actor: 'stakahashi', timestamp: isoDaysAgo(2.9), status: 'COMPLETE', notes: 'Stored static report' },
      { step: 'Analysis', actor: 'dbrooks', timestamp: isoDaysAgo(2.7), status: 'COMPLETE', notes: 'Simulated YARA rule match confirmed' },
      { step: 'Verification', actor: 'stakahashi', timestamp: isoDaysAgo(2.5), status: 'COMPLETE', notes: 'Hash verified' },
      { step: 'Preservation', actor: 'admin', timestamp: isoDaysAgo(2.4), status: 'COMPLETE', notes: 'Preserved' },
    ],
  },
  {
    id: 'EVD-0005',
    evidenceId: 'EVD-2026-0039-01',
    incidentId: 'INC-2026-0039',
    filename: 'vpn_auth_failures.log',
    evidenceType: 'AUTH_LOG',
    source: 'VPN-CONC-01 Syslog',
    sha256: 'c7204f9a18e3b5d62049f81c3a7e5d20984f1b6e3d7a2c590184e6b2d7a3c518',
    size: 1940220,
    uploadedBy: 'USR-0004',
    collectedAt: isoDaysAgo(4),
    integrityStatus: 'VERIFIED',
    custodyChain: [
      { step: 'Registration', actor: 'dbrooks', timestamp: isoDaysAgo(4.1), status: 'COMPLETE', notes: 'Exported RADIUS failure log' },
      { step: 'Collection', actor: 'dbrooks', timestamp: isoDaysAgo(4.0), status: 'COMPLETE', notes: 'Isolated 203.0.113.44 spray burst' },
      { step: 'Acquisition', actor: 'stakahashi', timestamp: isoDaysAgo(3.9), status: 'COMPLETE', notes: 'Uploaded' },
      { step: 'Analysis', actor: 'dbrooks', timestamp: isoDaysAgo(3.8), status: 'COMPLETE', notes: 'Correlated T1110 brute force' },
      { step: 'Verification', actor: 'stakahashi', timestamp: isoDaysAgo(3.7), status: 'COMPLETE', notes: 'Verified' },
      { step: 'Preservation', actor: 'admin', timestamp: isoDaysAgo(3.6), status: 'COMPLETE', notes: 'Preserved' },
    ],
  },
  {
    id: 'EVD-0006',
    evidenceId: 'EVD-2026-0038-01',
    incidentId: 'INC-2026-0038',
    filename: 'browser_history_dump.sqlite.json',
    evidenceType: 'BROWSER_ARTIFACT',
    source: 'FINANCE-WKS-03',
    sha256: 'd83920a4c7e1f5b69028d4c7a1e5f930284d6c1e9a7b3f502918d4c6e7a2b501',
    size: 620400,
    uploadedBy: 'USR-0005',
    collectedAt: isoDaysAgo(6),
    integrityStatus: 'VERIFIED',
    custodyChain: [
      { step: 'Registration', actor: 'stakahashi', timestamp: isoDaysAgo(6.2), status: 'COMPLETE', notes: 'Browser artifact snapshot' },
      { step: 'Collection', actor: 'stakahashi', timestamp: isoDaysAgo(6.0), status: 'COMPLETE', notes: 'Parsed download URLs safely' },
      { step: 'Acquisition', actor: 'stakahashi', timestamp: isoDaysAgo(5.9), status: 'COMPLETE', notes: 'Uploaded' },
      { step: 'Analysis', actor: 'analyst01', timestamp: isoDaysAgo(5.7), status: 'COMPLETE', notes: 'Matched phishing staging URL' },
      { step: 'Verification', actor: 'stakahashi', timestamp: isoDaysAgo(5.5), status: 'COMPLETE', notes: 'Verified' },
      { step: 'Preservation', actor: 'admin', timestamp: isoDaysAgo(5.4), status: 'COMPLETE', notes: 'Preserved' },
    ],
  },
  {
    id: 'EVD-0007',
    evidenceId: 'EVD-2026-0037-01',
    incidentId: 'INC-2026-0037',
    filename: 'linux_auditd_cron.log',
    evidenceType: 'LINUX_LOG',
    source: 'ENG-BUILD-04',
    sha256: 'e91042f8b7c6d5a31928374650abcdef1928374650abcdef1928374650abcdef',
    size: 412800,
    uploadedBy: 'USR-0008',
    collectedAt: isoDaysAgo(8),
    integrityStatus: 'INTEGRITY CHECK FAILED',
    custodyChain: [
      { step: 'Registration', actor: 'nlindqvist', timestamp: isoDaysAgo(8.2), status: 'COMPLETE', notes: 'Collected auditd cron modification log' },
      { step: 'Collection', actor: 'nlindqvist', timestamp: isoDaysAgo(8.0), status: 'COMPLETE', notes: 'Archived' },
      { step: 'Acquisition', actor: 'stakahashi', timestamp: isoDaysAgo(7.9), status: 'COMPLETE', notes: 'Uploaded' },
      { step: 'Analysis', actor: 'stakahashi', timestamp: isoDaysAgo(7.7), status: 'COMPLETE', notes: 'Observed size mismatch after test tampering' },
      { step: 'Verification', actor: 'stakahashi', timestamp: isoDaysAgo(7.5), status: 'FAILED', notes: 'Simulated integrity check mismatch flagged' },
      { step: 'Preservation', actor: 'admin', timestamp: isoDaysAgo(7.4), status: 'PENDING', notes: 'Quarantined for audit review' },
    ],
  },
];

// ---------------------------------------------------------------------------
// Incidents (>= 12 incidents spanning all 7 lifecycle states and all severities)
// ---------------------------------------------------------------------------
function buildIncidents() {
  const primaryIoc = SEEDED_IOCS[0];
  const primarySignals = [
    { plane: 'ThreatIntel', prob: 0.85 },
    { plane: 'EndpointProcess', prob: 0.72 },
    { plane: 'NetworkFlow', prob: 0.82 },
    { plane: 'MITRE Chain', prob: 0.78 },
    { plane: 'AIVerdict', prob: 0.75 },
  ];

  const primaryIncident = {
    id: 'INC-2026-0042',
    incidentId: 'INC-2026-0042',
    title: 'Suspected Operation Glass Harbor C2 Beaconing on FINANCE-WKS-07',
    description:
      'Automated correlation detected 14 periodic HTTPS beacons (EWMA z=4.1) from FINANCE-WKS-07 (user analyst01) to high-risk external IP 185.234.72.19, preceded by macro-staged PowerShell execution and registry persistence.',
    severity: 'CRITICAL',
    status: 'INVESTIGATING',
    priority: 1,
    assignedTo: 'USR-0002',
    createdAt: isoHoursAgo(4.5),
    updatedAt: isoHoursAgo(1.2),
    riskScore: primaryIoc.riskScore,
    iocIds: ['IOC-0001', 'IOC-0002', 'IOC-0003', 'IOC-0005'],
    assetIds: ['AST-0001', 'AST-0002', 'AST-0003'],
    userIds: ['USR-0002'],
    eventIds: SEEDED_EVENTS.slice(0, 14).map((e) => e.id),
    techniqueIds: ['T1566.001', 'T1059.001', 'T1547.001', 'T1003.001', 'T1071.001', 'T1041'],
    evidenceIds: ['EVD-0001', 'EVD-0002'],
    signals: primarySignals,
    responseActions: [
      {
        id: 'ACT-0001',
        incidentId: 'INC-2026-0042',
        type: 'HOST_ISOLATION',
        status: 'RECOMMENDED',
        description: 'Host isolation recommended for FINANCE-WKS-07 (SIMULATED)',
        createdAt: isoHoursAgo(3.8),
      },
      {
        id: 'ACT-0002',
        incidentId: 'INC-2026-0042',
        type: 'IOC_EGRESS_BLOCK',
        status: 'SIMULATED',
        description: 'Simulated perimeter block for 185.234.72.19 on GW-EDGE-01 (SIMULATED)',
        createdAt: isoHoursAgo(3.2),
      },
      {
        id: 'ACT-0003',
        incidentId: 'INC-2026-0042',
        type: 'CREDENTIAL_ROTATION',
        status: 'RECOMMENDED',
        description: 'Credential reset recommended for analyst01 following LSASS access alert (SIMULATED)',
        createdAt: isoHoursAgo(2.5),
      },
    ],
    notes: [
      {
        id: 'NOTE-0001',
        authorId: 'USR-0002',
        authorName: 'analyst01 (Marcus Cole)',
        text: 'Confirmed 14 outbound TLS beacons on 64s jitter interval to 185.234.72.19. Network capture preserved as EVD-2026-0042-01.',
        createdAt: isoHoursAgo(2.0),
      },
    ],
    timeline: [
      { id: 'TL-01', timestamp: isoHoursAgo(5.0), actor: 'analyst01', action: 'Initial Access Document Opened', detail: 'Spearphishing attachment launched on FINANCE-WKS-07', eventId: 'EVT-0001', iocId: 'IOC-0001', assetId: 'AST-0001', techniqueId: 'T1566.001' },
      { id: 'TL-02', timestamp: isoHoursAgo(4.7), actor: 'analyst01', action: 'PowerShell Staging Executed', detail: 'Encoded PowerShell downloaded stage-2 binary from cdn-update.glassharbor.example', eventId: 'EVT-0002', iocId: 'IOC-0003', assetId: 'AST-0001', techniqueId: 'T1059.001' },
      { id: 'TL-03', timestamp: isoHoursAgo(4.4), actor: 'SYSTEM', action: 'Registry Run Key Persistence', detail: 'Sysmon Event 13 captured persistence entry on FINANCE-WKS-07', eventId: 'EVT-0004', iocId: 'IOC-0005', assetId: 'AST-0001', techniqueId: 'T1547.001' },
      { id: 'TL-04', timestamp: isoHoursAgo(4.1), actor: 'SYSTEM', action: 'LSASS Memory Access Attempt', detail: 'Suspicious read handle opened against lsass.exe', eventId: 'EVT-0007', iocId: 'IOC-0005', assetId: 'AST-0001', techniqueId: 'T1003.001' },
      { id: 'TL-05', timestamp: isoHoursAgo(3.7), actor: 'SYSTEM', action: 'C2 Beaconing Burst Detected', detail: '14 outbound HTTPS beacons to 185.234.72.19 crossed EWMA z=4.1', eventId: 'EVT-0011', iocId: 'IOC-0001', assetId: 'AST-0001', techniqueId: 'T1071.001' },
      { id: 'TL-06', timestamp: isoHoursAgo(2.8), actor: 'SYSTEM', action: 'Staged Exfiltration Over C2', detail: 'Encrypted archive transmitted over active HTTPS channel', eventId: 'EVT-0014', iocId: 'IOC-0001', assetId: 'AST-0003', techniqueId: 'T1041' },
      { id: 'TL-07', timestamp: isoHoursAgo(2.4), actor: 'stakahashi', action: 'Evidence Preserved & Verified', detail: 'network_capture.pcap SHA-256 verified under chain of custody', iocId: 'IOC-0001', assetId: 'AST-0003' },
    ],
    playbookSteps: [
      { id: 'PB-01', stage: 'TRIAGED', label: 'Validate C2 indicator 185.234.72.19 and assign lead analyst (SIMULATED)', completed: true },
      { id: 'PB-02', stage: 'INVESTIGATING', label: 'Acquire network_capture.pcap and endpoint Sysmon timeline (SIMULATED)', completed: true },
      { id: 'PB-03', stage: 'CONTAINED', label: 'Simulate host isolation on FINANCE-WKS-07 & egress block on GW-EDGE-01', completed: false },
      { id: 'PB-04', stage: 'ERADICATED', label: 'Remediate Run key persistence and purge staged binary hashes', completed: false },
      { id: 'PB-05', stage: 'RECOVERED', label: 'Verify clean baseline and rotate analyst01 credentials', completed: false },
    ],
  };

  const templates = [
    { id: 'INC-2026-0041', title: 'Spearphishing Invoice Link Targeting Accounts Payable', status: 'CONTAINED', severity: 'HIGH', priority: 2, iocIds: ['IOC-0007', 'IOC-0008'], assetIds: ['AST-0009', 'AST-0002'], userIds: ['USR-0009'], techs: ['T1566.002', 'T1078'], evd: ['EVD-0003'], days: 1.2 },
    { id: 'INC-2026-0040', title: 'Simulated VaultCrypt Ransomware Staging on ERP-DB-PROD-01', status: 'TRIAGED', severity: 'CRITICAL', priority: 1, iocIds: ['IOC-0010', 'IOC-0005'], assetIds: ['AST-0005', 'AST-0013'], userIds: ['USR-0001'], techs: ['T1021.002', 'T1486', 'T1490'], evd: ['EVD-0004'], days: 3.0 },
    { id: 'INC-2026-0039', title: 'Credential Spraying Burst Against VPN Concentrator', status: 'ERADICATED', severity: 'HIGH', priority: 2, iocIds: ['IOC-0009'], assetIds: ['AST-0010', 'AST-0008'], userIds: ['USR-0004'], techs: ['T1110', 'T1078'], evd: ['EVD-0005'], days: 4.0 },
    { id: 'INC-2026-0038', title: 'Suspicious Browser Payload Download on Finance Workstation', status: 'RECOVERED', severity: 'MEDIUM', priority: 3, iocIds: ['IOC-0003', 'IOC-0004'], assetIds: ['AST-0002'], userIds: ['USR-0009'], techs: ['T1204', 'T1105'], evd: ['EVD-0006'], days: 6.0 },
    { id: 'INC-2026-0037', title: 'Unauthorized Cron Persistence on Engineering Build Host', status: 'INVESTIGATING', severity: 'HIGH', priority: 2, iocIds: ['IOC-0011'], assetIds: ['AST-0008'], userIds: ['USR-0008'], techs: ['T1059.004', 'T1053'], evd: ['EVD-0007'], days: 8.0 },
    { id: 'INC-2026-0036', title: 'Unapproved DNS TXT Exfiltration Probe from Lab Segment', status: 'CLOSED', severity: 'MEDIUM', priority: 3, iocIds: ['IOC-0011', 'IOC-0012'], assetIds: ['AST-0011'], userIds: ['USR-0005'], techs: ['T1048'], evd: [], days: 11.0 },
    { id: 'INC-2026-0035', title: 'Automated Vulnerability Sweep on Perimeter Edge', status: 'CLOSED', severity: 'LOW', priority: 4, iocIds: ['IOC-0013', 'IOC-0014'], assetIds: ['AST-0003'], userIds: ['USR-0008'], techs: ['T1595.002'], evd: [], days: 14.0 },
    { id: 'INC-2026-0034', title: 'Anomalous Off-Hours Login Attempt on HR Portal', status: 'NEW', severity: 'MEDIUM', priority: 3, iocIds: ['IOC-0009', 'IOC-0015'], assetIds: ['AST-0006'], userIds: ['USR-0006'], techs: ['T1078'], evd: [], days: 1.5 },
    { id: 'INC-2026-0033', title: 'Malicious Archive Attachment Quarantined at Mail Relay', status: 'CLOSED', severity: 'HIGH', priority: 2, iocIds: ['IOC-0004', 'IOC-0007'], assetIds: ['AST-0009'], userIds: ['USR-0006'], techs: ['T1566.001'], evd: [], days: 19.0 },
    { id: 'INC-2026-0032', title: 'PowerShell Discovery Script Execution on Legal Endpoint', status: 'RECOVERED', severity: 'MEDIUM', priority: 3, iocIds: ['IOC-0016'], assetIds: ['AST-0012'], userIds: ['USR-0007'], techs: ['T1059.001', 'T1082'], evd: [], days: 22.0 },
    { id: 'INC-2026-0031', title: 'Port Scan Enumeration Detected by SIEM Sensor', status: 'NEW', severity: 'LOW', priority: 4, iocIds: ['IOC-0017'], assetIds: ['AST-0014'], userIds: ['USR-0004'], techs: ['T1046'], evd: [], days: 2.8 },
    { id: 'INC-2026-0030', title: 'Suspicious OAuth Consent Request on Sales Workstation', status: 'TRIAGED', severity: 'HIGH', priority: 2, iocIds: ['IOC-0008', 'IOC-0018'], assetIds: ['AST-0015'], userIds: ['USR-0003'], techs: ['T1566.002'], evd: [], days: 5.2 },
    { id: 'INC-2026-0029', title: 'Legacy Dev Server Misconfiguration Exploit Attempt', status: 'CONTAINED', severity: 'LOW', priority: 4, iocIds: ['IOC-0019'], assetIds: ['AST-0016'], userIds: ['USR-0004'], techs: ['T1190'], evd: [], days: 27.0 },
  ];

  const others = templates.map((tpl, idx) => {
    const linkedIoc = SEEDED_IOCS.find((x) => x.id === tpl.iocIds[0]) || SEEDED_IOCS[1];
    const matchingEvents = SEEDED_EVENTS.filter((e) => tpl.iocIds.includes(e.iocId)).map((e) => e.id);
    const assignedUser = MOCK_USERS.find((u) => u.id === tpl.userIds[0]) || MOCK_USERS[1];
    return {
      id: tpl.id,
      incidentId: tpl.id,
      title: tpl.title,
      description: `Synthetic correlated security incident linking ${tpl.iocIds.length} indicator(s) to ${tpl.assetIds.length} asset(s) across ${tpl.techs.length} MITRE ATT&CK technique(s).`,
      severity: tpl.severity,
      status: tpl.status,
      priority: tpl.priority,
      assignedTo: tpl.status === 'NEW' ? null : assignedUser.id,
      createdAt: isoDaysAgo(tpl.days),
      updatedAt: isoDaysAgo(Math.max(0.1, tpl.days - 0.5)),
      riskScore: linkedIoc.riskScore,
      iocIds: tpl.iocIds,
      assetIds: tpl.assetIds,
      userIds: tpl.userIds,
      eventIds: matchingEvents,
      techniqueIds: tpl.techs,
      evidenceIds: tpl.evd,
      signals: [
        { plane: 'ThreatIntel', prob: Math.min(0.85, linkedIoc.riskScore / 120) },
        { plane: 'NetworkFlow', prob: tpl.severity === 'CRITICAL' ? 0.78 : 0.45 },
      ],
      responseActions: [
        {
          id: `ACT-${idx + 10}`,
          incidentId: tpl.id,
          type: 'TRIAGE_REVIEW',
          status: tpl.status === 'CONTAINED' || tpl.status === 'CLOSED' ? 'SIMULATED' : 'RECOMMENDED',
          description: `Simulated containment playbook queued for ${tpl.id} (SIMULATED)`,
          createdAt: isoDaysAgo(tpl.days - 0.1),
        },
      ],
      notes: [
        {
          id: `NOTE-${idx + 10}`,
          authorId: assignedUser.id,
          authorName: assignedUser.name,
          text: `Initial synthetic triage note recorded for ${tpl.id}.`,
          createdAt: isoDaysAgo(tpl.days - 0.2),
        },
      ],
      timeline: [
        {
          id: `TL-${idx + 20}`,
          timestamp: isoDaysAgo(tpl.days),
          actor: 'SYSTEM',
          action: `Incident ${tpl.id} Created`,
          detail: `Triggered by ${linkedIoc.normalizedValue} (${linkedIoc.riskLevel})`,
          iocId: linkedIoc.id,
          assetId: tpl.assetIds[0],
          techniqueId: tpl.techs[0],
        },
      ],
      playbookSteps: [
        { id: `PB-${idx}-1`, stage: 'TRIAGED', label: 'Validate alert context and assign owner (SIMULATED)', completed: INCIDENT_LIFECYCLE.indexOf(tpl.status) >= 1 },
        { id: `PB-${idx}-2`, stage: 'CONTAINED', label: 'Apply simulated network/host containment', completed: INCIDENT_LIFECYCLE.indexOf(tpl.status) >= 3 },
      ],
    };
  });

  return [primaryIncident, ...others];
}

export const SEEDED_INCIDENTS = buildIncidents();

// ---------------------------------------------------------------------------
// 90-Day Deterministic Time-Series for Dashboard & Analytics (§6.1)
// ---------------------------------------------------------------------------
function buildAnalyticsSeries() {
  const rand = mulberry32(902026);
  const days = [];
  const baseDate = new Date(SCENARIO_NOW);
  for (let d = 89; d >= 0; d -= 1) {
    const dt = new Date(baseDate.getTime() - d * 86400 * 1000);
    const label = dt.toISOString().slice(0, 10);
    const critical = d === 0 ? 4 : Math.round(1 + rand() * 4);
    const high = Math.round(3 + rand() * 8);
    const medium = Math.round(6 + rand() * 14);
    const low = Math.round(10 + rand() * 22);
    const incidentsOpened = d === 0 ? 2 : Math.round(rand() * 3);
    const incidentsClosed = Math.round(rand() * 2.6);
    const avgRisk = Math.round(42 + rand() * 34);
    const mttdMinutes = Math.round(8 + rand() * 24);
    const mttrHours = Number((1.4 + rand() * 4.8).toFixed(1));
    days.push({
      date: label,
      critical,
      high,
      medium,
      low,
      totalEvents: critical + high + medium + low,
      incidentsOpened,
      incidentsClosed,
      avgRisk,
      mttdMinutes,
      mttrHours,
    });
  }
  return days;
}

export const SEEDED_DAILY_SERIES = buildAnalyticsSeries();

export const SEEDED_REPORTS = [
  {
    id: 'RPT-2026-0042',
    type: 'Incident',
    title: 'Incident & Forensic Dossier — INC-2026-0042',
    subjectId: 'INC-2026-0042',
    generatedBy: 'USR-0002',
    generatedAt: isoHoursAgo(1.0),
    status: 'READY',
    isSynthetic: true,
  },
  {
    id: 'RPT-2026-0041',
    type: 'Forensic',
    title: 'PCAP & Endpoint Evidence Report — EVD-2026-0042-01',
    subjectId: 'INC-2026-0042',
    generatedBy: 'USR-0005',
    generatedAt: isoHoursAgo(2.0),
    status: 'READY',
    isSynthetic: true,
  },
  {
    id: 'RPT-2026-0040',
    type: 'Threat Intelligence',
    title: 'Campaign Brief — Operation Glass Harbor (synthetic)',
    subjectId: 'INC-2026-0042',
    generatedBy: 'USR-0004',
    generatedAt: isoDaysAgo(1.0),
    status: 'READY',
    isSynthetic: true,
  },
  {
    id: 'RPT-2026-0039',
    type: 'Investigation',
    title: 'Root Cause Investigation — INC-2026-0041 Phishing Lure',
    subjectId: 'INC-2026-0041',
    generatedBy: 'USR-0006',
    generatedAt: isoDaysAgo(1.1),
    status: 'READY',
    isSynthetic: true,
  },
];

export const SEEDED_AUDIT_LOGS = [
  { id: 'AUD-0001', actorId: 'USR-0002', actorName: 'analyst01', action: 'INCIDENT_TRIAGED', targetId: 'INC-2026-0042', timestamp: isoHoursAgo(4.0), detail: 'Auto-triaged due to risk score 87 (CRITICAL)' },
  { id: 'AUD-0002', actorId: 'USR-0005', actorName: 'stakahashi', action: 'EVIDENCE_HASH_VERIFIED', targetId: 'EVD-2026-0042-01', timestamp: isoHoursAgo(2.4), detail: 'Verified network_capture.pcap SHA-256 (simulated)' },
  { id: 'AUD-0003', actorId: 'USR-0001', actorName: 'admin', action: 'POLICY_SIMULATION_QUEUED', targetId: 'INC-2026-0042', timestamp: isoHoursAgo(2.1), detail: 'Simulated egress block for 185.234.72.19' },
  { id: 'AUD-0004', actorId: 'USR-0004', actorName: 'dbrooks', action: 'FEED_SYNC_SIMULATED', targetId: 'FEED-01', timestamp: isoHoursAgo(0.4), detail: 'Simulated MISP synthetic feed sync' },
];

export const SCENARIO_META = {
  primaryIocId: 'IOC-0001',
  primaryIocValue: '185.234.72.19',
  primaryIncidentId: 'INC-2026-0042',
  primaryAssetId: 'AST-0001',
  primaryAssetHostname: 'FINANCE-WKS-07',
  primaryUserId: 'USR-0002',
  primaryUsername: 'analyst01',
  primaryTechniqueId: 'T1071.001',
  primaryEvidenceId: 'EVD-0001',
  primaryEvidenceFilename: 'network_capture.pcap',
  totalTactics: MITRE_TACTICS.length,
  totalTechniques: MITRE_TECHNIQUES.length,
};

// Keep score check accessible for assertions
export const PRIMARY_RISK_LEVEL = getSeverityLevel(SEEDED_IOCS[0].riskScore);
