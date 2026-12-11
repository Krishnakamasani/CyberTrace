import {
  ASSET,
  CORR_WEIGHTS,
  RECENCY_TAU_HOURS,
  RISK_CAPS,
} from '../../config/scoringConfig';
import { computeReputationContributor } from './decay';
import { computeEwmaBurst, computeGraphFanOut } from './ewma';
import { computeRarityScore } from './rarity';
import { getSeverityLevel } from './severity';

/**
 * Deterministic, explainable IOC risk engine (§6.4).
 * R_ioc = min(100, C_rep + C_asset + C_corr + C_mal + C_rec + C_mitre)
 *
 * @param {object} input
 * @returns {{
 *   riskScore: number,
 *   riskLevel: 'LOW'|'MEDIUM'|'HIGH'|'CRITICAL',
 *   breakdown: { rep: number, asset: number, corr: number, mal: number, rec: number, mitre: number },
 *   contributors: Array<{ key: string, label: string, score: number, cap: number, formula: string, inputsSummary: string }>,
 *   diagnostics: object
 * }}
 */
export function evaluateIocRisk(input) {
  const {
    iocType = 'ipv4',
    confidence = 0,
    deltaDays = 0,
    deltaHours = 0,
    feedRecords = [],
    assetCriticalities = [],
    affectedHosts = 0,
    ewmaSeries = [],
    currentEventCount = 0,
    priorMean = 1,
    priorVar = 1,
    totalHosts = 15,
    hostsWithEntity = 1,
    distinctTargets = 0,
    hasYaraMatch = false,
    hasMalwareFamily = false,
    hasActiveCampaign = false,
    hasSuspiciousTag = false,
    mitreConfidences = [],
    assetNames = [],
  } = input || {};

  // 1. Reputation & Decay [0..30]
  const repResult = computeReputationContributor(feedRecords, deltaDays, iocType);
  const rep = repResult.score;

  // 2. Asset Criticality [0..20] — uses MAX criticality, never mean
  const maxCrit = assetCriticalities.length > 0 ? Math.max(...assetCriticalities) : 0;
  const fHosts = Math.min(1, Math.max(0, affectedHosts) / ASSET.hostsRef);
  const asset = Math.min(
    RISK_CAPS.asset,
    Math.max(0, Math.round(RISK_CAPS.asset * (1 - Math.exp(-ASSET.alpha * fHosts * maxCrit))))
  );

  // 3. Correlated Velocity, Rarity & Fan-out [0..20]
  const hasBehavioralActivity =
    currentEventCount > 0 || ewmaSeries.length > 0 || distinctTargets > 0;
  const ewma = computeEwmaBurst({
    series: ewmaSeries,
    currentCount: currentEventCount,
    priorMean,
    priorVar,
  });
  const sRare = hasBehavioralActivity ? computeRarityScore(totalHosts, hostsWithEntity) : 0;
  const sGraph = computeGraphFanOut(distinctTargets);
  const aBeh = hasBehavioralActivity
    ? CORR_WEIGHTS.burst * ewma.sBurst +
      CORR_WEIGHTS.rare * sRare +
      CORR_WEIGHTS.graph * sGraph
    : 0;
  const corr = Math.min(RISK_CAPS.corr, Math.max(0, Math.round(RISK_CAPS.corr * aBeh)));

  // 4. Malware / YARA / Campaign [0..15]
  let mal = 0;
  let malReason = 'No malware, YARA, or suspicious tag match';
  if ((hasYaraMatch || hasMalwareFamily) && hasActiveCampaign) {
    mal = RISK_CAPS.mal;
    malReason = 'Confirmed malware/YARA + active campaign attribution';
  } else if (hasMalwareFamily) {
    mal = 10;
    malReason = 'Malware family attribution only';
  } else if (hasSuspiciousTag) {
    mal = 5;
    malReason = 'Suspicious unattributed indicator tag';
  }

  // 5. Recency & Confidence [0..10]
  const clampedConf = Math.max(0, Math.min(1, Number(confidence) || 0));
  const clampedHours = Math.max(0, Number(deltaHours) || 0);
  const rec = Math.min(
    RISK_CAPS.rec,
    Math.max(0, Math.round(RISK_CAPS.rec * clampedConf * Math.exp(-clampedHours / RECENCY_TAU_HOURS)))
  );

  // 6. MITRE Association [0..5]
  const maxMitre = mitreConfidences.length > 0 ? Math.max(...mitreConfidences) : 0;
  const mitre = Math.min(
    RISK_CAPS.mitre,
    Math.max(0, Math.round(RISK_CAPS.mitre * Math.max(0, Math.min(1, maxMitre))))
  );

  const riskScore = Math.min(100, rep + asset + corr + mal + rec + mitre);
  const riskLevel = getSeverityLevel(riskScore);

  const assetLabel = assetNames.length > 0 ? assetNames.join(', ') : 'None';

  const contributors = [
    {
      key: 'rep',
      label: 'Threat Intel Reputation & Decay',
      score: rep,
      cap: RISK_CAPS.rep,
      formula: 'round(30 * S_rep * exp(-ln2/t_half * max(0, dt)))',
      inputsSummary: `${feedRecords.length} feed(s), S_rep=${repResult.sRep.toFixed(2)}, D(t)=${repResult.decay.toFixed(2)}, dt=${Math.max(0, deltaDays).toFixed(1)}d`,
    },
    {
      key: 'asset',
      label: 'Affected Asset Criticality',
      score: asset,
      cap: RISK_CAPS.asset,
      formula: 'round(20 * (1 - exp(-alpha * f_hosts * max(C_a))))',
      inputsSummary: `${affectedHosts} host(s), max C_a=${maxCrit.toFixed(1)} (${assetLabel})`,
    },
    {
      key: 'corr',
      label: 'Behavioral Velocity & Correlation',
      score: corr,
      cap: RISK_CAPS.corr,
      formula: 'round(20 * (0.45*S_burst + 0.35*S_rare + 0.20*S_graph))',
      inputsSummary: `z=${ewma.zScore.toFixed(2)}, S_burst=${ewma.sBurst.toFixed(2)}, S_rare=${sRare.toFixed(2)}, S_graph=${sGraph.toFixed(2)}`,
    },
    {
      key: 'mal',
      label: 'Malware / YARA / Campaign',
      score: mal,
      cap: RISK_CAPS.mal,
      formula: '15 (mal/YARA+campaign) | 10 (family) | 5 (tag) | 0',
      inputsSummary: malReason,
    },
    {
      key: 'rec',
      label: 'Recency & Extraction Confidence',
      score: rec,
      cap: RISK_CAPS.rec,
      formula: 'round(10 * confidence * exp(-dt_hours / 72))',
      inputsSummary: `confidence=${Math.round(clampedConf * 100)}%, age=${clampedHours.toFixed(1)}h`,
    },
    {
      key: 'mitre',
      label: 'MITRE ATT&CK Association',
      score: mitre,
      cap: RISK_CAPS.mitre,
      formula: 'round(5 * max_j M_conf(T_j))',
      inputsSummary: `${mitreConfidences.length} technique(s), max M_conf=${maxMitre.toFixed(2)}`,
    },
  ];

  return {
    riskScore,
    riskLevel,
    breakdown: { rep, asset, corr, mal, rec, mitre },
    contributors,
    diagnostics: {
      sRep: repResult.sRep,
      decay: repResult.decay,
      maxCrit,
      ewma,
      sRare,
      sGraph,
      aBeh,
      maxMitre,
    },
  };
}
