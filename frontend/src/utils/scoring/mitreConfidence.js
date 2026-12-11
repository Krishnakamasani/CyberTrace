import { EPSILON, MITRE_CONF } from '../../config/scoringConfig';

/**
 * Cosine similarity between two numeric vectors.
 * @param {number[]} a
 * @param {number[]} b
 * @returns {number}
 */
export function cosine(a = [], b = []) {
  const len = Math.min(a.length, b.length);
  if (len === 0) return 0;
  let dot = 0;
  let normA = 0;
  let normB = 0;
  for (let i = 0; i < len; i += 1) {
    const va = Number(a[i]) || 0;
    const vb = Number(b[i]) || 0;
    dot += va * vb;
    normA += va * va;
    normB += vb * vb;
  }
  const denom = Math.sqrt(normA) * Math.sqrt(normB);
  if (denom <= EPSILON) return 0;
  return Math.max(-1, Math.min(1, dot / denom));
}

/**
 * MITRE technique confidence M_conf(T_j) in [0, 1].
 * @param {object} params
 * @param {number[]} params.matchedRuleWeights u_r for matched rules
 * @param {number[]} params.allRuleWeights u_r for all rules of technique T_j
 * @param {number[]} [params.contextVector]
 * @param {number[]} [params.techniqueVector]
 * @returns {number}
 */
export function computeMitreConfidence({
  matchedRuleWeights = [],
  allRuleWeights = [],
  contextVector = [],
  techniqueVector = [],
}) {
  const matchedSum = matchedRuleWeights.reduce((acc, w) => acc + Math.max(0, Number(w) || 0), 0);
  const allSum = allRuleWeights.reduce((acc, w) => acc + Math.max(0, Number(w) || 0), 0);
  const coverage = Math.min(1, matchedSum / (allSum + EPSILON));
  const sim = Math.max(0, cosine(contextVector, techniqueVector));
  const conf = coverage * (MITRE_CONF.base + MITRE_CONF.ctxWeight * sim);
  return Math.max(0, Math.min(1, conf));
}
