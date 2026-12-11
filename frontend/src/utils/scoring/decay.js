import { EPSILON, HALF_LIFE_DAYS, RISK_CAPS } from '../../config/scoringConfig';

/**
 * Exponential temporal decay factor D(t) in (0, 1].
 * Clamps negative clock skew to 0 so D(t) never exceeds 1.
 * @param {number} deltaDays
 * @param {string} iocType
 * @returns {number}
 */
export function computeDecayFactor(deltaDays, iocType = 'ipv4') {
  const halfLife = HALF_LIFE_DAYS[iocType] || HALF_LIFE_DAYS.ipv4;
  const dt = Math.max(0, Number(deltaDays) || 0);
  return Math.exp(-(Math.LN2 / halfLife) * dt);
}

/**
 * Weighted consensus reputation score S_rep in [0, 1].
 * Uses EPSILON guard so zero feeds returns 0 instead of NaN.
 * @param {Array<{weight:number, confidence:number, score:number}>} records
 * @returns {number}
 */
export function computeFeedConsensus(records = []) {
  if (!Array.isArray(records) || records.length === 0) return 0;
  let num = 0;
  let den = 0;
  for (const r of records) {
    const w = Math.max(0, Number(r.weight) || 0);
    const c = Math.max(0, Math.min(1, Number(r.confidence) || 0));
    const s = Math.max(0, Math.min(1, Number(r.score) || 0));
    num += w * c * s;
    den += w * c;
  }
  return Math.max(0, Math.min(1, num / (den + EPSILON)));
}

/**
 * Compute C_rep in [0, RISK_CAPS.rep].
 * @param {Array<{weight:number, confidence:number, score:number}>} records
 * @param {number} deltaDays
 * @param {string} iocType
 * @returns {{ score: number, sRep: number, decay: number }}
 */
export function computeReputationContributor(records, deltaDays, iocType) {
  const sRep = computeFeedConsensus(records);
  const decay = computeDecayFactor(deltaDays, iocType);
  const raw = Math.round(RISK_CAPS.rep * sRep * decay);
  return {
    score: Math.max(0, Math.min(RISK_CAPS.rep, raw)),
    sRep,
    decay,
  };
}
