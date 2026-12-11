import { NOISY_OR, PLANES } from '../../config/scoringConfig';

/**
 * Plane-grouped, capped Noisy-OR corroboration model.
 * Prevents alert flooding on a single plane from falsely crossing the incident threshold.
 *
 * @param {Array<{plane: string, prob: number}>} signals
 * @returns {{
 *   probability: number,
 *   score: number,
 *   planeBreakdown: Array<{plane: string, count: number, effectiveProb: number}>
 * }}
 */
export function computeNoisyOr(signals = []) {
  const grouped = new Map();
  for (const sig of signals) {
    if (!sig) continue;
    const plane = PLANES.includes(sig.plane) ? sig.plane : 'NetworkFlow';
    const prob = Math.max(0, Math.min(1, Number(sig.prob) || 0));
    if (!grouped.has(plane)) grouped.set(plane, []);
    grouped.get(plane).push(prob);
  }

  let survivalProb = 1;
  const planeBreakdown = [];

  for (const [plane, probs] of grouped.entries()) {
    const maxP = Math.max(...probs);
    const boosted = maxP + NOISY_OR.logBoost * Math.log(1 + (probs.length - 1));
    const effectiveProb = Math.min(NOISY_OR.planeCap, boosted);
    survivalProb *= 1 - effectiveProb;
    planeBreakdown.push({
      plane,
      count: probs.length,
      effectiveProb: Number(effectiveProb.toFixed(4)),
    });
  }

  const probability = grouped.size === 0 ? 0 : 1 - survivalProb;
  return {
    probability,
    score: Number((probability * 100).toFixed(2)),
    planeBreakdown,
  };
}
