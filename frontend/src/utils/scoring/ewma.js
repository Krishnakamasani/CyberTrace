import { EWMA, GRAPH } from '../../config/scoringConfig';

/**
 * Compute EWMA burst z-score and logistic S_burst in (0, 1).
 * Uses cold-start prior blending (< coldStartN observations) and sigmaMin2 floor.
 * @param {object} params
 * @param {number[]} [params.series] Historical counts leading up to current count
 * @param {number} params.currentCount Current window observation count x_t
 * @param {number} [params.priorMean=1] Global role prior mean mu0
 * @param {number} [params.priorVar=1] Global role prior variance sigma0^2
 * @returns {{ mu: number, variance: number, zScore: number, sBurst: number }}
 */
export function computeEwmaBurst({
  series = [],
  currentCount = 0,
  priorMean = 1,
  priorVar = 1,
}) {
  const { beta, sigmaMin2, tauZ, coldStartN } = EWMA;
  let mu = Number(priorMean) || 0;
  let variance = Math.max(0, Number(priorVar) || 0);

  const hist = Array.isArray(series) ? series : [];
  for (let i = 0; i < hist.length; i += 1) {
    const x = Number(hist[i]) || 0;
    mu = beta * x + (1 - beta) * mu;
    variance = beta * (x - mu) ** 2 + (1 - beta) * variance;
  }

  const nObs = hist.length;
  const blend = Math.min(1, nObs / coldStartN);
  const muEff = blend * mu + (1 - blend) * priorMean;
  const varEff = blend * variance + (1 - blend) * priorVar;

  const xCurr = Number(currentCount) || 0;
  const zScore = (xCurr - muEff) / Math.sqrt(varEff + sigmaMin2);
  const sBurst = 1 / (1 + Math.exp(-(zScore - tauZ)));

  return {
    mu: muEff,
    variance: varEff,
    zScore: Number.isFinite(zScore) ? zScore : 0,
    sBurst: Number.isFinite(sBurst) ? sBurst : 0,
  };
}

/**
 * Lateral fan-out graph score S_graph in [0, 1).
 * @param {number} distinctTargets d_out(u, W)
 * @returns {number}
 */
export function computeGraphFanOut(distinctTargets = 0) {
  const d = Math.max(0, Number(distinctTargets) || 0);
  return 1 - Math.exp(-GRAPH.gamma * d);
}
