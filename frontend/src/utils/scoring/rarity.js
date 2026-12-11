/**
 * Laplace-smoothed environment rarity score S_rare in [0, 1].
 * Denominator uses N_hosts + 2 so N_hosts = 0 or 1 never divides by ln(1) = 0.
 * @param {number} totalHosts N_hosts
 * @param {number} hostsWithEntity n_hosts(e)
 * @returns {number}
 */
export function computeRarityScore(totalHosts = 1, hostsWithEntity = 1) {
  const nTotal = Math.max(0, Number(totalHosts) || 0);
  const nEntity = Math.max(0, Math.min(nTotal, Number(hostsWithEntity) || 0));
  const num = Math.log((nTotal + 1) / (nEntity + 1));
  const den = Math.log(nTotal + 2);
  if (den <= 0) return 0;
  return Math.max(0, Math.min(1, num / den));
}
