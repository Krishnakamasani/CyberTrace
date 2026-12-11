import { describe, expect, it } from 'vitest';
import {
  computeDecayFactor,
  computeEwmaBurst,
  computeGraphFanOut,
  computeMitreConfidence,
  computeNoisyOr,
  computeRarityScore,
  evaluateIocRisk,
  getSeverityLevel,
} from '../index';

describe('Scoring Engine Formulas (§6.4)', () => {
  it('computes temporal decay D(t) at dt=0, t_half, and clamps negative clock skew', () => {
    expect(computeDecayFactor(0, 'ipv4')).toBeCloseTo(1, 6);
    expect(computeDecayFactor(-5, 'ipv4')).toBeCloseTo(1, 6);
    expect(computeDecayFactor(7, 'ipv4')).toBeCloseTo(0.5, 5);
    expect(computeDecayFactor(30, 'domain')).toBeCloseTo(0.5, 5);
    expect(computeDecayFactor(180, 'sha256')).toBeCloseTo(0.5, 5);
  });

  it('keeps rarity score finite when N_hosts = 0 or 1', () => {
    expect(Number.isFinite(computeRarityScore(0, 0))).toBe(true);
    expect(Number.isFinite(computeRarityScore(1, 1))).toBe(true);
    expect(computeRarityScore(15, 1)).toBeGreaterThan(computeRarityScore(15, 10));
  });

  it('keeps EWMA finite on constant zero series and handles cold-start', () => {
    const res = computeEwmaBurst({
      series: [0, 0, 0, 0, 0],
      currentCount: 1,
      priorMean: 0,
      priorVar: 0,
    });
    expect(Number.isFinite(res.zScore)).toBe(true);
    expect(Number.isFinite(res.sBurst)).toBe(true);
    expect(res.sBurst).toBeGreaterThan(0);
    expect(res.sBurst).toBeLessThan(1);
  });

  it('reproduces exact Noisy-OR reference table for p=0.45 across 1..5 planes', () => {
    const planes = ['ThreatIntel', 'EndpointProcess', 'NetworkFlow', 'MITRE Chain', 'AIVerdict'];
    const expected = [45.0, 69.75, 83.36, 90.85, 94.97];
    for (let m = 1; m <= 5; m += 1) {
      const signals = planes.slice(0, m).map((plane) => ({ plane, prob: 0.45 }));
      expect(computeNoisyOr(signals).score).toBeCloseTo(expected[m - 1], 2);
    }
  });

  it('caps single-plane alert flooding at <= 0.85', () => {
    const flood = Array.from({ length: 500 }, () => ({ plane: 'NetworkFlow', prob: 0.45 }));
    const res = computeNoisyOr(flood);
    expect(res.probability).toBeLessThanOrEqual(0.85);
    expect(res.score).toBeLessThanOrEqual(85);
  });

  it('enforces severity band boundaries (24/25, 49/50, 74/75)', () => {
    expect(getSeverityLevel(0)).toBe('LOW');
    expect(getSeverityLevel(24)).toBe('LOW');
    expect(getSeverityLevel(25)).toBe('MEDIUM');
    expect(getSeverityLevel(49)).toBe('MEDIUM');
    expect(getSeverityLevel(50)).toBe('HIGH');
    expect(getSeverityLevel(74)).toBe('HIGH');
    expect(getSeverityLevel(75)).toBe('CRITICAL');
    expect(getSeverityLevel(100)).toBe('CRITICAL');
  });

  it('caps every risk component and total R_ioc at [0, 100]', () => {
    const maxOut = evaluateIocRisk({
      iocType: 'sha256',
      confidence: 1,
      deltaDays: 0,
      deltaHours: 0,
      feedRecords: [{ weight: 1, confidence: 1, score: 1 }],
      assetCriticalities: [2.0],
      affectedHosts: 10,
      ewmaSeries: [1, 1, 1, 1, 1, 1, 1, 1, 1, 1],
      currentEventCount: 100,
      totalHosts: 50,
      hostsWithEntity: 1,
      distinctTargets: 20,
      hasYaraMatch: true,
      hasMalwareFamily: true,
      hasActiveCampaign: true,
      mitreConfidences: [1],
    });
    expect(maxOut.riskScore).toBeLessThanOrEqual(100);
    expect(maxOut.breakdown.rep).toBeLessThanOrEqual(30);
    expect(maxOut.breakdown.asset).toBeLessThanOrEqual(20);
    expect(maxOut.breakdown.corr).toBeLessThanOrEqual(20);
    expect(maxOut.breakdown.mal).toBeLessThanOrEqual(15);
    expect(maxOut.breakdown.rec).toBeLessThanOrEqual(10);
    expect(maxOut.breakdown.mitre).toBeLessThanOrEqual(5);

    const zeroOut = evaluateIocRisk({});
    expect(zeroOut.riskScore).toBe(0);
    expect(zeroOut.riskLevel).toBe('LOW');
  });

  it('computes MITRE confidence M_conf with cosine similarity', () => {
    const m = computeMitreConfidence({
      matchedRuleWeights: [1, 1],
      allRuleWeights: [1, 1],
      contextVector: [1, 0, 1],
      techniqueVector: [1, 0, 1],
    });
    expect(m).toBeCloseTo(1, 5);
    expect(computeGraphFanOut(0)).toBe(0);
  });
});
