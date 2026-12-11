import { describe, expect, it } from 'vitest';
import { INCIDENT_LIFECYCLE } from '../../config/scoringConfig';
import {
  MITRE_TACTICS,
  MITRE_TECHNIQUES,
  MOCK_ASSETS,
  MOCK_EVIDENCE,
  MOCK_INCIDENTS,
  MOCK_IOCS,
  MOCK_USERS,
  SYNTHETIC_ACTORS,
  SYNTHETIC_CAMPAIGNS,
  SYNTHETIC_MALWARE,
  ANALYTICS_SERIES,
} from '../index';
import { verifyScenarioIntegrity } from './integrity';

describe('Canonical Scenario Integrity & Seed Requirements (§6.1)', () => {
  it('passes all foreign-key integrity checks with zero errors', () => {
    const res = verifyScenarioIntegrity();
    expect(res.errors).toEqual([]);
    expect(res.ok).toBe(true);
  });

  it('satisfies exact primary scenario values and 87 CRITICAL score for 185.234.72.19', () => {
    const primaryIoc = MOCK_IOCS.find((i) => i.normalizedValue === '185.234.72.19');
    expect(primaryIoc).toBeDefined();
    expect(primaryIoc.riskScore).toBe(87);
    expect(primaryIoc.riskLevel).toBe('CRITICAL');
    expect(primaryIoc.sightingCount).toBe(14);

    const primaryInc = MOCK_INCIDENTS.find((inc) => inc.incidentId === 'INC-2026-0042');
    expect(primaryInc).toBeDefined();
    expect(primaryInc.severity).toBe('CRITICAL');
    expect(primaryInc.status).toBe('INVESTIGATING');
    expect(primaryInc.techniqueIds).toContain('T1071.001');
    expect(primaryInc.techniqueIds.length).toBeGreaterThanOrEqual(5);
  });

  it('meets all minimum supporting dataset counts across types and lifecycle states', () => {
    expect(MOCK_IOCS.length).toBeGreaterThanOrEqual(60);
    expect(MOCK_INCIDENTS.length).toBeGreaterThanOrEqual(12);
    expect(MOCK_ASSETS.length).toBeGreaterThanOrEqual(15);
    expect(MOCK_USERS.length).toBeGreaterThanOrEqual(8);
    expect(SYNTHETIC_ACTORS.length).toBeGreaterThanOrEqual(6);
    expect(SYNTHETIC_MALWARE.length).toBeGreaterThanOrEqual(8);
    expect(SYNTHETIC_CAMPAIGNS.length).toBeGreaterThanOrEqual(5);
    expect(MOCK_EVIDENCE.length).toBeGreaterThanOrEqual(6);
    expect(ANALYTICS_SERIES.length).toBeGreaterThanOrEqual(90);
    expect(MITRE_TACTICS.length).toBe(14);
    expect(MITRE_TECHNIQUES.length).toBeGreaterThanOrEqual(40);

    const statusSet = new Set(MOCK_INCIDENTS.map((i) => i.status));
    for (const st of INCIDENT_LIFECYCLE) {
      expect(statusSet.has(st)).toBe(true);
    }
  });
});
