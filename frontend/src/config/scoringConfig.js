/**
 * Single source of truth for all tunable ThreatNexus scoring constants.
 * Items marked [ASSUMPTION] are defaults chosen where the spec left parameters tunable.
 */

export const RISK_CAPS = {
  rep: 30,
  asset: 20,
  corr: 20,
  mal: 15,
  rec: 10,
  mitre: 5,
}; // Sum = 100

export const SEVERITY_BANDS = [
  { level: 'LOW', min: 0, max: 24 },
  { level: 'MEDIUM', min: 25, max: 49 },
  { level: 'HIGH', min: 50, max: 74 },
  { level: 'CRITICAL', min: 75, max: 100 },
];

export const INCIDENT_THRESHOLD = 75;
export const EPSILON = 1e-6;

export const HALF_LIFE_DAYS = {
  ipv4: 7,
  ipv6: 7,
  domain: 30,
  md5: 180,
  sha1: 180,
  sha256: 180,
  url: 14, // [ASSUMPTION]
  email: 30, // [ASSUMPTION]
};

export const ASSET = {
  alpha: 0.8, // [ASSUMPTION]
  hostsRef: 3, // [ASSUMPTION]
};

export const EWMA = {
  beta: 0.2, // [ASSUMPTION]
  sigmaMin2: 0.25,
  tauZ: 3, // [ASSUMPTION]
  coldStartN: 10,
};

export const CORR_WEIGHTS = {
  burst: 0.45,
  rare: 0.35,
  graph: 0.20,
};

export const GRAPH = {
  gamma: 0.5, // [ASSUMPTION]
};

export const RECENCY_TAU_HOURS = 72;

export const NOISY_OR = {
  planeCap: 0.85,
  logBoost: 0.05,
};

export const PLANES = [
  'ThreatIntel',
  'EndpointProcess',
  'NetworkFlow',
  'MITRE Chain',
  'AIVerdict',
];

export const MITRE_CONF = {
  base: 0.60,
  ctxWeight: 0.40,
};

export const IOC_TYPES = ['ipv4', 'ipv6', 'domain', 'url', 'md5', 'sha1', 'sha256', 'email'];

export const INCIDENT_LIFECYCLE = [
  'NEW',
  'TRIAGED',
  'INVESTIGATING',
  'CONTAINED',
  'ERADICATED',
  'RECOVERED',
  'CLOSED',
];

export const REPORT_TYPES = ['Incident', 'Forensic', 'Threat Intelligence', 'Investigation'];
