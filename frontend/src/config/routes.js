/**
 * Canonical route & sidebar navigation configuration (§8 & §12).
 */
export const ROUTES = {
  LOGIN: '/login',
  DASHBOARD: '/dashboard',
  IOCS: '/iocs',
  IOC_DETAILS: '/iocs/:id',
  THREAT_INTELLIGENCE: '/threat-intelligence',
  THREAT_GRAPH: '/threat-graph',
  ATTACK_PATH: '/attack-path',
  INVESTIGATION: '/investigation',
  INVESTIGATION_INCIDENT: '/investigation/:incidentId',
  INCIDENTS: '/incidents',
  INCIDENT_DETAILS: '/incidents/:id',
  FORENSICS: '/forensics',
  EVIDENCE: '/evidence',
  MITRE: '/mitre',
  REPORTS: '/reports',
  ANALYTICS: '/analytics',
  SETTINGS: '/settings',
};

export const SIDEBAR_GROUPS = [
  {
    id: 'operate',
    label: 'Operate',
    items: [
      { label: 'Dashboard', path: ROUTES.DASHBOARD, icon: 'LayoutDashboard' },
      { label: 'Incidents', path: ROUTES.INCIDENTS, icon: 'ShieldAlert' },
      { label: 'Investigation', path: ROUTES.INVESTIGATION, icon: 'SearchCode' },
    ],
  },
  {
    id: 'intelligence',
    label: 'Intelligence',
    items: [
      { label: 'IOC Explorer', path: ROUTES.IOCS, icon: 'Radar' },
      { label: 'Threat Intelligence', path: ROUTES.THREAT_INTELLIGENCE, icon: 'Globe2' },
      { label: 'Threat Graph', path: ROUTES.THREAT_GRAPH, icon: 'Share2' },
      { label: 'Attack Path', path: ROUTES.ATTACK_PATH, icon: 'GitBranch' },
      { label: 'MITRE ATT&CK', path: ROUTES.MITRE, icon: 'Grid3x3' },
    ],
  },
  {
    id: 'forensics',
    label: 'Forensics',
    items: [
      { label: 'Forensics', path: ROUTES.FORENSICS, icon: 'Microscope' },
      { label: 'Evidence', path: ROUTES.EVIDENCE, icon: 'Lock' },
    ],
  },
  {
    id: 'insights',
    label: 'Insights',
    items: [
      { label: 'Analytics', path: ROUTES.ANALYTICS, icon: 'BarChart3' },
      { label: 'Reports', path: ROUTES.REPORTS, icon: 'FileText' },
    ],
  },
  {
    id: 'system',
    label: 'System',
    items: [
      { label: 'Settings', path: ROUTES.SETTINGS, icon: 'Settings' },
    ],
  },
];
