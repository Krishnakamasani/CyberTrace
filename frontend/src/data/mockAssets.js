/**
 * Seeded synthetic corporate assets (>= 15 assets, §6.1).
 * Criticality ranges from 0.5 (sandbox) to 2.0 (tier-0 domain controller).
 */
export const MOCK_ASSETS = [
  { id: 'AST-0001', hostname: 'FINANCE-WKS-07', type: 'workstation', criticality: 1.8, os: 'Windows 11 Enterprise', owner: 'analyst01', ip: '10.24.7.107', department: 'Finance', status: 'ISOLATION_RECOMMENDED' },
  { id: 'AST-0002', hostname: 'FINANCE-WKS-03', type: 'workstation', criticality: 1.3, os: 'Windows 11 Enterprise', owner: 'cmoreau', ip: '10.24.7.103', department: 'Finance', status: 'MONITORED' },
  { id: 'AST-0003', hostname: 'GW-EDGE-01', type: 'gateway', criticality: 1.5, os: 'Hardened Linux 6.6', owner: 'nlindqvist', ip: '10.0.1.1', department: 'Network Ops', status: 'ONLINE' },
  { id: 'AST-0004', hostname: 'CORP-DC-01', type: 'server', criticality: 2.0, os: 'Windows Server 2022', owner: 'admin', ip: '10.0.0.10', department: 'Core Infrastructure', status: 'ONLINE' },
  { id: 'AST-0005', hostname: 'ERP-DB-PROD-01', type: 'database', criticality: 1.9, os: 'Ubuntu 24.04 LTS', owner: 'admin', ip: '10.10.4.20', department: 'Finance Systems', status: 'ONLINE' },
  { id: 'AST-0006', hostname: 'HR-PORTAL-01', type: 'server', criticality: 1.4, os: 'RHEL 9.3', owner: 'loconnor', ip: '10.12.2.15', department: 'Human Resources', status: 'ONLINE' },
  { id: 'AST-0007', hostname: 'EXEC-LAPTOP-02', type: 'workstation', criticality: 1.6, os: 'macOS 15.2', owner: 'apatel', ip: '10.30.1.42', department: 'Executive', status: 'ONLINE' },
  { id: 'AST-0008', hostname: 'ENG-BUILD-04', type: 'server', criticality: 1.4, os: 'Ubuntu 24.04 LTS', owner: 'dbrooks', ip: '10.40.8.14', department: 'Engineering', status: 'ONLINE' },
  { id: 'AST-0009', hostname: 'MAIL-RELAY-01', type: 'gateway', criticality: 1.7, os: 'Debian 12', owner: 'nlindqvist', ip: '10.0.2.25', department: 'Messaging', status: 'ONLINE' },
  { id: 'AST-0010', hostname: 'VPN-CONC-01', type: 'gateway', criticality: 1.7, os: 'Hardened Linux 6.6', owner: 'admin', ip: '10.0.3.5', department: 'Remote Access', status: 'ONLINE' },
  { id: 'AST-0011', hostname: 'LAB-SANDBOX-09', type: 'workstation', criticality: 0.5, os: 'Windows 10 VM', owner: 'stakahashi', ip: '10.99.0.19', department: 'Malware Lab', status: 'ISOLATED' },
  { id: 'AST-0012', hostname: 'LEGAL-WKS-11', type: 'workstation', criticality: 1.2, os: 'Windows 11 Enterprise', owner: 'apatel', ip: '10.28.3.111', department: 'Legal', status: 'ONLINE' },
  { id: 'AST-0013', hostname: 'BACKUP-VAULT-01', type: 'database', criticality: 1.9, os: 'RHEL 9.3', owner: 'admin', ip: '10.10.9.50', department: 'Core Infrastructure', status: 'ONLINE' },
  { id: 'AST-0014', hostname: 'SIEM-INGEST-02', type: 'server', criticality: 1.6, os: 'Ubuntu 24.04 LTS', owner: 'dbrooks', ip: '10.50.1.12', department: 'Security Ops', status: 'ONLINE' },
  { id: 'AST-0015', hostname: 'SALES-CRM-WKS-05', type: 'workstation', criticality: 1.0, os: 'Windows 11 Enterprise', owner: 'viewer01', ip: '10.26.4.85', department: 'Sales', status: 'ONLINE' },
  { id: 'AST-0016', hostname: 'DEV-TEST-03', type: 'server', criticality: 0.7, os: 'Ubuntu 22.04 LTS', owner: 'dbrooks', ip: '10.42.0.33', department: 'Engineering', status: 'ONLINE' },
];
