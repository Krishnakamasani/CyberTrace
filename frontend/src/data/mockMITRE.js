/**
 * Synthetic subset of MITRE ATT&CK Enterprise v16 (for demonstration only).
 * Official reference: https://attack.mitre.org/
 * Covers all 14 Enterprise tactics in kill-chain order and 44 techniques (with sub-techniques).
 */

export const MITRE_TACTICS = [
  { id: 'TA0043', name: 'Reconnaissance', shortName: 'Recon', order: 1 },
  { id: 'TA0042', name: 'Resource Development', shortName: 'Resource Dev', order: 2 },
  { id: 'TA0001', name: 'Initial Access', shortName: 'Initial Access', order: 3 },
  { id: 'TA0002', name: 'Execution', shortName: 'Execution', order: 4 },
  { id: 'TA0003', name: 'Persistence', shortName: 'Persistence', order: 5 },
  { id: 'TA0004', name: 'Privilege Escalation', shortName: 'Priv Esc', order: 6 },
  { id: 'TA0005', name: 'Defense Evasion', shortName: 'Defense Evasion', order: 7 },
  { id: 'TA0006', name: 'Credential Access', shortName: 'Cred Access', order: 8 },
  { id: 'TA0007', name: 'Discovery', shortName: 'Discovery', order: 9 },
  { id: 'TA0008', name: 'Lateral Movement', shortName: 'Lateral Mvmt', order: 10 },
  { id: 'TA0009', name: 'Collection', shortName: 'Collection', order: 11 },
  { id: 'TA0011', name: 'Command and Control', shortName: 'C2', order: 12 },
  { id: 'TA0010', name: 'Exfiltration', shortName: 'Exfiltration', order: 13 },
  { id: 'TA0040', name: 'Impact', shortName: 'Impact', order: 14 },
];

export const MITRE_TECHNIQUES = [
  // TA0043 Reconnaissance
  { id: 'T1595', name: 'Active Scanning', tacticId: 'TA0043', description: 'Probing external perimeters for open services and exposed endpoints.', platforms: ['PRE'], vector: [0.8, 0.1, 0.2, 0.1], ruleWeights: [1, 1] },
  { id: 'T1595.002', name: 'Vulnerability Scanning', tacticId: 'TA0043', parentId: 'T1595', description: 'Automated scanning targeting known application vulnerabilities.', platforms: ['PRE'], vector: [0.85, 0.15, 0.2, 0.1], ruleWeights: [1, 1] },
  { id: 'T1589', name: 'Gather Victim Identity Information', tacticId: 'TA0043', description: 'Collecting employee email addresses and credential patterns.', platforms: ['PRE'], vector: [0.7, 0.2, 0.1, 0.1], ruleWeights: [1] },

  // TA0042 Resource Development
  { id: 'T1583', name: 'Acquire Infrastructure', tacticId: 'TA0042', description: 'Provisioning VPS relays and C2 domains prior to campaign launch.', platforms: ['PRE'], vector: [0.2, 0.8, 0.3, 0.2], ruleWeights: [1, 1] },
  { id: 'T1583.001', name: 'Domains', tacticId: 'TA0042', parentId: 'T1583', description: 'Registering deceptive lookalike domains for phishing and C2.', platforms: ['PRE'], vector: [0.2, 0.85, 0.3, 0.2], ruleWeights: [1, 1] },
  { id: 'T1588', name: 'Obtain Capabilities', tacticId: 'TA0042', description: 'Acquiring commodity loaders or signing certificates.', platforms: ['PRE'], vector: [0.3, 0.7, 0.2, 0.2], ruleWeights: [1] },

  // TA0001 Initial Access
  { id: 'T1566', name: 'Phishing', tacticId: 'TA0001', description: 'Delivering deceptive emails with malicious links or attachments.', platforms: ['Windows', 'macOS', 'Linux', 'Office 365'], vector: [0.9, 0.4, 0.2, 0.3], ruleWeights: [1, 1, 1] },
  { id: 'T1566.001', name: 'Spearphishing Attachment', tacticId: 'TA0001', parentId: 'T1566', description: 'Targeted email attachment containing staged macro or archive payload.', platforms: ['Windows', 'macOS'], vector: [0.92, 0.45, 0.25, 0.35], ruleWeights: [1, 1, 1] },
  { id: 'T1566.002', name: 'Spearphishing Link', tacticId: 'TA0001', parentId: 'T1566', description: 'Targeted email containing credential-harvesting URL.', platforms: ['Windows', 'SaaS'], vector: [0.88, 0.4, 0.2, 0.3], ruleWeights: [1, 1] },
  { id: 'T1078', name: 'Valid Accounts', tacticId: 'TA0001', description: 'Using compromised credentials to establish initial session.', platforms: ['Windows', 'Linux', 'Cloud'], vector: [0.5, 0.6, 0.7, 0.3], ruleWeights: [1, 1] },
  { id: 'T1190', name: 'Exploit Public-Facing Application', tacticId: 'TA0001', description: 'Exploiting internet-exposed web service vulnerabilities.', platforms: ['Linux', 'Windows', 'Containers'], vector: [0.6, 0.5, 0.4, 0.5], ruleWeights: [1, 1] },

  // TA0002 Execution
  { id: 'T1059', name: 'Command and Scripting Interpreter', tacticId: 'TA0002', description: 'Abusing shells and script engines to execute adversary commands.', platforms: ['Windows', 'Linux', 'macOS'], vector: [0.4, 0.9, 0.5, 0.3], ruleWeights: [1, 1, 1] },
  { id: 'T1059.001', name: 'PowerShell', tacticId: 'TA0002', parentId: 'T1059', description: 'Executing encoded PowerShell download cradles and memory loaders.', platforms: ['Windows'], vector: [0.45, 0.95, 0.5, 0.35], ruleWeights: [1, 1, 1] },
  { id: 'T1059.004', name: 'Unix Shell', tacticId: 'TA0002', parentId: 'T1059', description: 'Executing bash/sh staging scripts on Linux endpoints.', platforms: ['Linux', 'macOS'], vector: [0.35, 0.85, 0.4, 0.3], ruleWeights: [1, 1] },
  { id: 'T1204', name: 'User Execution', tacticId: 'TA0002', description: 'Relying on user interaction to launch downloaded payload.', platforms: ['Windows', 'macOS'], vector: [0.5, 0.75, 0.2, 0.2], ruleWeights: [1, 1] },

  // TA0003 Persistence
  { id: 'T1547', name: 'Boot or Logon Autostart Execution', tacticId: 'TA0003', description: 'Configuring startup hooks to survive host reboots.', platforms: ['Windows', 'Linux'], vector: [0.3, 0.6, 0.85, 0.2], ruleWeights: [1, 1] },
  { id: 'T1547.001', name: 'Registry Run Keys / Startup Folder', tacticId: 'TA0003', parentId: 'T1547', description: 'Adding malicious binary entries under Windows Run registry keys.', platforms: ['Windows'], vector: [0.32, 0.62, 0.9, 0.25], ruleWeights: [1, 1] },
  { id: 'T1053', name: 'Scheduled Task/Job', tacticId: 'TA0003', description: 'Creating scheduled tasks or cron jobs for recurring execution.', platforms: ['Windows', 'Linux'], vector: [0.25, 0.65, 0.8, 0.2], ruleWeights: [1, 1] },
  { id: 'T1136', name: 'Create Account', tacticId: 'TA0003', description: 'Provisioning unauthorized local or domain persistence accounts.', platforms: ['Windows', 'Linux', 'Cloud'], vector: [0.2, 0.4, 0.85, 0.3], ruleWeights: [1, 1] },

  // TA0004 Privilege Escalation
  { id: 'T1068', name: 'Exploitation for Privilege Escalation', tacticId: 'TA0004', description: 'Exploiting local kernel or service flaws to gain elevated rights.', platforms: ['Windows', 'Linux'], vector: [0.2, 0.7, 0.6, 0.5], ruleWeights: [1, 1] },
  { id: 'T1548', name: 'Abuse Elevation Control Mechanism', tacticId: 'TA0004', description: 'Bypassing UAC or sudo restrictions to run elevated processes.', platforms: ['Windows', 'Linux'], vector: [0.25, 0.6, 0.7, 0.4], ruleWeights: [1, 1] },

  // TA0005 Defense Evasion
  { id: 'T1027', name: 'Obfuscated Files or Information', tacticId: 'TA0005', description: 'Encrypting, encoding, or packing payloads to evade static signatures.', platforms: ['Windows', 'Linux', 'macOS'], vector: [0.5, 0.8, 0.4, 0.5], ruleWeights: [1, 1] },
  { id: 'T1070', name: 'Indicator Removal', tacticId: 'TA0005', description: 'Deleting or clearing event logs and forensic artifacts.', platforms: ['Windows', 'Linux'], vector: [0.3, 0.5, 0.6, 0.7], ruleWeights: [1, 1] },
  { id: 'T1562', name: 'Impair Defenses', tacticId: 'TA0005', description: 'Tampering with endpoint security agents or firewall rules.', platforms: ['Windows', 'Linux'], vector: [0.2, 0.6, 0.5, 0.8], ruleWeights: [1, 1] },

  // TA0006 Credential Access
  { id: 'T1003', name: 'OS Credential Dumping', tacticId: 'TA0006', description: 'Extracting credentials from OS memory or registry hives.', platforms: ['Windows', 'Linux'], vector: [0.2, 0.5, 0.85, 0.7], ruleWeights: [1, 1] },
  { id: 'T1003.001', name: 'LSASS Memory', tacticId: 'TA0006', parentId: 'T1003', description: 'Accessing lsass.exe process memory to dump NTLM/Kerberos secrets.', platforms: ['Windows'], vector: [0.22, 0.55, 0.9, 0.72], ruleWeights: [1, 1] },
  { id: 'T1110', name: 'Brute Force', tacticId: 'TA0006', description: 'Automated password guessing or credential stuffing against auth portals.', platforms: ['Windows', 'Linux', 'SaaS'], vector: [0.6, 0.3, 0.8, 0.4], ruleWeights: [1, 1] },
  { id: 'T1555', name: 'Credentials from Password Stores', tacticId: 'TA0006', description: 'Harvesting stored credentials from browser profiles or vaults.', platforms: ['Windows', 'macOS'], vector: [0.3, 0.4, 0.8, 0.3], ruleWeights: [1, 1] },

  // TA0007 Discovery
  { id: 'T1082', name: 'System Information Discovery', tacticId: 'TA0007', description: 'Enumerating OS build, hostname, and hardware profile.', platforms: ['Windows', 'Linux', 'macOS'], vector: [0.3, 0.7, 0.5, 0.2], ruleWeights: [1] },
  { id: 'T1046', name: 'Network Service Discovery', tacticId: 'TA0007', description: 'Scanning internal subnets to locate lateral targets and open ports.', platforms: ['Windows', 'Linux'], vector: [0.4, 0.5, 0.6, 0.4], ruleWeights: [1, 1] },
  { id: 'T1087', name: 'Account Discovery', tacticId: 'TA0007', description: 'Enumerating local and domain user accounts and groups.', platforms: ['Windows', 'Linux', 'Cloud'], vector: [0.3, 0.5, 0.7, 0.3], ruleWeights: [1] },

  // TA0008 Lateral Movement
  { id: 'T1021', name: 'Remote Services', tacticId: 'TA0008', description: 'Using valid credentials over SMB, RDP, or SSH to pivot laterally.', platforms: ['Windows', 'Linux'], vector: [0.3, 0.5, 0.75, 0.6], ruleWeights: [1, 1] },
  { id: 'T1021.002', name: 'SMB/Windows Admin Shares', tacticId: 'TA0008', parentId: 'T1021', description: 'Mounting ADMIN$ or C$ shares for remote payload deployment.', platforms: ['Windows'], vector: [0.3, 0.55, 0.78, 0.65], ruleWeights: [1, 1] },
  { id: 'T1570', name: 'Lateral Tool Transfer', tacticId: 'TA0008', description: 'Copying staging tools across internal corporate hosts.', platforms: ['Windows', 'Linux'], vector: [0.35, 0.6, 0.65, 0.5], ruleWeights: [1] },

  // TA0009 Collection
  { id: 'T1005', name: 'Data from Local System', tacticId: 'TA0009', description: 'Gathering sensitive spreadsheets and documents from local drives.', platforms: ['Windows', 'Linux', 'macOS'], vector: [0.2, 0.4, 0.6, 0.75], ruleWeights: [1, 1] },
  { id: 'T1560', name: 'Archive Collected Data', tacticId: 'TA0009', description: 'Compressing and encrypting staged data prior to exfiltration.', platforms: ['Windows', 'Linux'], vector: [0.25, 0.5, 0.55, 0.8], ruleWeights: [1, 1] },

  // TA0011 Command and Control
  { id: 'T1071', name: 'Application Layer Protocol', tacticId: 'TA0011', description: 'Communicating with external C2 servers over standard HTTP/HTTPS or DNS.', platforms: ['Windows', 'Linux', 'macOS'], vector: [0.85, 0.85, 0.85, 0.9], ruleWeights: [1, 1, 1] },
  { id: 'T1071.001', name: 'Web Protocols', tacticId: 'TA0011', parentId: 'T1071', description: 'Periodic HTTPS beaconing to external command-and-control infrastructure.', platforms: ['Windows', 'Linux', 'macOS'], vector: [0.9, 0.9, 0.9, 0.95], ruleWeights: [1, 1, 1] },
  { id: 'T1105', name: 'Ingress Tool Transfer', tacticId: 'TA0011', description: 'Pulling secondary payloads from external C2 staging servers.', platforms: ['Windows', 'Linux'], vector: [0.7, 0.8, 0.6, 0.7], ruleWeights: [1, 1] },
  { id: 'T1573', name: 'Encrypted Channel', tacticId: 'TA0011', description: 'Wrapping C2 communications inside custom TLS or symmetric encryption.', platforms: ['Windows', 'Linux'], vector: [0.75, 0.7, 0.65, 0.8], ruleWeights: [1] },

  // TA0010 Exfiltration
  { id: 'T1041', name: 'Exfiltration Over C2 Channel', tacticId: 'TA0010', description: 'Transmitting staged archives outbound over the active C2 HTTPS beacon.', platforms: ['Windows', 'Linux'], vector: [0.6, 0.7, 0.75, 0.95], ruleWeights: [1, 1] },
  { id: 'T1048', name: 'Exfiltration Over Alternative Protocol', tacticId: 'TA0010', description: 'Transferring data over DNS tunneling or unapproved outbound channels.', platforms: ['Windows', 'Linux'], vector: [0.5, 0.6, 0.65, 0.85], ruleWeights: [1] },

  // TA0040 Impact
  { id: 'T1486', name: 'Data Encrypted for Impact', tacticId: 'TA0040', description: 'Encrypting critical business files to disrupt availability.', platforms: ['Windows', 'Linux'], vector: [0.2, 0.7, 0.8, 0.98], ruleWeights: [1, 1, 1] },
  { id: 'T1490', name: 'Inhibit System Recovery', tacticId: 'TA0040', description: 'Deleting Volume Shadow Copies and backup catalogs prior to encryption.', platforms: ['Windows', 'Linux'], vector: [0.2, 0.6, 0.85, 0.95], ruleWeights: [1, 1] },
];
