import type { ComplianceControlDefinition } from './types';

export const COMPLIANCE_CONTROLS: ComplianceControlDefinition[] = [
  // DPDP Act, 2023
  {
    id: 'DPDP-ACT-8-5',
    framework: 'DPDP_ACT_2023',
    frameworkLabel: 'DPDP Act, 2023',
    reference: 'Section 8(5)',
    name: 'Reasonable Security Safeguards',
    requirementSummary:
      'A Data Fiduciary must protect personal data in its possession or control, including processing performed by a Data Processor, by implementing reasonable security safeguards to prevent personal data breaches.',
    evidenceRequired:
      'Evidence of access controls (MFA, least privilege), encryption at rest and in transit, network isolation, and authentication hardening.',
    mappedRuleIds: ['AC-001', 'AC-002', 'AC-003', 'AC-004', 'DP-001', 'DP-002', 'NW-001', 'NW-002', 'NW-003'],
    recommendedAction:
      'Remediate all critical access, encryption, and exposed network configurations; establish periodic safeguard reviews covering both primary systems and processors.',
  },
  {
    id: 'DPDP-ACT-8-2',
    framework: 'DPDP_ACT_2023',
    frameworkLabel: 'DPDP Act, 2023',
    reference: 'Section 8(2)',
    name: 'Valid Contract with Data Processors',
    requirementSummary:
      'A Data Fiduciary may engage, appoint, or involve a Data Processor to process personal data only under a valid contract establishing technical and privacy obligations.',
    evidenceRequired:
      'Up-to-date processor inventory detailing vendor names, processing purpose, executed Data Processing Agreements (DPAs), and security review dates.',
    mappedRuleIds: ['PR-001', 'PR-002', 'PR-004'],
    recommendedAction:
      'Maintain a complete registry of all third-party processors and verify executed DPAs specifying breach intimation and safeguard duties.',
  },
  {
    id: 'DPDP-ACT-8-6',
    framework: 'DPDP_ACT_2023',
    frameworkLabel: 'DPDP Act, 2023',
    reference: 'Section 8(6)',
    name: 'Personal Data Breach Detection & Readiness',
    requirementSummary:
      'In the event of a personal data breach, the Data Fiduciary must notify the Data Protection Board of India and each affected Data Principal in the prescribed form and manner.',
    evidenceRequired:
      'Centralized security audit logging, tamper-evident log retention, and active alerting for anomalous authentication or unauthorized access events.',
    mappedRuleIds: ['LM-001', 'LM-003', 'LM-004'],
    recommendedAction:
      'Enable automated breach-detection alerting, centralized immutable logging, and documented escalation runbooks for rapid intimation.',
  },
  {
    id: 'DPDP-ACT-8-7',
    framework: 'DPDP_ACT_2023',
    frameworkLabel: 'DPDP Act, 2023',
    reference: 'Section 8(7)',
    name: 'Purpose-Bound Retention & Erasure',
    requirementSummary:
      'Personal data must be erased as soon as the specified purpose is no longer being served or consent is withdrawn, unless retention is required under law.',
    evidenceRequired:
      'Configured retention windows, automated erasure/deletion workflows, and PII minimization or anonymization rules.',
    mappedRuleIds: ['DR-001', 'DR-002', 'DR-003'],
    recommendedAction:
      'Enforce explicit retention periods per data category and automate scheduled erasure upon expiry or consent withdrawal.',
  },
  {
    id: 'DPDP-ACT-16',
    framework: 'DPDP_ACT_2023',
    frameworkLabel: 'DPDP Act, 2023',
    reference: 'Section 16',
    name: 'Cross-Border Personal Data Transfers',
    requirementSummary:
      'Personal data transfers outside India must comply with Central Government restrictions and applicable sectoral localization requirements.',
    evidenceRequired:
      'Processor and cloud hosting region records confirming data residency and cross-border transfer approvals.',
    mappedRuleIds: ['PR-003'],
    recommendedAction:
      'Document hosting regions for every processor and storage asset, flagging unapproved or undocumented cross-border processing.',
  },

  // DPDP Rules & Notifications
  {
    id: 'DPDP-RULE-6A',
    framework: 'DPDP_RULES',
    frameworkLabel: 'DPDP Rules',
    reference: 'Rule 6(1)(a)–(b)',
    name: 'Encryption, Obfuscation & Access Control Measures',
    requirementSummary:
      'Reasonable safeguards include securing personal data through appropriate encryption, obfuscation, masking, or virtual tokens alongside strict access control to computer resources.',
    evidenceRequired:
      'Storage/database encryption status, TLS version configuration, KMS key rotation policy, MFA enforcement, and password/session controls.',
    mappedRuleIds: ['DP-001', 'DP-002', 'DP-003', 'AC-001', 'PA-001', 'PA-002', 'PA-003', 'PA-004'],
    recommendedAction:
      'Enforce AES-256 encryption at rest, TLS 1.2+ in transit, MFA for all privileged accounts, and strict credential rotation policies.',
  },
  {
    id: 'DPDP-RULE-6C',
    framework: 'DPDP_RULES',
    frameworkLabel: 'DPDP Rules',
    reference: 'Rule 6(1)(c)–(e)',
    name: 'Visibility Logs, Continuity Backups & Recovery',
    requirementSummary:
      'Organizations must maintain visibility into access to personal data through appropriate logs, monitoring, and backup continuity mechanisms to support recovery and breach investigation.',
    evidenceRequired:
      'Audit log activation, centralized log storage, encrypted backups with periodic restore testing, and dormant account reviews.',
    mappedRuleIds: ['LM-001', 'LM-003', 'DP-004', 'AC-005'],
    recommendedAction:
      'Verify encrypted backups with tested restoration procedures, disable stale accounts, and forward access logs to an immutable SIEM.',
  },
  {
    id: 'DPDP-RULE-8',
    framework: 'DPDP_RULES',
    frameworkLabel: 'DPDP Rules',
    reference: 'Rule 8',
    name: 'Data Retention Schedules & Erasure Governance',
    requirementSummary:
      'Data Fiduciaries must erase personal data once the defined inactivity or legal retention period lapses, while preserving minimal compliance logs where required by law.',
    evidenceRequired:
      'Explicit retention policy configuration, automated deletion flags, and anonymization policies for analytical datasets.',
    mappedRuleIds: ['DR-001', 'DR-002', 'DR-003'],
    recommendedAction:
      'Establish automated deletion jobs aligned to purpose completion and verify backups honor statutory retention caps.',
  },
  {
    id: 'DPDP-RULE-10',
    framework: 'DPDP_RULES',
    frameworkLabel: 'DPDP Rules',
    reference: 'Rule 6(1)(f) & Processor Duties',
    name: 'Third-Party Technical Safeguard Flow-Down',
    requirementSummary:
      'Contracts with Data Processors must incorporate corresponding technical safeguards, security assessment cadence, and breach reporting obligations.',
    evidenceRequired:
      'Processor inventory records confirming DPA execution, annual security review status, and geographic hosting disclosure.',
    mappedRuleIds: ['PR-001', 'PR-002', 'PR-003', 'PR-004'],
    recommendedAction:
      'Require annual security attestations and contractual security schedules from all third-party processors handling personal data.',
  },

  // CERT-In Directions, 2022
  {
    id: 'CERTIN-DIR-I',
    framework: 'CERT_IN_2022',
    frameworkLabel: 'CERT-In Directions, 2022',
    reference: 'Direction (i)',
    name: 'ICT System Clock Synchronization',
    requirementSummary:
      'All service providers, intermediaries, data centres, body corporates, and government organizations must synchronize ICT system clocks with Network Time Protocol (NTP) servers of NPL or NIC (or accurate synchronized sources).',
    evidenceRequired:
      'NTP enabled status, configured NTP server hostnames (e.g., time.nplindia.in, samay1.nic.in), and measured clock drift.',
    mappedRuleIds: ['TS-001', 'TS-002', 'TS-003'],
    recommendedAction:
      'Enable NTP across all ICT infrastructure referencing NPL/NIC authoritative time sources and alert on clock drift exceeding 500ms.',
  },
  {
    id: 'CERTIN-DIR-IV',
    framework: 'CERT_IN_2022',
    frameworkLabel: 'CERT-In Directions, 2022',
    reference: 'Direction (iv)',
    name: '180-Day ICT System Log Retention in India',
    requirementSummary:
      'Organizations must enable logs of all ICT systems and maintain them securely for a rolling period of 180 days within Indian jurisdiction, ready to be provided during incident response.',
    evidenceRequired:
      'Audit logging enabled flag, configured log retention days (>= 180), centralized immutable storage, and log storage region.',
    mappedRuleIds: ['LM-001', 'LM-002', 'LM-003'],
    recommendedAction:
      'Extend ICT and authentication log retention to at least 180 rolling days in tamper-evident storage hosted within Indian jurisdiction.',
  },
  {
    id: 'CERTIN-DIR-II',
    framework: 'CERT_IN_2022',
    frameworkLabel: 'CERT-In Directions, 2022',
    reference: 'Direction (ii)',
    name: 'Cyber Incident Detection & 6-Hour Reporting Readiness',
    requirementSummary:
      'Specified cyber incidents must be reported to CERT-In within 6 hours of noticing or being brought to notice, requiring timely automated alerting and accurate timestamp correlation.',
    evidenceRequired:
      'Failed-login and anomaly alerting enabled, centralized log correlation, and synchronized system clocks.',
    mappedRuleIds: ['LM-004', 'TS-001', 'NW-004'],
    recommendedAction:
      'Configure real-time security alerting pipelines and network edge monitoring to support incident triage within the 6-hour statutory window.',
  },
  {
    id: 'CERTIN-DIR-V',
    framework: 'CERT_IN_2022',
    frameworkLabel: 'CERT-In Directions, 2022',
    reference: 'Direction (v)',
    name: 'Perimeter Exposure & Service Hardening',
    requirementSummary:
      'Infrastructure facing public networks should enforce strict ingress controls to reduce exposure to targeted intrusions, credential abuse, and unauthorized scanning.',
    evidenceRequired:
      'Firewall default-deny policies, restricted SSH/RDP administration ranges, closed public database ports, and WAF/network segmentation flags.',
    mappedRuleIds: ['NW-001', 'NW-002', 'NW-003', 'NW-004', 'AC-004'],
    recommendedAction:
      'Remove open 0.0.0.0/0 administrative and database rules, enable default-deny firewall policies, and route public services through managed WAF/VPN controls.',
  },
];

export const FRAMEWORK_LABELS: Record<string, string> = {
  DPDP_ACT_2023: 'DPDP Act, 2023',
  DPDP_RULES: 'DPDP Rules',
  CERT_IN_2022: 'CERT-In Directions, 2022',
};

export const LEGAL_ASSESSMENT_NOTICE =
  'Technical configuration assessments evaluate evidence solely from uploaded configuration snapshots against deterministic security rules. Sentinel AI does not perform formal legal certification, penetration testing, or statutory compliance sign-off under the DPDP Act, 2023 or CERT-In Directions, 2022. Consult qualified legal counsel and accredited auditors for formal compliance attestation.';
