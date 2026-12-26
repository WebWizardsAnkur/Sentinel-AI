export type DataMode = 'live' | 'demo';

export type AuditCategoryId =
  | 'access_control'
  | 'password_auth'
  | 'data_protection'
  | 'logging_monitoring'
  | 'time_sync'
  | 'data_retention'
  | 'network_config'
  | 'processor_inventory';

export const AUDIT_CATEGORIES: Array<{
  id: AuditCategoryId;
  label: string;
  shortLabel: string;
  description: string;
}> = [
  {
    id: 'access_control',
    label: 'Access Control',
    shortLabel: 'Access',
    description: 'MFA enforcement, RBAC, least-privilege IAM policies, public storage restrictions, and dormant account governance.',
  },
  {
    id: 'password_auth',
    label: 'Password & Authentication Policies',
    shortLabel: 'Auth',
    description: 'Minimum password length, lockout thresholds, session timeouts, and token/API key rotation cadence.',
  },
  {
    id: 'data_protection',
    label: 'Data Protection',
    shortLabel: 'Encryption',
    description: 'Encryption at rest, TLS transport configuration, KMS key rotation, and backup integrity safeguards.',
  },
  {
    id: 'logging_monitoring',
    label: 'Logging & Monitoring',
    shortLabel: 'Logging',
    description: 'Security audit logging, rolling 180-day CERT-In retention, centralized immutable storage, and alert triggers.',
  },
  {
    id: 'time_sync',
    label: 'Time Synchronization',
    shortLabel: 'Time Sync',
    description: 'NTP activation, synchronization with authoritative Indian/stratum NTP sources, and acceptable clock drift.',
  },
  {
    id: 'data_retention',
    label: 'Data Retention',
    shortLabel: 'Retention',
    description: 'Documented retention windows, automated erasure upon purpose completion, and PII minimization policies.',
  },
  {
    id: 'network_config',
    label: 'Network Configuration',
    shortLabel: 'Network',
    description: 'Default-deny inbound rules, SSH/RDP exposure checks, database port isolation, and WAF/segmentation posture.',
  },
  {
    id: 'processor_inventory',
    label: 'Processor & Third-Party Inventory',
    shortLabel: 'Processors',
    description: 'Data processor registry completeness, executed DPAs, cross-border hosting regions, and vendor security reviews.',
  },
];

export type Severity = 'Critical' | 'High' | 'Medium' | 'Low';

export type RuleOutcome =
  | 'pass'
  | 'fail'
  | 'partial'
  | 'insufficient_evidence'
  | 'not_applicable';

export type ComplianceStatus =
  | 'Compliant'
  | 'Non-compliant'
  | 'Partially compliant'
  | 'Insufficient evidence'
  | 'Not applicable';

export type RemediationStatus =
  | 'Open'
  | 'In progress'
  | 'Resolved'
  | 'Accepted risk';

export type FrameworkId = 'DPDP_ACT_2023' | 'DPDP_RULES' | 'CERT_IN_2022';

export type ConfidenceLevel = 'High' | 'Medium' | 'Low';

export interface OrganizationProfile {
  name: string;
  industry: string;
  country: string;
  dpoName: string;
  dpoEmail: string;
  scopeNotes: string;
  updatedAt: string;
}

export interface AssetRecord {
  id: string;
  name: string;
  type: 'Cloud Account' | 'Server / Host' | 'Database' | 'Identity Provider' | 'Storage Bucket' | 'Network Gateway' | 'Third-Party Processor' | 'Application Service';
  environment: 'Production' | 'Staging' | 'Development' | 'Corporate';
  owner: string;
  sourceFile?: string;
  lastAssessedAt: string;
  riskLevel: Severity | 'Unknown';
}

export interface ParsedConfigFile {
  id: string;
  fileName: string;
  fileType: 'json' | 'csv' | 'txt';
  sizeBytes: number;
  uploadedAt: string;
  /** Flattened normalized key-value map using safe lowercase dot paths */
  fields: Record<string, string | number | boolean | null>;
  /** Raw parsed row previews for review table */
  previewRows: Array<{ key: string; value: string; source: string }>;
  /** Raw untrusted text snippet truncated safely for audit trace */
  sanitizedExcerpt: string;
  detectedCategories: AuditCategoryId[];
  parseWarnings: string[];
  /** Flags suspicious prompt-injection-like text inside uploaded files */
  untrustedInputFlags: string[];
  /** Asset names optionally inferred from table/config */
  inferredAssets: Array<{
    name: string;
    type: AssetRecord['type'];
    environment: AssetRecord['environment'];
  }>;
}

export interface EvidenceItem {
  field: string;
  value: string;
  sourceFile: string;
  note?: string;
}

export interface AuditRuleDefinition {
  id: string;
  name: string;
  category: AuditCategoryId;
  description: string;
  inputFields: string[];
  severity: Severity;
  defaultImpact: string;
  remediationGuidance: string;
  regulatoryRefs: string[];
  evidenceRequirement: string;
  confidence: ConfidenceLevel;
}

export interface FindingRecord {
  id: string;
  auditId: string;
  ruleId: string;
  title: string;
  category: AuditCategoryId;
  description: string;
  outcome: RuleOutcome;
  severity: Severity;
  confidence: ConfidenceLevel;
  evidence: EvidenceItem[];
  potentialImpact: string;
  recommendedRemediation: string;
  regulatoryControls: string[];
  evidenceRequirement: string;
  isDemo: boolean;
  /** Optional cached AI explanation generated by Gemini */
  aiExplanation?: AIExplanation;
}

export interface AIExplanation {
  summary: string;
  plainLanguageRisk: string;
  contextualRemediation: string[];
  relatedFindingIds: string[];
  verificationSteps: string[];
  caveats: string;
  generatedAt: string;
  model: string;
}

export interface AIExecutiveSummary {
  overview: string;
  keyThemes: string[];
  priorityActions: Array<{
    priority: number;
    title: string;
    rationale: string;
    relatedControl: string;
  }>;
  crossFindingRelationships: string[];
  evidenceLimitations: string;
  generatedAt: string;
  model: string;
}

export interface ComplianceControlDefinition {
  id: string;
  framework: FrameworkId;
  frameworkLabel: string;
  reference: string;
  name: string;
  requirementSummary: string;
  evidenceRequired: string;
  mappedRuleIds: string[];
  recommendedAction: string;
}

export interface ComplianceEvaluation {
  controlId: string;
  framework: FrameworkId;
  frameworkLabel: string;
  reference: string;
  name: string;
  requirementSummary: string;
  evidenceRequired: string;
  status: ComplianceStatus;
  identifiedGap: string;
  recommendedAction: string;
  linkedFindingIds: string[];
  assessedRulesCount: number;
  passedRulesCount: number;
  failedRulesCount: number;
  insufficientEvidenceCount: number;
}

export interface RemediationHistoryEntry {
  id: string;
  timestamp: string;
  field: 'status' | 'owner' | 'dueDate' | 'priority' | 'notes' | 'created';
  previousValue: string;
  newValue: string;
  note?: string;
}

export interface RemediationRecord {
  findingId: string;
  auditId: string;
  priority: Severity;
  suggestedAction: string;
  owner: string;
  status: RemediationStatus;
  dueDate: string;
  resolutionNotes: string;
  updatedAt: string;
  history: RemediationHistoryEntry[];
}

export interface AuditMetrics {
  totalAssetsAssessed: number;
  totalRulesEvaluated: number;
  rulesPassed: number;
  rulesFailed: number;
  rulesPartial: number;
  rulesInsufficientEvidence: number;
  rulesNotApplicable: number;
  criticalCount: number;
  highCount: number;
  mediumCount: number;
  lowCount: number;
  /** Weighted technical posture score (0–100) computed solely from assessed rules (excludes insufficient evidence) */
  technicalPostureScore: number | null;
  /** Percentage of applicable rules with sufficient evidence to evaluate */
  evidenceCoveragePercent: number;
  complianceCounts: Record<ComplianceStatus, number>;
  categoryBreakdown: Array<{
    category: AuditCategoryId;
    label: string;
    passed: number;
    failed: number;
    partial: number;
    insufficientEvidence: number;
  }>;
  frameworkBreakdown: Array<{
    framework: FrameworkId;
    label: string;
    compliant: number;
    partial: number;
    nonCompliant: number;
    insufficientEvidence: number;
    notApplicable: number;
  }>;
}

export interface AuditRun {
  id: string;
  title: string;
  createdAt: string;
  isDemo: boolean;
  organizationSnapshot: OrganizationProfile;
  scopeDescription: string;
  selectedCategories: AuditCategoryId[];
  files: Array<{
    id: string;
    fileName: string;
    fileType: 'json' | 'csv' | 'txt';
    sizeBytes: number;
    fieldCount: number;
    untrustedInputFlags: string[];
    parseWarnings: string[];
  }>;
  findings: FindingRecord[];
  /** All rule evaluations including passing and insufficient_evidence for full transparency */
  ruleResults: FindingRecord[];
  complianceEvaluations: ComplianceEvaluation[];
  metrics: AuditMetrics;
  aiExecutiveSummary?: AIExecutiveSummary;
}

export interface AuditReportSnapshot {
  id: string;
  auditId: string;
  auditTitle: string;
  organizationName: string;
  generatedAt: string;
  isDemo: boolean;
  formatSummary: string;
  criticalCount: number;
  highCount: number;
  technicalPostureScore: number | null;
  evidenceCoveragePercent: number;
}

export interface WorkspaceStoreSlice {
  organization: OrganizationProfile;
  assets: AssetRecord[];
  audits: AuditRun[];
  remediations: Record<string, RemediationRecord>;
  reports: AuditReportSnapshot[];
}

export interface SentinelDatabase {
  version: number;
  live: WorkspaceStoreSlice;
  demo: WorkspaceStoreSlice;
}
