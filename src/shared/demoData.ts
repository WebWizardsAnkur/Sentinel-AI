import { parseConfigContent } from './parsers';
import { runDeterministicAudit } from './rules';
import { AUDIT_CATEGORIES } from './types';
import type {
  AssetRecord,
  OrganizationProfile,
  ParsedConfigFile,
  RemediationRecord,
  WorkspaceStoreSlice,
} from './types';

export const DEMO_ORGANIZATION: OrganizationProfile = {
  name: 'Meridian FinServe Pvt. Ltd.',
  industry: 'Digital Lending & Payments (Demonstration)',
  country: 'India',
  dpoName: 'Ananya Deshmukh (Sample)',
  dpoEmail: 'privacy-demo@meridianfinserve.example',
  scopeNotes:
    'Demonstration environment containing realistic, synthetic configuration snapshots for a mid-sized fintech cloud platform. All findings below are computed live by the deterministic Sentinel AI rule engine against these sample files.',
  updatedAt: '2026-12-20T09:30:00.000Z',
};

export const SAMPLE_CONFIG_FILES: Array<{ fileName: string; content: string }> = [
  {
    fileName: 'iam_and_auth_snapshot.json',
    content: JSON.stringify(
      {
        account_name: 'meridian-prod-aws',
        identity: {
          mfa_enabled: 'admin_only',
          rbac_enabled: true,
          default_user_role: 'standard_analyst',
          wildcard_policies: true,
          wildcard_policy_count: 3,
          dormant_accounts_count: 7,
        },
        authentication: {
          password_min_length: 10,
          account_lockout_enabled: true,
          lockout_threshold: 8,
          session_timeout_minutes: 45,
          api_key_rotation_days: 150,
        },
        storage: {
          block_public_access: false,
          public_buckets_count: 1,
          encryption_at_rest: true,
          at_rest_cipher: 'AES-256',
          backup_encrypted: true,
          backup_restore_tested: false,
        },
      },
      null,
      2
    ),
  },
  {
    fileName: 'infra_network_logging.txt',
    content: `# Meridian FinServe Production Infrastructure Export (DEMONSTRATION DATA)
[host]
hostname = prod-app-ap-south-1a

[network]
firewall_default_deny = true
ssh_allowed_cidr = 0.0.0.0/0
rdp_allowed_cidr = 10.24.0.0/16
db_publicly_accessible = true
exposed_ports = 443, 5432, 22
waf_enabled = true
vpc_segmentation = false

[transport]
min_tls_version = TLS 1.2
encryption_in_transit = true

[logging]
audit_logging_enabled = true
log_retention_days = 90
centralized_logging = true
immutable_logs = false
log_storage_region = ap-south-1
failed_login_alerts = true

[time_sync]
ntp_enabled = true
ntp_server = pool.ntp.org
max_clock_drift_ms = 680
`,
  },
  {
    fileName: 'third_party_processors.csv',
    content: `processor_name,purpose,data_region,dpa_signed,security_review_status
RazorLink Payments,Payment settlement,ap-south-1 (India),true,completed
CloudVault Backup India,Archive backups,ap-south-2 (India),true,completed
MailPulse Global,Transactional email,us-east-1 (USA),false,pending
InsightBI Analytics,Behavioral analytics,eu-west-1 (Ireland),true,overdue`,
  },
];

export const DOWNLOADABLE_SAMPLE_TEMPLATES: Record<'json' | 'csv' | 'txt', { fileName: string; content: string }> = {
  json: {
    fileName: 'sample-security-config.json',
    content: JSON.stringify(
      {
        account_name: 'acme-cloud-prod',
        mfa_enabled: true,
        rbac_enabled: true,
        default_user_role: 'viewer',
        wildcard_policies: false,
        block_public_access: true,
        password_min_length: 14,
        account_lockout_enabled: true,
        lockout_threshold: 5,
        session_timeout_minutes: 20,
        api_key_rotation_days: 90,
        encryption_at_rest: true,
        at_rest_cipher: 'AES-256',
        min_tls_version: 'TLS 1.3',
        kms_key_rotation: true,
        backup_encrypted: true,
        backup_restore_tested: true,
        data_retention_days: 730,
        auto_erasure_enabled: true,
        pii_anonymization: true,
      },
      null,
      2
    ),
  },
  txt: {
    fileName: 'sample-host-network.txt',
    content: `# Replace with your real configuration snapshot before uploading
hostname = prod-gateway-01
firewall_default_deny = true
ssh_allowed_cidr = 10.0.0.0/8
db_publicly_accessible = false
waf_enabled = true
vpc_segmentation = true
audit_logging_enabled = true
log_retention_days = 180
centralized_logging = true
immutable_logs = true
log_storage_region = ap-south-1
failed_login_alerts = true
ntp_enabled = true
ntp_server = time.nplindia.in
max_clock_drift_ms = 42
`,
  },
  csv: {
    fileName: 'sample-processors.csv',
    content: `processor_name,purpose,data_region,dpa_signed,security_review_status
ExamplePay India,Billing processing,ap-south-1 (India),true,completed
ExampleCloud Vault,Disaster recovery,ap-south-2 (India),true,pending`,
  },
};

export function createInitialDemoWorkspace(): WorkspaceStoreSlice {
  const parsedFiles: ParsedConfigFile[] = [];
  for (let i = 0; i < SAMPLE_CONFIG_FILES.length; i++) {
    const sample = SAMPLE_CONFIG_FILES[i];
    const res = parseConfigContent(sample.fileName, sample.content, `demo-file-${i + 1}`);
    if (res.parsed) parsedFiles.push(res.parsed);
  }

  const assets: AssetRecord[] = [
    {
      id: 'demo-asset-1',
      name: 'meridian-prod-aws',
      type: 'Cloud Account',
      environment: 'Production',
      owner: 'Cloud Platform Team',
      sourceFile: 'iam_and_auth_snapshot.json',
      lastAssessedAt: '2026-12-20T09:30:00.000Z',
      riskLevel: 'Critical',
    },
    {
      id: 'demo-asset-2',
      name: 'prod-app-ap-south-1a',
      type: 'Server / Host',
      environment: 'Production',
      owner: 'Infrastructure Ops',
      sourceFile: 'infra_network_logging.txt',
      lastAssessedAt: '2026-12-20T09:30:00.000Z',
      riskLevel: 'Critical',
    },
    {
      id: 'demo-asset-3',
      name: 'prod-postgres-primary',
      type: 'Database',
      environment: 'Production',
      owner: 'Data Engineering',
      sourceFile: 'infra_network_logging.txt',
      lastAssessedAt: '2026-12-20T09:30:00.000Z',
      riskLevel: 'Critical',
    },
    {
      id: 'demo-asset-4',
      name: 'MailPulse Global',
      type: 'Third-Party Processor',
      environment: 'Production',
      owner: 'Procurement & Legal',
      sourceFile: 'third_party_processors.csv',
      lastAssessedAt: '2026-12-20T09:30:00.000Z',
      riskLevel: 'High',
    },
    {
      id: 'demo-asset-5',
      name: 'InsightBI Analytics',
      type: 'Third-Party Processor',
      environment: 'Production',
      owner: 'Data Governance',
      sourceFile: 'third_party_processors.csv',
      lastAssessedAt: '2026-12-20T09:30:00.000Z',
      riskLevel: 'Medium',
    },
  ];

  const audit = runDeterministicAudit({
    auditId: 'AUD-DEMO-2026-01',
    title: 'Q4 2026 Production Baseline & DPDP Readiness Audit (DEMO)',
    organization: DEMO_ORGANIZATION,
    scopeDescription:
      'Production IAM/Auth, infrastructure network, logging/NTP, and third-party data processor snapshots. Note: data retention fields (DR-001 to DR-003) and KMS rotation (DP-003) were intentionally omitted in sample exports to demonstrate Insufficient Evidence handling.',
    selectedCategories: AUDIT_CATEGORIES.map((c) => c.id),
    files: parsedFiles,
    assets,
    isDemo: true,
  });

  // Backdate nicely to match demo organization timestamp
  audit.createdAt = '2026-12-20T09:42:00.000Z';

  const remediations: Record<string, RemediationRecord> = {};
  audit.findings.forEach((f, idx) => {
    const isResolvedExample = idx === audit.findings.length - 1;
    const isInProgressExample = idx === 0 || idx === 3;
    const status = isResolvedExample
      ? 'Resolved'
      : isInProgressExample
        ? 'In progress'
        : 'Open';
    const owner =
      f.category === 'network_config' || f.category === 'time_sync'
        ? 'Rohan Kulkarni (SecOps)'
        : f.category === 'processor_inventory'
          ? 'Meera Nair (Legal & Privacy)'
          : 'Karthik Iyer (Platform Eng)';
    remediations[f.id] = {
      findingId: f.id,
      auditId: audit.id,
      priority: f.severity,
      suggestedAction: f.recommendedRemediation,
      owner,
      status,
      dueDate: f.severity === 'Critical' ? '2027-01-05' : f.severity === 'High' ? '2027-01-18' : '2027-02-01',
      resolutionNotes: isInProgressExample
        ? 'Change ticket opened with infrastructure owner; awaiting maintenance window approval.'
        : isResolvedExample
          ? 'Verified in staging configuration and scheduled for next production release.'
          : '',
      updatedAt: '2026-12-21T11:15:00.000Z',
      history: [
        {
          id: `hist-init-${f.id}`,
          timestamp: '2026-12-20T09:42:00.000Z',
          field: 'created',
          previousValue: '',
          newValue: 'Open',
          note: `Auto-created from audit ${audit.id}`,
        },
        ...(status !== 'Open'
          ? [
              {
                id: `hist-upd-${f.id}`,
                timestamp: '2026-12-21T11:15:00.000Z',
                field: 'status' as const,
                previousValue: 'Open',
                newValue: status,
                note: isInProgressExample
                  ? 'Triaged during weekly security review.'
                  : 'Remediated and verified.',
              },
            ]
          : []),
      ],
    };
  });

  return {
    organization: DEMO_ORGANIZATION,
    assets,
    audits: [audit],
    remediations,
    reports: [
      {
        id: 'RPT-DEMO-2026-01',
        auditId: audit.id,
        auditTitle: audit.title,
        organizationName: DEMO_ORGANIZATION.name,
        generatedAt: '2026-12-20T10:00:00.000Z',
        isDemo: true,
        formatSummary: 'PDF / CSV (Sample)',
        criticalCount: audit.metrics.criticalCount,
        highCount: audit.metrics.highCount,
        technicalPostureScore: audit.metrics.technicalPostureScore,
        evidenceCoveragePercent: audit.metrics.evidenceCoveragePercent,
      },
    ],
  };
}
