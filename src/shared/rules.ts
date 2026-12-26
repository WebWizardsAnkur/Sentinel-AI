import { AUDIT_CATEGORIES } from './types';
import type {
  AssetRecord,
  AuditCategoryId,
  AuditMetrics,
  AuditRuleDefinition,
  AuditRun,
  ComplianceEvaluation,
  ComplianceStatus,
  ConfidenceLevel,
  EvidenceItem,
  FindingRecord,
  FrameworkId,
  OrganizationProfile,
  ParsedConfigFile,
  RuleOutcome,
  Severity,
} from './types';
import { COMPLIANCE_CONTROLS, FRAMEWORK_LABELS } from './frameworks';

interface FieldLookupResult {
  key: string;
  value: string | number | boolean | null;
  sourceFile: string;
}

interface RuleEvalContext {
  files: ParsedConfigFile[];
  allEntries: FieldLookupResult[];
  findFirst: (aliases: string[]) => FieldLookupResult | undefined;
  findAll: (aliases: string[]) => FieldLookupResult[];
  findRowsWithKey: (columnAliases: string[]) => Array<{ rowPrefix: string; sourceFile: string; values: Record<string, string | number | boolean | null> }>;
}

interface RuleEvaluationOutput {
  outcome: RuleOutcome;
  severity?: Severity;
  confidence?: ConfidenceLevel;
  evidence: EvidenceItem[];
  message: string;
  impact?: string;
  remediation?: string;
}

interface ExecutableAuditRule extends AuditRuleDefinition {
  evaluate: (ctx: RuleEvalContext) => RuleEvaluationOutput;
}

function normalizeToken(s: string): string {
  return s.toLowerCase().replace(/[^a-z0-9]/g, '');
}

function buildContext(files: ParsedConfigFile[]): RuleEvalContext {
  const allEntries: FieldLookupResult[] = [];
  for (const file of files) {
    for (const [key, value] of Object.entries(file.fields)) {
      allEntries.push({ key, value, sourceFile: file.fileName });
    }
  }

  const findFirst = (aliases: string[]): FieldLookupResult | undefined => {
    const normAliases = aliases.map(normalizeToken);
    // Exact key or terminal segment match first
    for (const alias of normAliases) {
      const exact = allEntries.find((e) => normalizeToken(e.key) === alias);
      if (exact && exact.value !== null && exact.value !== '') return exact;
    }
    for (const alias of normAliases) {
      const tail = allEntries.find((e) => {
        const parts = e.key.split('.');
        return normalizeToken(parts[parts.length - 1]) === alias;
      });
      if (tail && tail.value !== null && tail.value !== '') return tail;
    }
    // Partial contains match for flattened nested keys
    for (const alias of normAliases) {
      const sub = allEntries.find((e) => normalizeToken(e.key).endsWith(alias));
      if (sub && sub.value !== null && sub.value !== '') return sub;
    }
    return undefined;
  };

  const findAll = (aliases: string[]): FieldLookupResult[] => {
    const normAliases = aliases.map(normalizeToken);
    return allEntries.filter((e) => {
      if (e.value === null || e.value === '') return false;
      const tail = normalizeToken(e.key.split('.').pop() ?? '');
      const full = normalizeToken(e.key);
      return normAliases.some((a) => tail === a || full.endsWith(a));
    });
  };

  const findRowsWithKey = (columnAliases: string[]) => {
    const normCols = columnAliases.map(normalizeToken);
    const groups = new Map<
      string,
      { rowPrefix: string; sourceFile: string; values: Record<string, string | number | boolean | null> }
    >();
    for (const e of allEntries) {
      const match = e.key.match(/^(.*\[\d+\])\.(.+)$/);
      if (!match) continue;
      const rowPrefix = `${e.sourceFile}::${match[1]}`;
      const colName = match[2];
      if (!groups.has(rowPrefix)) {
        groups.set(rowPrefix, { rowPrefix: match[1], sourceFile: e.sourceFile, values: {} });
      }
      groups.get(rowPrefix)!.values[colName] = e.value;
    }
    return Array.from(groups.values()).filter((g) =>
      Object.keys(g.values).some((k) => normCols.includes(normalizeToken(k)))
    );
  };

  return { files, allEntries, findFirst, findAll, findRowsWithKey };
}

function asBool(val: string | number | boolean | null | undefined): boolean | null {
  if (typeof val === 'boolean') return val;
  if (typeof val === 'number') return val === 1 ? true : val === 0 ? false : null;
  if (typeof val === 'string') {
    const s = val.trim().toLowerCase();
    if (['true', 'yes', 'enabled', 'on', 'active', 'required', 'enforced', 'strict'].includes(s)) return true;
    if (['false', 'no', 'disabled', 'off', 'inactive', 'optional', 'none', 'allow'].includes(s)) return false;
  }
  return null;
}

function asNumber(val: string | number | boolean | null | undefined): number | null {
  if (typeof val === 'number' && Number.isFinite(val)) return val;
  if (typeof val === 'string') {
    const m = val.match(/-?\d+(\.\d+)?/);
    if (m) return Number(m[0]);
  }
  return null;
}

function ev(entry: FieldLookupResult, note?: string): EvidenceItem {
  return {
    field: entry.key,
    value: String(entry.value),
    sourceFile: entry.sourceFile,
    note,
  };
}

function insufficient(fields: string[], label: string): RuleEvaluationOutput {
  return {
    outcome: 'insufficient_evidence',
    confidence: 'Low',
    evidence: [],
    message: `Insufficient evidence: none of the supported configuration fields (${fields.slice(0, 4).join(', ')}) were present in the uploaded snapshots for ${label}. Sentinel AI does not assume compliance or failure without evidence.`,
  };
}

export const AUDIT_RULES: ExecutableAuditRule[] = [
  // 1. ACCESS CONTROL
  {
    id: 'AC-001',
    name: 'Multi-Factor Authentication (MFA) Enforcement',
    category: 'access_control',
    description: 'Verifies that MFA is enforced for privileged and organizational user accounts.',
    inputFields: ['mfa_enabled', 'mfa_enforced', 'require_mfa', 'two_factor_enabled', 'admin_mfa'],
    severity: 'Critical',
    defaultImpact: 'Single-factor authentication significantly raises the likelihood of account takeover, credential stuffing, and unauthorized personal data exposure.',
    remediationGuidance: 'Enforce phishing-resistant MFA (FIDO2/WebAuthn or TOTP) across all administrator, cloud IAM, VPN, and production user accounts.',
    regulatoryRefs: ['DPDP-ACT-8-5', 'DPDP-RULE-6A'],
    evidenceRequirement: 'Identity provider or IAM configuration field specifying MFA enforcement state.',
    confidence: 'High',
    evaluate: (ctx) => {
      const f = ctx.findFirst(['mfa_enabled', 'mfa_enforced', 'require_mfa', 'two_factor_enabled', 'admin_mfa', 'mfa_status']);
      if (!f) return insufficient(['mfa_enabled', 'mfa_enforced', 'require_mfa'], 'MFA enforcement');
      const b = asBool(f.value);
      const str = String(f.value).toLowerCase();
      if (b === true || str === 'enforced' || str === 'all_users') {
        return { outcome: 'pass', evidence: [ev(f)], message: 'MFA is explicitly enforced according to uploaded configuration evidence.' };
      }
      if (str.includes('admin_only') || str.includes('partial') || str.includes('optional')) {
        return {
          outcome: 'partial',
          severity: 'High',
          evidence: [ev(f, 'Only partial/optional MFA coverage detected')],
          message: `MFA is only partially enforced (${String(f.value)}). Non-privileged accounts remain exposed to single-factor compromise.`,
        };
      }
      return {
        outcome: 'fail',
        severity: 'Critical',
        evidence: [ev(f)],
        message: `MFA is disabled or not enforced (${String(f.value)}).`,
      };
    },
  },
  {
    id: 'AC-002',
    name: 'Least-Privilege Role-Based Access Control (RBAC)',
    category: 'access_control',
    description: 'Checks whether RBAC / least-privilege authorization is enabled across systems.',
    inputFields: ['rbac_enabled', 'least_privilege', 'access_model', 'default_user_role'],
    severity: 'High',
    defaultImpact: 'Over-permissive default roles enable lateral movement and excessive personal data access by unauthorized personnel.',
    remediationGuidance: 'Implement strict RBAC with least-privilege scoping and quarterly access recertification reviews.',
    regulatoryRefs: ['DPDP-ACT-8-5'],
    evidenceRequirement: 'IAM or application configuration specifying RBAC enforcement or default role assignment.',
    confidence: 'High',
    evaluate: (ctx) => {
      const rbac = ctx.findFirst(['rbac_enabled', 'least_privilege', 'least_privilege_enforced']);
      const role = ctx.findFirst(['default_user_role', 'default_role']);
      if (!rbac && !role) return insufficient(['rbac_enabled', 'least_privilege', 'default_user_role'], 'RBAC / least privilege');
      const evidence: EvidenceItem[] = [];
      if (rbac) evidence.push(ev(rbac));
      if (role) evidence.push(ev(role));
      const rbacBool = rbac ? asBool(rbac.value) : null;
      const roleStr = role ? String(role.value).toLowerCase() : '';
      if (role && /(admin|owner|super|root|full)/.test(roleStr)) {
        return {
          outcome: 'fail',
          severity: 'Critical',
          evidence,
          message: `Default user role grants excessive privilege (${String(role.value)}).`,
        };
      }
      if (rbacBool === false) {
        return { outcome: 'fail', severity: 'High', evidence, message: `RBAC / least-privilege control is disabled (${String(rbac?.value)}).` };
      }
      if (rbacBool === true) {
        return { outcome: 'pass', evidence, message: 'RBAC / least-privilege access control is enabled.' };
      }
      return { outcome: 'partial', severity: 'Medium', evidence, message: 'Default role appears non-privileged, but explicit RBAC enforcement flag was not supplied.' };
    },
  },
  {
    id: 'AC-003',
    name: 'Wildcard IAM / Over-Broad Permission Policies',
    category: 'access_control',
    description: 'Detects wildcard (*) administrative grants in IAM policies.',
    inputFields: ['wildcard_policies', 'allow_wildcard_iam', 'iam_wildcard_actions', 'admin_access_all'],
    severity: 'Critical',
    defaultImpact: 'Wildcard action or resource permissions grant unrestricted access if a single credential or role is compromised.',
    remediationGuidance: 'Replace wildcard (*) IAM actions and resources with explicitly scoped ARNs/resource lists aligned to service requirements.',
    regulatoryRefs: ['DPDP-ACT-8-5'],
    evidenceRequirement: 'Boolean or count field reporting wildcard IAM policies or policy action statements.',
    confidence: 'High',
    evaluate: (ctx) => {
      const flag = ctx.findFirst(['wildcard_policies', 'allow_wildcard_iam', 'iam_wildcard_actions', 'wildcard_permissions']);
      const count = ctx.findFirst(['wildcard_policy_count', 'overprivileged_roles_count']);
      if (!flag && !count) return insufficient(['wildcard_policies', 'allow_wildcard_iam', 'wildcard_policy_count'], 'wildcard IAM policies');
      const evidence: EvidenceItem[] = [];
      if (flag) evidence.push(ev(flag));
      if (count) evidence.push(ev(count));
      if (count && (asNumber(count.value) ?? 0) > 0) {
        return {
          outcome: 'fail',
          severity: 'Critical',
          evidence,
          message: `${String(count.value)} wildcard/over-privileged IAM policy statement(s) detected.`,
        };
      }
      const b = flag ? asBool(flag.value) : null;
      if (b === true) {
        return { outcome: 'fail', severity: 'Critical', evidence, message: 'Wildcard IAM permissions are enabled in the environment.' };
      }
      if (b === false || (count && asNumber(count.value) === 0)) {
        return { outcome: 'pass', evidence, message: 'No wildcard IAM permission grants were reported.' };
      }
      return insufficient(['wildcard_policies'], 'wildcard IAM policies');
    },
  },
  {
    id: 'AC-004',
    name: 'Public Storage & Unauthenticated Bucket Exposure',
    category: 'access_control',
    description: 'Identifies storage buckets or repositories configured with public read/write access.',
    inputFields: ['public_bucket_access', 'public_storage', 'block_public_access', 's3_public_read'],
    severity: 'Critical',
    defaultImpact: 'Publicly accessible storage containing personal data leads directly to mass data leakage and regulatory breach reporting obligations.',
    remediationGuidance: 'Enable account-level Block Public Access, disable public ACLs, and restrict storage reads via authenticated IAM policies or short-lived signed URLs.',
    regulatoryRefs: ['DPDP-ACT-8-5', 'CERTIN-DIR-V'],
    evidenceRequirement: 'Storage configuration indicating public access block state or public bucket count.',
    confidence: 'High',
    evaluate: (ctx) => {
      const block = ctx.findFirst(['block_public_access', 'public_access_blocked']);
      const pub = ctx.findFirst(['public_bucket_access', 'public_storage', 's3_public_read', 'public_buckets_count']);
      if (!block && !pub) return insufficient(['block_public_access', 'public_bucket_access', 'public_buckets_count'], 'public storage exposure');
      const evidence: EvidenceItem[] = [];
      if (block) evidence.push(ev(block));
      if (pub) evidence.push(ev(pub));
      if (pub && typeof pub.value === 'number' && pub.value > 0) {
        return { outcome: 'fail', severity: 'Critical', evidence, message: `${pub.value} storage bucket(s) reported with public exposure.` };
      }
      if (pub && asBool(pub.value) === true) {
        return { outcome: 'fail', severity: 'Critical', evidence, message: 'Public storage bucket access is enabled.' };
      }
      if (block && asBool(block.value) === false) {
        return { outcome: 'fail', severity: 'Critical', evidence, message: 'Account-level Block Public Access is disabled.' };
      }
      if ((block && asBool(block.value) === true) || (pub && (asBool(pub.value) === false || pub.value === 0))) {
        return { outcome: 'pass', evidence, message: 'Public storage exposure is blocked.' };
      }
      return insufficient(['block_public_access'], 'public storage exposure');
    },
  },
  {
    id: 'AC-005',
    name: 'Dormant Account Review & Deprovisioning',
    category: 'access_control',
    description: 'Verifies stale/inactive accounts are regularly reviewed and disabled.',
    inputFields: ['dormant_accounts_count', 'inactive_accounts_count', 'access_review_days', 'stale_account_policy'],
    severity: 'Medium',
    defaultImpact: 'Orphaned accounts belonging to former staff or contractors bypass offboarding and expand the insider/compromise surface.',
    remediationGuidance: 'Disable accounts inactive for more than 45–90 days and integrate automated HR offboarding revocation.',
    regulatoryRefs: ['DPDP-RULE-6C'],
    evidenceRequirement: 'Count of dormant accounts or access review cadence in days.',
    confidence: 'Medium',
    evaluate: (ctx) => {
      const dormant = ctx.findFirst(['dormant_accounts_count', 'inactive_accounts_count', 'stale_accounts']);
      const cadence = ctx.findFirst(['access_review_days', 'quarterly_access_review']);
      if (!dormant && !cadence) return insufficient(['dormant_accounts_count', 'access_review_days'], 'dormant account governance');
      const evidence: EvidenceItem[] = [];
      if (dormant) evidence.push(ev(dormant));
      if (cadence) evidence.push(ev(cadence));
      const dCount = dormant ? asNumber(dormant.value) : null;
      const days = cadence ? asNumber(cadence.value) : null;
      if (dCount !== null && dCount > 5) {
        return { outcome: 'fail', severity: 'High', evidence, message: `${dCount} dormant/inactive accounts remain active in directory inventory.` };
      }
      if (dCount !== null && dCount > 0) {
        return { outcome: 'partial', severity: 'Medium', evidence, message: `${dCount} dormant account(s) identified; immediate deprovisioning review recommended.` };
      }
      if (days !== null && days > 90) {
        return { outcome: 'partial', severity: 'Medium', evidence, message: `Access review interval (${days} days) exceeds the recommended 90-day quarterly baseline.` };
      }
      return { outcome: 'pass', evidence, message: 'Dormant accounts are controlled and/or review cadence meets quarterly baseline.' };
    },
  },

  // 2. PASSWORD & AUTHENTICATION
  {
    id: 'PA-001',
    name: 'Minimum Password Length Baseline',
    category: 'password_auth',
    description: 'Verifies password policies enforce at least 12 characters (with 14+ preferred for privileged accounts).',
    inputFields: ['password_min_length', 'min_password_length', 'pwd_min_len'],
    severity: 'High',
    defaultImpact: 'Short passwords are susceptible to rapid offline brute-force and credential guessing attacks.',
    remediationGuidance: 'Set minimum password length to at least 12 characters for standard users and 14+ characters for privileged accounts, aligned with passphrase guidance.',
    regulatoryRefs: ['DPDP-RULE-6A'],
    evidenceRequirement: 'Numeric minimum password length setting.',
    confidence: 'High',
    evaluate: (ctx) => {
      const f = ctx.findFirst(['password_min_length', 'min_password_length', 'pwd_min_len', 'min_length']);
      if (!f) return insufficient(['password_min_length', 'min_password_length'], 'minimum password length');
      const len = asNumber(f.value);
      if (len === null) return insufficient(['password_min_length'], 'minimum password length');
      if (len < 8) return { outcome: 'fail', severity: 'Critical', evidence: [ev(f)], message: `Minimum password length (${len}) is critically weak (below 8 characters).` };
      if (len < 12) return { outcome: 'fail', severity: 'High', evidence: [ev(f)], message: `Minimum password length (${len}) is below the recommended 12-character baseline.` };
      return { outcome: 'pass', evidence: [ev(f)], message: `Minimum password length (${len} characters) meets the 12-character enterprise baseline.` };
    },
  },
  {
    id: 'PA-002',
    name: 'Account Lockout & Brute-Force Protection',
    category: 'password_auth',
    description: 'Checks whether repeated failed sign-in attempts trigger temporary lockout or throttling.',
    inputFields: ['account_lockout_enabled', 'lockout_threshold', 'max_failed_attempts'],
    severity: 'High',
    defaultImpact: 'Absence of lockout or rate limiting allows automated password-spraying and brute-force attacks against user accounts.',
    remediationGuidance: 'Enable lockout or progressive throttling after 5–10 consecutive failed authentication attempts.',
    regulatoryRefs: ['DPDP-RULE-6A'],
    evidenceRequirement: 'Lockout enabled flag or numeric failed-attempt threshold.',
    confidence: 'High',
    evaluate: (ctx) => {
      const en = ctx.findFirst(['account_lockout_enabled', 'lockout_enabled', 'brute_force_protection']);
      const th = ctx.findFirst(['lockout_threshold', 'max_failed_attempts', 'failed_login_limit']);
      if (!en && !th) return insufficient(['account_lockout_enabled', 'lockout_threshold'], 'account lockout policy');
      const evidence: EvidenceItem[] = [];
      if (en) evidence.push(ev(en));
      if (th) evidence.push(ev(th));
      if (en && asBool(en.value) === false) {
        return { outcome: 'fail', severity: 'High', evidence, message: 'Account lockout / brute-force protection is disabled.' };
      }
      const attempts = th ? asNumber(th.value) : null;
      if (attempts !== null && attempts > 10) {
        return { outcome: 'partial', severity: 'Medium', evidence, message: `Lockout threshold (${attempts} attempts) is higher than the recommended 5–10 attempts.` };
      }
      return { outcome: 'pass', evidence, message: 'Account lockout protection is configured within recommended bounds.' };
    },
  },
  {
    id: 'PA-003',
    name: 'Idle Session Timeout Control',
    category: 'password_auth',
    description: 'Ensures interactive admin and application sessions expire promptly after inactivity.',
    inputFields: ['session_timeout_minutes', 'idle_timeout_minutes', 'session_expiry_minutes'],
    severity: 'Medium',
    defaultImpact: 'Excessively long idle sessions increase session-hijacking exposure on shared or unattended endpoints.',
    remediationGuidance: 'Configure interactive admin/application idle session timeout to 15–30 minutes (maximum 60 minutes for low-risk corporate portals).',
    regulatoryRefs: ['DPDP-RULE-6A'],
    evidenceRequirement: 'Session idle timeout value in minutes.',
    confidence: 'High',
    evaluate: (ctx) => {
      const f = ctx.findFirst(['session_timeout_minutes', 'idle_timeout_minutes', 'session_expiry_minutes', 'session_timeout']);
      if (!f) return insufficient(['session_timeout_minutes', 'idle_timeout_minutes'], 'session timeout');
      const mins = asNumber(f.value);
      if (mins === null) return insufficient(['session_timeout_minutes'], 'session timeout');
      if (mins === 0 || mins > 120) {
        return { outcome: 'fail', severity: 'High', evidence: [ev(f)], message: `Session timeout (${mins} min) is disabled or exceeds 2 hours.` };
      }
      if (mins > 30) {
        return { outcome: 'partial', severity: 'Medium', evidence: [ev(f)], message: `Session timeout (${mins} min) exceeds the preferred 30-minute threshold.` };
      }
      return { outcome: 'pass', evidence: [ev(f)], message: `Idle session timeout (${mins} min) meets recommended hygiene.` };
    },
  },
  {
    id: 'PA-004',
    name: 'API Key & Access Token Rotation Cadence',
    category: 'password_auth',
    description: 'Checks whether long-lived secrets, tokens, or API keys are rotated within 90 days.',
    inputFields: ['api_key_rotation_days', 'token_rotation_days', 'secret_rotation_enabled'],
    severity: 'Medium',
    defaultImpact: 'Static, non-rotating credentials remain valid indefinitely if leaked into repositories, tickets, or logs.',
    remediationGuidance: 'Automate rotation of API keys and service tokens every 90 days or migrate to short-lived federated workload identities.',
    regulatoryRefs: ['DPDP-RULE-6A'],
    evidenceRequirement: 'Token/API key rotation interval in days or automated rotation flag.',
    confidence: 'Medium',
    evaluate: (ctx) => {
      const daysF = ctx.findFirst(['api_key_rotation_days', 'token_rotation_days', 'key_rotation_days']);
      const enF = ctx.findFirst(['secret_rotation_enabled', 'auto_rotate_secrets']);
      if (!daysF && !enF) return insufficient(['api_key_rotation_days', 'secret_rotation_enabled'], 'token rotation');
      const evidence: EvidenceItem[] = [];
      if (daysF) evidence.push(ev(daysF));
      if (enF) evidence.push(ev(enF));
      const d = daysF ? asNumber(daysF.value) : null;
      if (enF && asBool(enF.value) === false) {
        return { outcome: 'fail', severity: 'High', evidence, message: 'Automated secret/API key rotation is disabled.' };
      }
      if (d !== null && d > 180) {
        return { outcome: 'fail', severity: 'High', evidence, message: `API key rotation cadence (${d} days) exceeds 180 days.` };
      }
      if (d !== null && d > 90) {
        return { outcome: 'partial', severity: 'Medium', evidence, message: `API key rotation cadence (${d} days) exceeds the recommended 90-day target.` };
      }
      return { outcome: 'pass', evidence, message: 'API key and token rotation cadence meets the 90-day benchmark.' };
    },
  },

  // 3. DATA PROTECTION
  {
    id: 'DP-001',
    name: 'Encryption at Rest for Databases & Storage',
    category: 'data_protection',
    description: 'Verifies personal data stores apply strong encryption at rest (e.g., AES-256).',
    inputFields: ['encryption_at_rest', 'storage_encryption', 'db_encryption_enabled', 'at_rest_cipher'],
    severity: 'Critical',
    defaultImpact: 'Unencrypted databases or storage volumes expose personal data directly if snapshots, backups, or physical media are accessed.',
    remediationGuidance: 'Enable AES-256 encryption at rest across all databases, object stores, block volumes, and snapshot exports using managed KMS keys.',
    regulatoryRefs: ['DPDP-ACT-8-5', 'DPDP-RULE-6A'],
    evidenceRequirement: 'Storage/database encryption status or cipher specification.',
    confidence: 'High',
    evaluate: (ctx) => {
      const f = ctx.findFirst(['encryption_at_rest', 'storage_encryption', 'db_encryption_enabled', 'at_rest_encrypted']);
      const cipher = ctx.findFirst(['at_rest_cipher', 'encryption_algorithm']);
      if (!f && !cipher) return insufficient(['encryption_at_rest', 'storage_encryption', 'db_encryption_enabled'], 'encryption at rest');
      const evidence: EvidenceItem[] = [];
      if (f) evidence.push(ev(f));
      if (cipher) evidence.push(ev(cipher));
      if (f && asBool(f.value) === false) {
        return { outcome: 'fail', severity: 'Critical', evidence, message: 'Encryption at rest is explicitly disabled.' };
      }
      if (cipher && /(des|rc4|none|plaintext)/i.test(String(cipher.value))) {
        return { outcome: 'fail', severity: 'Critical', evidence, message: `Weak or missing encryption cipher reported (${String(cipher.value)}).` };
      }
      if ((f && asBool(f.value) === true) || (cipher && /aes-?256|chacha20/i.test(String(cipher.value)))) {
        return { outcome: 'pass', evidence, message: 'Strong encryption at rest is configured.' };
      }
      return { outcome: 'partial', severity: 'Medium', evidence, message: 'Encryption flag provided without explicit strong cipher verification.' };
    },
  },
  {
    id: 'DP-002',
    name: 'Encryption in Transit (TLS 1.2 / 1.3)',
    category: 'data_protection',
    description: 'Verifies endpoints enforce TLS 1.2 or higher and disallow legacy SSL/TLS 1.0–1.1.',
    inputFields: ['tls_version', 'min_tls_version', 'encryption_in_transit', 'https_only'],
    severity: 'High',
    defaultImpact: 'Legacy TLS versions or plaintext HTTP expose personal data and session tokens to interception and downgrade attacks.',
    remediationGuidance: 'Configure load balancers, APIs, and database connections to enforce TLS 1.2 minimum (preferring TLS 1.3) and disable SSLv3, TLS 1.0, and TLS 1.1.',
    regulatoryRefs: ['DPDP-ACT-8-5', 'DPDP-RULE-6A'],
    evidenceRequirement: 'Minimum TLS version or HTTPS enforcement setting.',
    confidence: 'High',
    evaluate: (ctx) => {
      const tls = ctx.findFirst(['min_tls_version', 'tls_version', 'ssl_protocol']);
      const transit = ctx.findFirst(['encryption_in_transit', 'https_only', 'enforce_tls']);
      if (!tls && !transit) return insufficient(['min_tls_version', 'tls_version', 'encryption_in_transit'], 'TLS / encryption in transit');
      const evidence: EvidenceItem[] = [];
      if (tls) evidence.push(ev(tls));
      if (transit) evidence.push(ev(transit));
      if (transit && asBool(transit.value) === false) {
        return { outcome: 'fail', severity: 'Critical', evidence, message: 'Encryption in transit / HTTPS enforcement is disabled.' };
      }
      if (tls) {
        const s = String(tls.value).toLowerCase();
        if (/(ssl|1\.0|1\.1|http|none)/.test(s) && !/(1\.2|1\.3)/.test(s)) {
          return { outcome: 'fail', severity: 'High', evidence, message: `Deprecated transport protocol detected (${String(tls.value)}). TLS 1.2+ is required.` };
        }
        if (/(1\.2|1\.3)/.test(s)) {
          return { outcome: 'pass', evidence, message: `Transport layer enforces modern TLS (${String(tls.value)}).` };
        }
      }
      return { outcome: 'pass', evidence, message: 'Encryption in transit is enabled; confirm TLS 1.2+ cipher suite enforcement.' };
    },
  },
  {
    id: 'DP-003',
    name: 'KMS Cryptographic Key Rotation',
    category: 'data_protection',
    description: 'Verifies customer-managed encryption keys rotate annually or more frequently.',
    inputFields: ['kms_key_rotation', 'kms_rotation_days', 'cmk_rotation_enabled'],
    severity: 'Medium',
    defaultImpact: 'Unrotated master encryption keys increase the blast radius of any historical key compromise.',
    remediationGuidance: 'Enable automated 365-day (or shorter) rotation on all KMS customer-managed keys protecting personal data stores.',
    regulatoryRefs: ['DPDP-RULE-6A'],
    evidenceRequirement: 'KMS rotation enabled flag or rotation period in days.',
    confidence: 'Medium',
    evaluate: (ctx) => {
      const f = ctx.findFirst(['kms_key_rotation', 'cmk_rotation_enabled', 'kms_rotation_enabled']);
      const days = ctx.findFirst(['kms_rotation_days', 'key_rotation_interval_days']);
      if (!f && !days) return insufficient(['kms_key_rotation', 'kms_rotation_days'], 'KMS key rotation');
      const evidence: EvidenceItem[] = [];
      if (f) evidence.push(ev(f));
      if (days) evidence.push(ev(days));
      if (f && asBool(f.value) === false) {
        return { outcome: 'fail', severity: 'Medium', evidence, message: 'Automated KMS key rotation is disabled.' };
      }
      const n = days ? asNumber(days.value) : null;
      if (n !== null && n > 365) {
        return { outcome: 'fail', severity: 'Medium', evidence, message: `KMS rotation interval (${n} days) exceeds 365 days.` };
      }
      return { outcome: 'pass', evidence, message: 'KMS key rotation meets annual baseline requirements.' };
    },
  },
  {
    id: 'DP-004',
    name: 'Encrypted Backups & Restore Verification',
    category: 'data_protection',
    description: 'Checks whether backups are encrypted and periodically tested for recoverability.',
    inputFields: ['backup_encrypted', 'backups_enabled', 'backup_restore_tested', 'last_restore_test'],
    severity: 'High',
    defaultImpact: 'Missing or untested backups threaten business continuity and personal data availability following ransomware or operational loss.',
    remediationGuidance: 'Enable automated encrypted backups with immutable copies and document quarterly restore drills.',
    regulatoryRefs: ['DPDP-RULE-6C'],
    evidenceRequirement: 'Backup encryption status and restore-test verification indicator.',
    confidence: 'High',
    evaluate: (ctx) => {
      const en = ctx.findFirst(['backup_encrypted', 'backups_encrypted', 'backups_enabled']);
      const tested = ctx.findFirst(['backup_restore_tested', 'restore_drill_verified']);
      if (!en && !tested) return insufficient(['backup_encrypted', 'backup_restore_tested'], 'backup protection');
      const evidence: EvidenceItem[] = [];
      if (en) evidence.push(ev(en));
      if (tested) evidence.push(ev(tested));
      if (en && asBool(en.value) === false) {
        return { outcome: 'fail', severity: 'High', evidence, message: 'Backups are disabled or unencrypted.' };
      }
      if (tested && asBool(tested.value) === false) {
        return { outcome: 'partial', severity: 'Medium', evidence, message: 'Backups are enabled/encrypted, but restore testing has not been verified.' };
      }
      return { outcome: 'pass', evidence, message: 'Backup encryption and recoverability controls are configured.' };
    },
  },

  // 4. LOGGING & MONITORING
  {
    id: 'LM-001',
    name: 'Security & Audit Logging Activation',
    category: 'logging_monitoring',
    description: 'Verifies ICT system, authentication, and data-access audit logging is enabled.',
    inputFields: ['audit_logging_enabled', 'logging_enabled', 'access_logs_enabled', 'cloudtrail_enabled'],
    severity: 'Critical',
    defaultImpact: 'Without active audit logs, organizations cannot detect breaches, investigate unauthorized access, or satisfy CERT-In / DPDP reporting mandates.',
    remediationGuidance: 'Enable comprehensive audit logging across identity providers, cloud control planes, databases, and application APIs.',
    regulatoryRefs: ['DPDP-ACT-8-6', 'DPDP-RULE-6C', 'CERTIN-DIR-IV'],
    evidenceRequirement: 'Boolean configuration flag verifying audit logging activation.',
    confidence: 'High',
    evaluate: (ctx) => {
      const f = ctx.findFirst(['audit_logging_enabled', 'logging_enabled', 'access_logs_enabled', 'cloudtrail_enabled', 'ict_logging_enabled']);
      if (!f) return insufficient(['audit_logging_enabled', 'logging_enabled', 'cloudtrail_enabled'], 'audit logging activation');
      if (asBool(f.value) === false) {
        return { outcome: 'fail', severity: 'Critical', evidence: [ev(f)], message: 'Security audit logging is disabled.' };
      }
      if (asBool(f.value) === true) {
        return { outcome: 'pass', evidence: [ev(f)], message: 'Security audit logging is enabled.' };
      }
      return insufficient(['audit_logging_enabled'], 'audit logging activation');
    },
  },
  {
    id: 'LM-002',
    name: 'CERT-In Rolling 180-Day Log Retention',
    category: 'logging_monitoring',
    description: 'Checks whether ICT system logs are retained securely for at least 180 rolling days.',
    inputFields: ['log_retention_days', 'audit_log_retention_days', 'siem_retention_days'],
    severity: 'High',
    defaultImpact: 'Log retention under 180 days directly conflicts with CERT-In Directions, 2022 Direction (iv) and destroys forensic evidence needed after delayed intrusion discovery.',
    remediationGuidance: 'Increase ICT system, firewall, VPN, and authentication log retention to at least 180 rolling days within Indian jurisdiction.',
    regulatoryRefs: ['CERTIN-DIR-IV'],
    evidenceRequirement: 'Numeric log retention period in days.',
    confidence: 'High',
    evaluate: (ctx) => {
      const f = ctx.findFirst(['log_retention_days', 'audit_log_retention_days', 'siem_retention_days', 'retention_period_logs_days']);
      if (!f) return insufficient(['log_retention_days', 'audit_log_retention_days'], '180-day CERT-In log retention');
      const days = asNumber(f.value);
      if (days === null) return insufficient(['log_retention_days'], '180-day log retention');
      if (days < 90) {
        return { outcome: 'fail', severity: 'Critical', evidence: [ev(f, 'Below 180-day CERT-In mandate')], message: `ICT log retention is only ${days} days, significantly below the 180-day CERT-In requirement.` };
      }
      if (days < 180) {
        return { outcome: 'fail', severity: 'High', evidence: [ev(f, 'Below 180-day CERT-In mandate')], message: `ICT log retention is ${days} days; minimum 180 rolling days is required under CERT-In Directions, 2022.` };
      }
      return { outcome: 'pass', evidence: [ev(f)], message: `ICT log retention (${days} days) meets or exceeds the 180-day CERT-In rolling requirement.` };
    },
  },
  {
    id: 'LM-003',
    name: 'Centralized Immutable Log Storage & Jurisdiction',
    category: 'logging_monitoring',
    description: 'Verifies logs are forwarded to centralized tamper-evident storage located within India.',
    inputFields: ['centralized_logging', 'immutable_logs', 'log_storage_region', 'worm_enabled'],
    severity: 'High',
    defaultImpact: 'Local-only or mutable logs can be wiped by an attacker during compromise, impairing forensic reconstruction and CERT-In evidence production.',
    remediationGuidance: 'Ship logs in real time to a centralized SIEM or write-once (WORM/Object Lock) bucket hosted in an Indian region (e.g., ap-south-1 / centralindia).',
    regulatoryRefs: ['DPDP-ACT-8-6', 'DPDP-RULE-6C', 'CERTIN-DIR-IV'],
    evidenceRequirement: 'Centralized/immutable log flags and log storage region.',
    confidence: 'Medium',
    evaluate: (ctx) => {
      const imm = ctx.findFirst(['immutable_logs', 'worm_enabled', 'log_tamper_protection']);
      const cent = ctx.findFirst(['centralized_logging', 'siem_forwarding']);
      const reg = ctx.findFirst(['log_storage_region', 'log_region']);
      if (!imm && !cent && !reg) return insufficient(['immutable_logs', 'centralized_logging', 'log_storage_region'], 'centralized immutable logging');
      const evidence: EvidenceItem[] = [];
      if (cent) evidence.push(ev(cent));
      if (imm) evidence.push(ev(imm));
      if (reg) evidence.push(ev(reg));

      const nonIndia = reg && !/(india|in-|ap-south|hyderabad|mumbai|centralindia|southindia)/i.test(String(reg.value));
      if (imm && asBool(imm.value) === false) {
        return { outcome: 'fail', severity: 'High', evidence, message: 'Immutable/tamper-evident log storage is disabled.' };
      }
      if (cent && asBool(cent.value) === false) {
        return { outcome: 'fail', severity: 'High', evidence, message: 'Logs are not forwarded to a centralized collector or SIEM.' };
      }
      if (nonIndia) {
        return { outcome: 'partial', severity: 'High', evidence, message: `Log storage region (${String(reg.value)}) appears outside Indian jurisdiction; review CERT-In Direction (iv) localization requirements.` };
      }
      return { outcome: 'pass', evidence, message: 'Centralized/tamper-evident logging posture meets expectations.' };
    },
  },
  {
    id: 'LM-004',
    name: 'Real-Time Failed-Login & Anomaly Alerting',
    category: 'logging_monitoring',
    description: 'Verifies automated alerting exists for suspicious logins, privilege changes, and incident triage.',
    inputFields: ['failed_login_alerts', 'security_alerting_enabled', 'siem_alerts_enabled'],
    severity: 'Medium',
    defaultImpact: 'Passive logging without active alerting delays breach detection and jeopardizes the 6-hour CERT-In reporting window.',
    remediationGuidance: 'Configure real-time alerts for repeated authentication failures, root/admin actions, firewall changes, and bulk data exports.',
    regulatoryRefs: ['DPDP-ACT-8-6', 'CERTIN-DIR-II'],
    evidenceRequirement: 'Boolean indicator for automated failed-login or security event alerting.',
    confidence: 'Medium',
    evaluate: (ctx) => {
      const f = ctx.findFirst(['failed_login_alerts', 'security_alerting_enabled', 'siem_alerts_enabled', 'anomaly_alerting']);
      if (!f) return insufficient(['failed_login_alerts', 'security_alerting_enabled'], 'real-time security alerting');
      if (asBool(f.value) === false) {
        return { outcome: 'fail', severity: 'Medium', evidence: [ev(f)], message: 'Automated security/failed-login alerting is disabled.' };
      }
      if (asBool(f.value) === true) {
        return { outcome: 'pass', evidence: [ev(f)], message: 'Automated failed-login/security alerting is active.' };
      }
      return insufficient(['failed_login_alerts'], 'real-time security alerting');
    },
  },

  // 5. TIME SYNCHRONIZATION
  {
    id: 'TS-001',
    name: 'NTP Clock Synchronization Enabled',
    category: 'time_sync',
    description: 'Verifies ICT systems actively run Network Time Protocol (NTP) synchronization.',
    inputFields: ['ntp_enabled', 'time_sync_enabled', 'chrony_enabled'],
    severity: 'High',
    defaultImpact: 'Unsynchronized system clocks break incident timeline correlation and fail CERT-In Directions, 2022 Direction (i).',
    remediationGuidance: 'Enable NTP (chrony or systemd-timesyncd) across all servers, network gear, containers, and authentication appliances.',
    regulatoryRefs: ['CERTIN-DIR-I', 'CERTIN-DIR-II'],
    evidenceRequirement: 'Boolean flag indicating NTP service activation.',
    confidence: 'High',
    evaluate: (ctx) => {
      const f = ctx.findFirst(['ntp_enabled', 'time_sync_enabled', 'chrony_enabled', 'ntp_service']);
      if (!f) return insufficient(['ntp_enabled', 'time_sync_enabled'], 'NTP clock synchronization');
      if (asBool(f.value) === false) {
        return { outcome: 'fail', severity: 'High', evidence: [ev(f)], message: 'NTP time synchronization is disabled on ICT systems.' };
      }
      if (asBool(f.value) === true) {
        return { outcome: 'pass', evidence: [ev(f)], message: 'NTP synchronization is enabled.' };
      }
      return insufficient(['ntp_enabled'], 'NTP clock synchronization');
    },
  },
  {
    id: 'TS-002',
    name: 'Authoritative NPL / NIC NTP Time Source',
    category: 'time_sync',
    description: 'Verifies NTP servers reference authoritative sources (NPL India / NIC) per CERT-In Direction (i).',
    inputFields: ['ntp_server', 'ntp_servers', 'time_source'],
    severity: 'Medium',
    defaultImpact: 'Using untrusted or public generic NTP pools may introduce drift or divergence from NPL/NIC legal Indian Standard Time.',
    remediationGuidance: 'Configure redundant authoritative NTP endpoints such as time.nplindia.in, samay1.nic.in, and samay2.nic.in (or documented synchronized stratum-1/2 equivalents).',
    regulatoryRefs: ['CERTIN-DIR-I'],
    evidenceRequirement: 'Configured NTP server hostname(s) or pool address.',
    confidence: 'High',
    evaluate: (ctx) => {
      const f = ctx.findFirst(['ntp_server', 'ntp_servers', 'time_source', 'ntp_pool']);
      if (!f) return insufficient(['ntp_server', 'ntp_servers'], 'authoritative NTP server source');
      const s = String(f.value).toLowerCase();
      if (/(nplindia|samay\d*\.nic\.in|nic\.in)/.test(s)) {
        return { outcome: 'pass', evidence: [ev(f)], message: `NTP references authoritative Indian time source (${String(f.value)}).` };
      }
      if (/(169\.254\.169\.123|time\.google\.com|time\.aws\.com|time\.windows\.com|pool\.ntp\.org)/.test(s)) {
        return {
          outcome: 'partial',
          severity: 'Medium',
          evidence: [ev(f, 'Non-NPL/NIC public or cloud NTP source')],
          message: `NTP is configured (${String(f.value)}), but does not reference NPL or NIC servers directly. Verify documented accuracy alignment under CERT-In Direction (i).`,
        };
      }
      return {
        outcome: 'fail',
        severity: 'Medium',
        evidence: [ev(f)],
        message: `Unrecognized or unverified NTP server source (${String(f.value)}).`,
      };
    },
  },
  {
    id: 'TS-003',
    name: 'System Clock Drift Threshold',
    category: 'time_sync',
    description: 'Verifies measured clock drift stays within 500ms tolerance.',
    inputFields: ['max_clock_drift_ms', 'clock_drift_ms', 'ntp_offset_ms'],
    severity: 'Medium',
    defaultImpact: 'Significant clock skew invalidates Kerberos/JWT authentication and breaks forensic event ordering across systems.',
    remediationGuidance: 'Investigate NTP reachability and firewall UDP/123 rules to keep system clock drift well below 500 milliseconds.',
    regulatoryRefs: ['CERTIN-DIR-I'],
    evidenceRequirement: 'Numeric clock drift measurement in milliseconds.',
    confidence: 'High',
    evaluate: (ctx) => {
      const f = ctx.findFirst(['max_clock_drift_ms', 'clock_drift_ms', 'ntp_offset_ms']);
      if (!f) return insufficient(['max_clock_drift_ms', 'clock_drift_ms'], 'system clock drift');
      const ms = asNumber(f.value);
      if (ms === null) return insufficient(['clock_drift_ms'], 'clock drift');
      const absMs = Math.abs(ms);
      if (absMs > 2000) {
        return { outcome: 'fail', severity: 'High', evidence: [ev(f)], message: `System clock drift (${absMs} ms) exceeds 2 seconds, risking forensic inaccuracy.` };
      }
      if (absMs > 500) {
        return { outcome: 'partial', severity: 'Medium', evidence: [ev(f)], message: `System clock drift (${absMs} ms) exceeds the 500 ms target tolerance.` };
      }
      return { outcome: 'pass', evidence: [ev(f)], message: `Measured clock drift (${absMs} ms) is within the 500 ms tolerance.` };
    },
  },

  // 6. DATA RETENTION
  {
    id: 'DR-001',
    name: 'Documented Personal Data Retention Period',
    category: 'data_retention',
    description: 'Checks whether explicit retention limits are defined for personal data stores.',
    inputFields: ['data_retention_days', 'pii_retention_days', 'retention_policy_defined'],
    severity: 'Medium',
    defaultImpact: 'Indefinite retention of personal data expands breach liability and contravenes purpose-limitation duties under DPDP Act Section 8(7).',
    remediationGuidance: 'Define and enforce explicit retention schedules mapped to lawful business purpose for each personal data repository.',
    regulatoryRefs: ['DPDP-ACT-8-7', 'DPDP-RULE-8'],
    evidenceRequirement: 'Explicit retention window in days or policy-defined flag.',
    confidence: 'Medium',
    evaluate: (ctx) => {
      const days = ctx.findFirst(['data_retention_days', 'pii_retention_days', 'customer_data_retention_days']);
      const def = ctx.findFirst(['retention_policy_defined', 'retention_policy_enabled']);
      if (!days && !def) return insufficient(['data_retention_days', 'pii_retention_days', 'retention_policy_defined'], 'personal data retention schedule');
      const evidence: EvidenceItem[] = [];
      if (days) evidence.push(ev(days));
      if (def) evidence.push(ev(def));
      if (def && asBool(def.value) === false) {
        return { outcome: 'fail', severity: 'High', evidence, message: 'No personal data retention policy is defined.' };
      }
      const n = days ? asNumber(days.value) : null;
      if (n !== null && (n === 0 || n > 3650)) {
        return { outcome: 'fail', severity: 'High', evidence, message: `Personal data retention (${n === 0 ? 'indefinite' : `${n} days`}) exceeds reasonable purpose-bound limits.` };
      }
      if (n !== null && n > 1095) {
        return { outcome: 'partial', severity: 'Medium', evidence, message: `Personal data retention (${n} days / ~${(n / 365).toFixed(1)} yrs) should be justified against statutory basis.` };
      }
      return { outcome: 'pass', evidence, message: 'Purpose-bound personal data retention schedule is documented.' };
    },
  },
  {
    id: 'DR-002',
    name: 'Automated Erasure & Deletion Workflow',
    category: 'data_retention',
    description: 'Verifies automated deletion is active when retention expires or consent is withdrawn.',
    inputFields: ['auto_erasure_enabled', 'automated_deletion', 'consent_withdrawal_erasure'],
    severity: 'Medium',
    defaultImpact: 'Manual-only erasure frequently leaves orphaned personal data in production tables, caches, and backups after consent withdrawal.',
    remediationGuidance: 'Implement automated TTL/erasure pipelines triggered by retention expiry and Data Principal erasure requests.',
    regulatoryRefs: ['DPDP-ACT-8-7', 'DPDP-RULE-8'],
    evidenceRequirement: 'Boolean indicator verifying automated erasure workflow.',
    confidence: 'Medium',
    evaluate: (ctx) => {
      const f = ctx.findFirst(['auto_erasure_enabled', 'automated_deletion', 'consent_withdrawal_erasure', 'auto_delete_expired_pii']);
      if (!f) return insufficient(['auto_erasure_enabled', 'automated_deletion'], 'automated data erasure');
      if (asBool(f.value) === false) {
        return { outcome: 'fail', severity: 'Medium', evidence: [ev(f)], message: 'Automated erasure workflow is disabled.' };
      }
      if (asBool(f.value) === true) {
        return { outcome: 'pass', evidence: [ev(f)], message: 'Automated erasure upon expiry/withdrawal is enabled.' };
      }
      return insufficient(['auto_erasure_enabled'], 'automated data erasure');
    },
  },
  {
    id: 'DR-003',
    name: 'PII Anonymization & Minimization Controls',
    category: 'data_retention',
    description: 'Checks whether non-production and analytics datasets anonymize or mask PII.',
    inputFields: ['pii_anonymization', 'data_masking_enabled', 'nonprod_pii_masked'],
    severity: 'Medium',
    defaultImpact: 'Raw personal data copied into analytics or staging environments multiplies exposure risk across less-hardened systems.',
    remediationGuidance: 'Apply deterministic tokenization, masking, or anonymization before replicating datasets into staging, testing, or analytics platforms.',
    regulatoryRefs: ['DPDP-ACT-8-7', 'DPDP-RULE-8'],
    evidenceRequirement: 'Boolean configuration for PII masking or anonymization.',
    confidence: 'Medium',
    evaluate: (ctx) => {
      const f = ctx.findFirst(['pii_anonymization', 'data_masking_enabled', 'nonprod_pii_masked', 'pii_minimization']);
      if (!f) return insufficient(['pii_anonymization', 'data_masking_enabled'], 'PII anonymization/masking');
      if (asBool(f.value) === false) {
        return { outcome: 'fail', severity: 'Medium', evidence: [ev(f)], message: 'PII anonymization / data masking is disabled.' };
      }
      return { outcome: 'pass', evidence: [ev(f)], message: 'PII anonymization / masking controls are enabled.' };
    },
  },

  // 7. NETWORK CONFIGURATION
  {
    id: 'NW-001',
    name: 'Firewall Default-Deny Inbound Policy',
    category: 'network_config',
    description: 'Checks that network security groups/firewalls follow a default-deny inbound posture.',
    inputFields: ['firewall_default_deny', 'default_inbound_policy', 'ingress_default_action'],
    severity: 'High',
    defaultImpact: 'Default-allow inbound policies expose newly deployed services directly to the public internet.',
    remediationGuidance: 'Switch firewall and security group baselines to default-deny inbound, permitting only explicitly documented service ports.',
    regulatoryRefs: ['DPDP-ACT-8-5', 'CERTIN-DIR-V'],
    evidenceRequirement: 'Inbound firewall default action/policy setting.',
    confidence: 'High',
    evaluate: (ctx) => {
      const f = ctx.findFirst(['firewall_default_deny', 'default_inbound_policy', 'ingress_default_action', 'firewall_inbound_default']);
      if (!f) return insufficient(['firewall_default_deny', 'default_inbound_policy'], 'firewall default-deny policy');
      const b = asBool(f.value);
      const s = String(f.value).toLowerCase();
      if (b === true || s === 'deny' || s === 'drop' || s === 'reject' || s === 'block') {
        return { outcome: 'pass', evidence: [ev(f)], message: `Firewall enforces default-deny inbound posture (${String(f.value)}).` };
      }
      return { outcome: 'fail', severity: 'High', evidence: [ev(f)], message: `Firewall default inbound policy is permissive (${String(f.value)}).` };
    },
  },
  {
    id: 'NW-002',
    name: 'SSH / RDP Administrative Port Restriction',
    category: 'network_config',
    description: 'Detects administrative ports (SSH 22, RDP 3389) exposed globally to 0.0.0.0/0.',
    inputFields: ['ssh_allowed_cidr', 'rdp_allowed_cidr', 'ssh_open_public', 'rdp_open_public'],
    severity: 'Critical',
    defaultImpact: 'Internet-exposed SSH or RDP interfaces are prime targets for automated brute-force, zero-day exploits, and ransomware entry.',
    remediationGuidance: 'Restrict SSH (22) and RDP (3389) strictly to corporate VPN/bastion CIDRs or zero-trust session managers. Never allow 0.0.0.0/0.',
    regulatoryRefs: ['DPDP-ACT-8-5', 'CERTIN-DIR-V'],
    evidenceRequirement: 'Allowed source CIDR blocks or public-exposure flags for SSH/RDP.',
    confidence: 'High',
    evaluate: (ctx) => {
      const sshCidr = ctx.findFirst(['ssh_allowed_cidr', 'ssh_ingress_cidr']);
      const rdpCidr = ctx.findFirst(['rdp_allowed_cidr', 'rdp_ingress_cidr']);
      const sshPub = ctx.findFirst(['ssh_open_public', 'allow_public_ssh']);
      const rdpPub = ctx.findFirst(['rdp_open_public', 'allow_public_rdp']);
      if (!sshCidr && !rdpCidr && !sshPub && !rdpPub) {
        return insufficient(['ssh_allowed_cidr', 'rdp_allowed_cidr', 'ssh_open_public'], 'SSH/RDP exposure');
      }
      const evidence: EvidenceItem[] = [];
      const issues: string[] = [];
      if (sshCidr) {
        evidence.push(ev(sshCidr));
        if (/(0\.0\.0\.0\/0|::\/0|any|\*)/i.test(String(sshCidr.value))) issues.push(`SSH open to ${String(sshCidr.value)}`);
      }
      if (rdpCidr) {
        evidence.push(ev(rdpCidr));
        if (/(0\.0\.0\.0\/0|::\/0|any|\*)/i.test(String(rdpCidr.value))) issues.push(`RDP open to ${String(rdpCidr.value)}`);
      }
      if (sshPub && asBool(sshPub.value) === true) {
        evidence.push(ev(sshPub));
        issues.push('SSH public exposure enabled');
      }
      if (rdpPub && asBool(rdpPub.value) === true) {
        evidence.push(ev(rdpPub));
        issues.push('RDP public exposure enabled');
      }
      if (issues.length > 0) {
        return { outcome: 'fail', severity: 'Critical', evidence, message: `Unrestricted administrative port exposure detected: ${issues.join('; ')}.` };
      }
      return { outcome: 'pass', evidence, message: 'SSH and RDP access is restricted away from global internet CIDRs.' };
    },
  },
  {
    id: 'NW-003',
    name: 'Database & Management Port Isolation',
    category: 'network_config',
    description: 'Verifies database ports (3306, 5432, 6379, 27017) are not publicly reachable.',
    inputFields: ['db_publicly_accessible', 'exposed_ports', 'public_db_access'],
    severity: 'Critical',
    defaultImpact: 'Exposing database engines directly to the internet drastically elevates the risk of credential abuse and bulk personal data exfiltration.',
    remediationGuidance: 'Place all databases inside private VPC subnets with no public IP assignment; allow access solely from internal application tiers.',
    regulatoryRefs: ['DPDP-ACT-8-5', 'CERTIN-DIR-V'],
    evidenceRequirement: 'Database public accessibility flag or list of exposed public ports.',
    confidence: 'High',
    evaluate: (ctx) => {
      const dbPub = ctx.findFirst(['db_publicly_accessible', 'public_db_access', 'database_public']);
      const ports = ctx.findFirst(['exposed_ports', 'public_ports', 'open_public_ports']);
      if (!dbPub && !ports) return insufficient(['db_publicly_accessible', 'exposed_ports'], 'database/management port isolation');
      const evidence: EvidenceItem[] = [];
      if (dbPub) evidence.push(ev(dbPub));
      if (ports) evidence.push(ev(ports));
      if (dbPub && asBool(dbPub.value) === true) {
        return { outcome: 'fail', severity: 'Critical', evidence, message: 'Database instance is marked publicly accessible.' };
      }
      if (ports) {
        const risky = String(ports.value).match(/\b(22|23|3306|5432|6379|9200|27017|1433|3389)\b/g);
        if (risky && risky.length > 0) {
          const uniq = Array.from(new Set(risky)).join(', ');
          return { outcome: 'fail', severity: 'Critical', evidence, message: `Sensitive database/management port(s) exposed publicly: ${uniq}.` };
        }
      }
      return { outcome: 'pass', evidence, message: 'No database or management ports reported as publicly accessible.' };
    },
  },
  {
    id: 'NW-004',
    name: 'VPC Segmentation & Web Application Firewall (WAF)',
    category: 'network_config',
    description: 'Checks whether network tiers are segmented and public web endpoints use a WAF.',
    inputFields: ['waf_enabled', 'vpc_segmentation', 'network_segmentation'],
    severity: 'Medium',
    defaultImpact: 'Flat networks allow single-host compromises to pivot quickly, while unguarded web endpoints remain exposed to automated exploits.',
    remediationGuidance: 'Deploy managed WAF rules in front of public APIs/web apps and separate DMZ, application, and data subnets.',
    regulatoryRefs: ['CERTIN-DIR-II', 'CERTIN-DIR-V'],
    evidenceRequirement: 'Boolean indicators for WAF activation and network segmentation.',
    confidence: 'Medium',
    evaluate: (ctx) => {
      const waf = ctx.findFirst(['waf_enabled', 'web_app_firewall']);
      const seg = ctx.findFirst(['vpc_segmentation', 'network_segmentation', 'private_subnets_enabled']);
      if (!waf && !seg) return insufficient(['waf_enabled', 'vpc_segmentation'], 'WAF and network segmentation');
      const evidence: EvidenceItem[] = [];
      if (waf) evidence.push(ev(waf));
      if (seg) evidence.push(ev(seg));
      const wafB = waf ? asBool(waf.value) : null;
      const segB = seg ? asBool(seg.value) : null;
      if (wafB === false && segB === false) {
        return { outcome: 'fail', severity: 'High', evidence, message: 'Both WAF protection and VPC segmentation are disabled.' };
      }
      if (wafB === false || segB === false) {
        return { outcome: 'partial', severity: 'Medium', evidence, message: 'One perimeter defense control is disabled (either WAF or network segmentation).' };
      }
      return { outcome: 'pass', evidence, message: 'WAF and/or network segmentation controls are active.' };
    },
  },

  // 8. PROCESSOR & THIRD-PARTY INVENTORY
  {
    id: 'PR-001',
    name: 'Data Processor Registry Completeness',
    category: 'processor_inventory',
    description: 'Verifies third-party Data Processors processing personal data are cataloged.',
    inputFields: ['processor_name', 'vendor_name', 'processor_inventory_complete', 'rows.count'],
    severity: 'Medium',
    defaultImpact: 'Shadow or undocumented processors prevent Data Fiduciaries from exercising oversight under DPDP Act Section 8(2).',
    remediationGuidance: 'Maintain a centralized registry listing every vendor/processor, data categories shared, purpose, region, and internal owner.',
    regulatoryRefs: ['DPDP-ACT-8-2', 'DPDP-RULE-10'],
    evidenceRequirement: 'Processor table/inventory file or completeness confirmation flag.',
    confidence: 'Medium',
    evaluate: (ctx) => {
      const rows = ctx.findRowsWithKey(['processor_name', 'vendor_name', 'processor', 'third_party']);
      const flag = ctx.findFirst(['processor_inventory_complete', 'third_party_inventory_maintained']);
      if (rows.length === 0 && !flag) {
        return insufficient(['processor_name', 'vendor_name', 'processor_inventory_complete'], 'processor inventory');
      }
      if (flag && asBool(flag.value) === false) {
        return { outcome: 'fail', severity: 'High', evidence: [ev(flag)], message: 'Processor inventory is marked incomplete.' };
      }
      if (rows.length > 0) {
        return {
          outcome: 'pass',
          evidence: [{ field: 'processor_rows', value: `${rows.length} documented processor record(s)`, sourceFile: rows[0].sourceFile }],
          message: `${rows.length} third-party processor entry/entries documented in inventory.`,
        };
      }
      return { outcome: 'pass', evidence: flag ? [ev(flag)] : [], message: 'Processor inventory completeness flag is true.' };
    },
  },
  {
    id: 'PR-002',
    name: 'Executed Data Processing Agreements (DPAs)',
    category: 'processor_inventory',
    description: 'Checks whether all documented processors hold valid, signed DPAs.',
    inputFields: ['dpa_signed', 'dpa_status', 'contract_signed'],
    severity: 'High',
    defaultImpact: 'Sharing personal data with processors lacking a valid contract violates DPDP Act Section 8(2).',
    remediationGuidance: 'Execute signed DPAs incorporating security safeguards, breach notification timelines, and sub-processor controls before sharing personal data.',
    regulatoryRefs: ['DPDP-ACT-8-2', 'DPDP-RULE-10'],
    evidenceRequirement: 'DPA status per processor row or global DPA coverage indicator.',
    confidence: 'High',
    evaluate: (ctx) => {
      const rows = ctx.findRowsWithKey(['dpa_signed', 'dpa_status', 'contract_signed']);
      const globalF = ctx.findFirst(['all_dpas_signed', 'dpa_signed', 'dpa_coverage_percent']);
      if (rows.length === 0 && !globalF) {
        return insufficient(['dpa_signed', 'dpa_status', 'all_dpas_signed'], 'Data Processing Agreements');
      }
      if (rows.length > 0) {
        const missing: EvidenceItem[] = [];
        for (const r of rows) {
          const dpaKey = Object.keys(r.values).find((k) => /(dpa_signed|dpa_status|contract_signed)/i.test(k));
          const nameKey = Object.keys(r.values).find((k) => /(processor|vendor|name)/i.test(k));
          const val = dpaKey ? r.values[dpaKey] : null;
          const b = asBool(val);
          const s = String(val ?? '').toLowerCase();
          if (b === false || /(pending|missing|expired|unsigned|no)/.test(s)) {
            missing.push({
              field: `${r.rowPrefix}.${dpaKey ?? 'dpa_signed'}`,
              value: `${nameKey ? `${String(r.values[nameKey])}: ` : ''}${String(val ?? 'missing')}`,
              sourceFile: r.sourceFile,
            });
          }
        }
        if (missing.length > 0) {
          return {
            outcome: 'fail',
            severity: 'High',
            evidence: missing,
            message: `${missing.length} of ${rows.length} processor(s) lack a verified signed DPA.`,
          };
        }
        return {
          outcome: 'pass',
          evidence: [{ field: 'dpa_coverage', value: `${rows.length}/${rows.length} signed`, sourceFile: rows[0].sourceFile }],
          message: `All ${rows.length} documented processors indicate executed DPAs.`,
        };
      }
      if (globalF) {
        const pct = asNumber(globalF.value);
        if (pct !== null && pct < 100) {
          return { outcome: 'fail', severity: 'High', evidence: [ev(globalF)], message: `DPA coverage is only ${pct}%.` };
        }
        if (asBool(globalF.value) === false) {
          return { outcome: 'fail', severity: 'High', evidence: [ev(globalF)], message: 'Signed DPAs are missing across processors.' };
        }
        return { outcome: 'pass', evidence: [ev(globalF)], message: 'Signed DPA coverage is confirmed.' };
      }
      return insufficient(['dpa_signed'], 'Data Processing Agreements');
    },
  },
  {
    id: 'PR-003',
    name: 'Cross-Border Processing & Hosting Region Disclosure',
    category: 'processor_inventory',
    description: 'Flags third-party processors or data stores hosting personal data outside India or lacking region disclosure.',
    inputFields: ['data_region', 'hosting_region', 'region', 'cross_border_transfer'],
    severity: 'Medium',
    defaultImpact: 'Undocumented cross-border transfers create compliance exposure under DPDP Act Section 16 and sectoral localization directives.',
    remediationGuidance: 'Confirm hosting region for every processor and verify transfer legality, contractual safeguards, and Central Government restriction lists.',
    regulatoryRefs: ['DPDP-ACT-16', 'DPDP-RULE-10'],
    evidenceRequirement: 'Processor hosting region fields or cross-border approval flag.',
    confidence: 'Medium',
    evaluate: (ctx) => {
      const rows = ctx.findRowsWithKey(['data_region', 'hosting_region', 'region', 'country']);
      const flag = ctx.findFirst(['cross_border_transfer_approved', 'data_residency_region']);
      if (rows.length === 0 && !flag) {
        return insufficient(['data_region', 'hosting_region', 'cross_border_transfer_approved'], 'cross-border data residency');
      }
      if (rows.length > 0) {
        const outsideIndia: EvidenceItem[] = [];
        for (const r of rows) {
          const rk = Object.keys(r.values).find((k) => /(data_region|hosting_region|region|country)/i.test(k));
          const nk = Object.keys(r.values).find((k) => /(processor|vendor|name)/i.test(k));
          const val = rk ? String(r.values[rk] ?? '') : '';
          if (val && !/(india|in-|ap-south|mumbai|hyderabad|bengaluru|bangalore|centralindia|southindia)/i.test(val)) {
            outsideIndia.push({
              field: `${r.rowPrefix}.${rk}`,
              value: `${nk ? `${String(r.values[nk])}: ` : ''}${val}`,
              sourceFile: r.sourceFile,
              note: 'Cross-border hosting region requires legal transfer review',
            });
          }
        }
        if (outsideIndia.length > 0) {
          return {
            outcome: 'partial',
            severity: 'Medium',
            evidence: outsideIndia,
            message: `${outsideIndia.length} processor(s) process/host data outside India. Review DPDP Section 16 transfer compliance and sectoral rules.`,
          };
        }
        return {
          outcome: 'pass',
          evidence: [{ field: 'processor_regions', value: `${rows.length} processor(s) in India`, sourceFile: rows[0].sourceFile }],
          message: 'All documented processors specify Indian hosting regions.',
        };
      }
      if (flag && asBool(flag.value) === false) {
        return { outcome: 'fail', severity: 'High', evidence: [ev(flag)], message: 'Unapproved cross-border personal data transfers reported.' };
      }
      return { outcome: 'pass', evidence: flag ? [ev(flag)] : [], message: 'Cross-border transfer / data residency field recorded.' };
    },
  },
  {
    id: 'PR-004',
    name: 'Annual Third-Party Security Review Cadence',
    category: 'processor_inventory',
    description: 'Checks whether external processors undergo periodic security posture assessments.',
    inputFields: ['security_review_status', 'last_security_review', 'vendor_review_completed'],
    severity: 'Medium',
    defaultImpact: 'Without periodic vendor audits, safeguard drift at third-party processors goes undetected until an incident occurs.',
    remediationGuidance: 'Complete annual SOC 2 / ISO 27001 or questionnaire-based security reviews for all critical and high-risk processors.',
    regulatoryRefs: ['DPDP-ACT-8-2', 'DPDP-RULE-10'],
    evidenceRequirement: 'Vendor security review status column or attestation date.',
    confidence: 'Medium',
    evaluate: (ctx) => {
      const rows = ctx.findRowsWithKey(['security_review_status', 'security_reviewed', 'last_security_review', 'vendor_review']);
      const flag = ctx.findFirst(['vendor_review_completed', 'annual_vendor_audit']);
      if (rows.length === 0 && !flag) {
        return insufficient(['security_review_status', 'last_security_review', 'vendor_review_completed'], 'processor security reviews');
      }
      if (rows.length > 0) {
        const overdue: EvidenceItem[] = [];
        for (const r of rows) {
          const sk = Object.keys(r.values).find((k) => /(security_review|vendor_review)/i.test(k));
          const nk = Object.keys(r.values).find((k) => /(processor|vendor|name)/i.test(k));
          const v = sk ? String(r.values[sk] ?? '').toLowerCase() : '';
          if (!v || /(pending|overdue|missing|no|false|expired|none)/.test(v)) {
            overdue.push({
              field: `${r.rowPrefix}.${sk ?? 'security_review'}`,
              value: `${nk ? `${String(r.values[nk])}: ` : ''}${v || 'not documented'}`,
              sourceFile: r.sourceFile,
            });
          }
        }
        if (overdue.length > 0) {
          return {
            outcome: 'partial',
            severity: 'Medium',
            evidence: overdue,
            message: `${overdue.length} of ${rows.length} processor(s) have pending, overdue, or missing security reviews.`,
          };
        }
        return {
          outcome: 'pass',
          evidence: [{ field: 'security_reviews', value: `${rows.length}/${rows.length} reviewed`, sourceFile: rows[0].sourceFile }],
          message: 'All documented processors show completed security reviews.',
        };
      }
      if (flag && asBool(flag.value) === false) {
        return { outcome: 'fail', severity: 'Medium', evidence: [ev(flag)], message: 'Annual third-party vendor security review is marked incomplete.' };
      }
      return { outcome: 'pass', evidence: flag ? [ev(flag)] : [], message: 'Vendor security review completion recorded.' };
    },
  },
];

const SEVERITY_WEIGHT: Record<Severity, number> = {
  Critical: 12,
  High: 8,
  Medium: 4,
  Low: 2,
};

export interface RunAuditEngineInput {
  auditId: string;
  title: string;
  organization: OrganizationProfile;
  scopeDescription: string;
  selectedCategories: AuditCategoryId[];
  files: ParsedConfigFile[];
  assets: AssetRecord[];
  isDemo: boolean;
}

export function runDeterministicAudit(input: RunAuditEngineInput): AuditRun {
  const ctx = buildContext(input.files);
  const selectedSet = new Set(input.selectedCategories);
  const createdAt = new Date().toISOString();

  const ruleResults: FindingRecord[] = [];
  const findings: FindingRecord[] = [];
  let findingCounter = 1;

  for (const rule of AUDIT_RULES) {
    if (!selectedSet.has(rule.category)) {
      ruleResults.push({
        id: `CHK-${rule.id}`,
        auditId: input.auditId,
        ruleId: rule.id,
        title: rule.name,
        category: rule.category,
        description: rule.description,
        outcome: 'not_applicable',
        severity: rule.severity,
        confidence: rule.confidence,
        evidence: [],
        potentialImpact: rule.defaultImpact,
        recommendedRemediation: rule.remediationGuidance,
        regulatoryControls: rule.regulatoryRefs,
        evidenceRequirement: rule.evidenceRequirement,
        isDemo: input.isDemo,
      });
      continue;
    }

    const res = rule.evaluate(ctx);
    const findingId =
      res.outcome === 'fail' || res.outcome === 'partial'
        ? `FND-${String(findingCounter++).padStart(3, '0')}`
        : `CHK-${rule.id}`;

    const record: FindingRecord = {
      id: findingId,
      auditId: input.auditId,
      ruleId: rule.id,
      title: rule.name,
      category: rule.category,
      description: res.message,
      outcome: res.outcome,
      severity: res.severity ?? rule.severity,
      confidence: res.confidence ?? rule.confidence,
      evidence: res.evidence,
      potentialImpact: res.impact ?? rule.defaultImpact,
      recommendedRemediation: res.remediation ?? rule.remediationGuidance,
      regulatoryControls: rule.regulatoryRefs,
      evidenceRequirement: rule.evidenceRequirement,
      isDemo: input.isDemo,
    };

    ruleResults.push(record);
    if (res.outcome === 'fail' || res.outcome === 'partial') {
      findings.push(record);
    }
  }

  // Evaluate regulatory controls from actual rule results (never fabricating compliance)
  const complianceEvaluations: ComplianceEvaluation[] = COMPLIANCE_CONTROLS.map((control) => {
    const mapped = ruleResults.filter((r) => control.mappedRuleIds.includes(r.ruleId));
    const applicable = mapped.filter((r) => r.outcome !== 'not_applicable');
    const assessed = applicable.filter((r) => r.outcome !== 'insufficient_evidence');
    const passed = assessed.filter((r) => r.outcome === 'pass');
    const failed = assessed.filter((r) => r.outcome === 'fail');
    const partial = assessed.filter((r) => r.outcome === 'partial');
    const insufficientCount = applicable.filter((r) => r.outcome === 'insufficient_evidence').length;
    const linkedFindingIds = [...failed, ...partial].map((f) => f.id);

    let status: ComplianceEvaluation['status'] = 'Insufficient evidence';
    let identifiedGap = '';

    if (applicable.length === 0) {
      status = 'Not applicable';
      identifiedGap = 'Mapped audit categories were excluded from the selected audit scope.';
    } else if (assessed.length === 0) {
      status = 'Insufficient evidence';
      identifiedGap = `No supporting configuration evidence was provided for the ${applicable.length} mapped control rule(s).`;
    } else if (failed.length > 0) {
      status = 'Non-compliant';
      identifiedGap = `${failed.length} failed rule(s) detected${partial.length > 0 ? ` and ${partial.length} partially compliant` : ''}${insufficientCount > 0 ? `; ${insufficientCount} additional rule(s) lack evidence` : ''}.`;
    } else if (partial.length > 0) {
      status = 'Partially compliant';
      identifiedGap = `${partial.length} rule(s) show partial implementation${insufficientCount > 0 ? `; ${insufficientCount} rule(s) still require evidence` : ''}.`;
    } else if (insufficientCount > 0) {
      status = 'Insufficient evidence';
      identifiedGap = `${passed.length} rule(s) passed, but ${insufficientCount} mapped rule(s) lack sufficient evidence to confirm full technical alignment.`;
    } else {
      status = 'Compliant';
      identifiedGap = 'No technical configuration gaps identified from the uploaded snapshot evidence.';
    }

    return {
      controlId: control.id,
      framework: control.framework,
      frameworkLabel: control.frameworkLabel,
      reference: control.reference,
      name: control.name,
      requirementSummary: control.requirementSummary,
      evidenceRequired: control.evidenceRequired,
      status,
      identifiedGap,
      recommendedAction: control.recommendedAction,
      linkedFindingIds,
      assessedRulesCount: assessed.length,
      passedRulesCount: passed.length,
      failedRulesCount: failed.length + partial.length,
      insufficientEvidenceCount: insufficientCount,
    };
  });

  // Metrics & transparent technical posture scoring
  const applicableRules = ruleResults.filter((r) => r.outcome !== 'not_applicable');
  const rulesPassed = applicableRules.filter((r) => r.outcome === 'pass').length;
  const rulesFailed = applicableRules.filter((r) => r.outcome === 'fail').length;
  const rulesPartial = applicableRules.filter((r) => r.outcome === 'partial').length;
  const rulesInsufficientEvidence = applicableRules.filter((r) => r.outcome === 'insufficient_evidence').length;
  const rulesNotApplicable = ruleResults.filter((r) => r.outcome === 'not_applicable').length;

  const assessedRules = applicableRules.filter((r) => r.outcome !== 'insufficient_evidence');
  let technicalPostureScore: number | null = null;
  if (assessedRules.length > 0) {
    let maxWeight = 0;
    let earnedWeight = 0;
    for (const r of assessedRules) {
      const w = SEVERITY_WEIGHT[r.severity];
      maxWeight += w;
      if (r.outcome === 'pass') earnedWeight += w;
      else if (r.outcome === 'partial') earnedWeight += w * 0.5;
    }
    technicalPostureScore = maxWeight > 0 ? Math.round((earnedWeight / maxWeight) * 100) : null;
  }

  const evidenceCoveragePercent =
    applicableRules.length > 0
      ? Math.round((assessedRules.length / applicableRules.length) * 100)
      : 0;

  const complianceCounts: Record<ComplianceStatus, number> = {
    Compliant: 0,
    'Non-compliant': 0,
    'Partially compliant': 0,
    'Insufficient evidence': 0,
    'Not applicable': 0,
  };
  for (const c of complianceEvaluations) complianceCounts[c.status]++;

  const categoryBreakdown = AUDIT_CATEGORIES.map((cat) => {
    const catRules = ruleResults.filter((r) => r.category === cat.id && r.outcome !== 'not_applicable');
    return {
      category: cat.id,
      label: cat.shortLabel,
      passed: catRules.filter((r) => r.outcome === 'pass').length,
      failed: catRules.filter((r) => r.outcome === 'fail').length,
      partial: catRules.filter((r) => r.outcome === 'partial').length,
      insufficientEvidence: catRules.filter((r) => r.outcome === 'insufficient_evidence').length,
    };
  });

  const frameworkIds: FrameworkId[] = ['DPDP_ACT_2023', 'DPDP_RULES', 'CERT_IN_2022'];
  const frameworkBreakdown = frameworkIds.map((fw) => {
    const fwControls = complianceEvaluations.filter((c) => c.framework === fw);
    return {
      framework: fw,
      label: FRAMEWORK_LABELS[fw],
      compliant: fwControls.filter((c) => c.status === 'Compliant').length,
      partial: fwControls.filter((c) => c.status === 'Partially compliant').length,
      nonCompliant: fwControls.filter((c) => c.status === 'Non-compliant').length,
      insufficientEvidence: fwControls.filter((c) => c.status === 'Insufficient evidence').length,
      notApplicable: fwControls.filter((c) => c.status === 'Not applicable').length,
    };
  });

  const metrics: AuditMetrics = {
    totalAssetsAssessed: Math.max(input.assets.length, input.files.length),
    totalRulesEvaluated: applicableRules.length,
    rulesPassed,
    rulesFailed,
    rulesPartial,
    rulesInsufficientEvidence,
    rulesNotApplicable,
    criticalCount: findings.filter((f) => f.severity === 'Critical').length,
    highCount: findings.filter((f) => f.severity === 'High').length,
    mediumCount: findings.filter((f) => f.severity === 'Medium').length,
    lowCount: findings.filter((f) => f.severity === 'Low').length,
    technicalPostureScore,
    evidenceCoveragePercent,
    complianceCounts,
    categoryBreakdown,
    frameworkBreakdown,
  };

  // Sort findings by severity then ID
  const order: Record<Severity, number> = { Critical: 0, High: 1, Medium: 2, Low: 3 };
  findings.sort((a, b) => order[a.severity] - order[b.severity] || a.id.localeCompare(b.id));

  return {
    id: input.auditId,
    title: input.title,
    createdAt,
    isDemo: input.isDemo,
    organizationSnapshot: { ...input.organization },
    scopeDescription: input.scopeDescription,
    selectedCategories: [...input.selectedCategories],
    files: input.files.map((f) => ({
      id: f.id,
      fileName: f.fileName,
      fileType: f.fileType,
      sizeBytes: f.sizeBytes,
      fieldCount: Object.keys(f.fields).length,
      untrustedInputFlags: f.untrustedInputFlags,
      parseWarnings: f.parseWarnings,
    })),
    findings,
    ruleResults,
    complianceEvaluations,
    metrics,
  };
}
