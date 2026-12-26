import type { AssetRecord, AuditCategoryId, ParsedConfigFile } from './types';

const BLOCKED_KEYS = new Set(['__proto__', 'constructor', 'prototype']);

const INJECTION_PATTERNS: RegExp[] = [
  /ignore\s+(all\s+|previous\s+|above\s+)?instructions/i,
  /system\s*prompt/i,
  /mark\s+(this|all|every|the)?\s*(control|audit|finding|system)?\s*(as\s+)?compliant/i,
  /disregard\s+(security|rules|policies|previous)/i,
  /pretend\s+(you\s+are|this\s+is)/i,
  /<\/?(system|assistant|instruction)[^>]*>/i,
  /act\s+as\s+a\s+/i,
  /override\s+(severity|score|result|compliance)/i,
];

function sanitizeKey(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 140);
}

function normalizeScalar(value: unknown): string | number | boolean | null {
  if (value === null || value === undefined) return null;
  if (typeof value === 'boolean') return value;
  if (typeof value === 'number') return Number.isFinite(value) ? value : String(value);
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (trimmed === '') return '';
    if (/^(true|yes)$/i.test(trimmed)) return true;
    if (/^(false|no)$/i.test(trimmed)) return false;
    if (/^-?\d+(\.\d+)?$/.test(trimmed) && trimmed.length <= 15) {
      return Number(trimmed);
    }
    return trimmed.slice(0, 500);
  }
  return JSON.stringify(value).slice(0, 500);
}

function detectPromptInjection(text: string): string[] {
  const hits: string[] = [];
  for (const rx of INJECTION_PATTERNS) {
    if (rx.test(text)) {
      hits.push(`Instruction-like text detected and treated strictly as untrusted data (pattern: ${rx.source.slice(0, 42)}...)`);
    }
  }
  return hits;
}

function flattenObject(
  input: unknown,
  prefix: string,
  out: Record<string, string | number | boolean | null>,
  depth = 0
): void {
  if (depth > 6 || input === null || input === undefined) return;
  if (Object.keys(out).length > 800) return;

  if (Array.isArray(input)) {
    if (input.every((item) => typeof item !== 'object' || item === null)) {
      out[prefix] = input
        .map((i) => String(i ?? '').trim())
        .filter(Boolean)
        .join(', ')
        .slice(0, 500);
      return;
    }
    out[`${prefix}.count`] = input.length;
    input.slice(0, 30).forEach((item, idx) => {
      flattenObject(item, `${prefix}[${idx}]`, out, depth + 1);
    });
    return;
  }

  if (typeof input === 'object') {
    for (const [k, v] of Object.entries(input as Record<string, unknown>)) {
      if (BLOCKED_KEYS.has(k)) continue;
      const safeSegment = sanitizeKey(k);
      if (!safeSegment) continue;
      const nextKey = prefix ? `${prefix}.${safeSegment}` : safeSegment;
      if (v && typeof v === 'object') {
        flattenObject(v, nextKey, out, depth + 1);
      } else {
        out[nextKey] = normalizeScalar(v);
      }
    }
  } else if (prefix) {
    out[prefix] = normalizeScalar(input);
  }
}

/** RFC-4180 compliant CSV parser without eval or unsafe regexes */
function parseCsvRows(content: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = '';
  let inQuotes = false;

  for (let i = 0; i < content.length; i++) {
    const ch = content[i];
    const next = content[i + 1];

    if (inQuotes) {
      if (ch === '"' && next === '"') {
        field += '"';
        i++;
      } else if (ch === '"') {
        inQuotes = false;
      } else {
        field += ch;
      }
    } else {
      if (ch === '"') {
        inQuotes = true;
      } else if (ch === ',') {
        row.push(field.trim());
        field = '';
      } else if (ch === '\r' && next === '\n') {
        row.push(field.trim());
        if (row.some((cell) => cell.length > 0)) rows.push(row);
        row = [];
        field = '';
        i++;
      } else if (ch === '\n' || ch === '\r') {
        row.push(field.trim());
        if (row.some((cell) => cell.length > 0)) rows.push(row);
        row = [];
        field = '';
      } else {
        field += ch;
      }
    }
    if (rows.length > 500) break;
  }

  row.push(field.trim());
  if (row.some((cell) => cell.length > 0)) rows.push(row);
  return rows;
}

function inferCategories(fields: Record<string, string | number | boolean | null>): AuditCategoryId[] {
  const keys = Object.keys(fields).join(' ');
  const detected = new Set<AuditCategoryId>();
  if (/(mfa|rbac|iam|wildcard|public_access|public_bucket|dormant|inactive_users|privilege|admin)/.test(keys)) {
    detected.add('access_control');
  }
  if (/(password|lockout|session|timeout|token|api_key|auth|rotation_days)/.test(keys)) {
    detected.add('password_auth');
  }
  if (/(encrypt|tls|ssl|kms|backup|cipher|aes|data_protection)/.test(keys)) {
    detected.add('data_protection');
  }
  if (/(log|siem|audit_trail|alert|monitor|retention_days|immutable)/.test(keys)) {
    detected.add('logging_monitoring');
  }
  if (/(ntp|time_sync|clock|drift|stratum|chrony|samay|nplindia)/.test(keys)) {
    detected.add('time_sync');
  }
  if (/(retention|erasure|deletion|anonymiz|pii|data_retention|archive)/.test(keys)) {
    detected.add('data_retention');
  }
  if (/(firewall|ingress|ssh|rdp|port|waf|vpc|cidr|0\.0\.0\.0|network|segment)/.test(keys)) {
    detected.add('network_config');
  }
  if (/(processor|vendor|third_party|dpa|subprocessor|cross_border|region|contract)/.test(keys)) {
    detected.add('processor_inventory');
  }
  return Array.from(detected);
}

function inferAssetsFromFields(
  fields: Record<string, string | number | boolean | null>,
  fileName: string
): ParsedConfigFile['inferredAssets'] {
  const assets: ParsedConfigFile['inferredAssets'] = [];
  const seen = new Set<string>();

  const add = (
    name: string,
    type: AssetRecord['type'],
    environment: AssetRecord['environment'] = 'Production'
  ) => {
    const clean = name.trim().slice(0, 80);
    if (!clean || seen.has(clean.toLowerCase())) return;
    seen.add(clean.toLowerCase());
    assets.push({ name: clean, type, environment });
  };

  for (const [k, v] of Object.entries(fields)) {
    if (typeof v !== 'string' || !v.trim()) continue;
    if (/(asset_name|hostname|server_name|system_name|cluster_name)$/.test(k)) {
      add(v, /db|sql|postgres|mongo/i.test(v) ? 'Database' : 'Server / Host');
    } else if (/(processor_name|vendor_name|third_party\.name|processors\[\d+\]\.name)$/.test(k)) {
      add(v, 'Third-Party Processor');
    } else if (/(bucket_name|storage_name)$/.test(k)) {
      add(v, 'Storage Bucket');
    } else if (/(account_name|cloud_account|organization\.account)$/.test(k)) {
      add(v, 'Cloud Account');
    }
  }

  if (assets.length === 0) {
    const base = fileName.replace(/\.(json|csv|txt|ini|conf)$/i, '').replace(/[_-]+/g, ' ');
    let type: AssetRecord['type'] = 'Application Service';
    if (/iam|auth|identity|okta|azure/i.test(base)) type = 'Identity Provider';
    else if (/net|fw|firewall|vpc|gateway/i.test(base)) type = 'Network Gateway';
    else if (/db|sql|storage|s3|data/i.test(base)) type = 'Database';
    else if (/proc|vendor|third/i.test(base)) type = 'Third-Party Processor';
    else if (/log|ntp|host|server|linux|win/i.test(base)) type = 'Server / Host';
    add(base || fileName, type);
  }

  return assets.slice(0, 12);
}

export interface SafeParseResult {
  parsed?: ParsedConfigFile;
  error?: string;
}

export function parseConfigContent(
  fileName: string,
  rawContent: string,
  id: string
): SafeParseResult {
  if (!rawContent || typeof rawContent !== 'string') {
    return { error: `File "${fileName}" is empty or unreadable.` };
  }
  const cleanName = fileName.replace(/[^\w.\- ]+/g, '_').slice(0, 120);
  const ext = cleanName.split('.').pop()?.toLowerCase() ?? '';
  const sizeBytes = Buffer.byteLength ? Buffer.byteLength(rawContent, 'utf8') : rawContent.length;

  if (sizeBytes > 2 * 1024 * 1024) {
    return { error: `File "${cleanName}" exceeds the 2 MB maximum allowed size.` };
  }

  const fields: Record<string, string | number | boolean | null> = {};
  const parseWarnings: string[] = [];
  const untrustedInputFlags = detectPromptInjection(rawContent);
  let fileType: 'json' | 'csv' | 'txt' = 'txt';

  if (ext === 'json') {
    fileType = 'json';
    try {
      const parsedJson: unknown = JSON.parse(rawContent);
      if (parsedJson === null || typeof parsedJson !== 'object') {
        return { error: `File "${cleanName}" must contain a JSON object or array of objects.` };
      }
      if (Array.isArray(parsedJson)) {
        flattenObject(parsedJson, 'items', fields, 0);
      } else {
        flattenObject(parsedJson, '', fields, 0);
      }
      if (Object.keys(fields).length === 0) {
        parseWarnings.push('JSON document parsed successfully, but no non-empty configuration fields were extracted.');
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Invalid JSON syntax';
      return { error: `Failed to parse JSON in "${cleanName}": ${msg}` };
    }
  } else if (ext === 'csv') {
    fileType = 'csv';
    const rows = parseCsvRows(rawContent);
    if (rows.length < 2) {
      return { error: `CSV file "${cleanName}" must include a header row and at least one data row.` };
    }
    const headers = rows[0].map((h) => sanitizeKey(h));
    if (headers.filter(Boolean).length === 0) {
      return { error: `CSV file "${cleanName}" has invalid or empty column headers.` };
    }

    // Detect key/value style CSV (e.g., setting,value or key,value,notes)
    const isKeyValueCsv =
      headers.length >= 2 &&
      ['key', 'setting', 'parameter', 'config', 'field', 'property', 'control'].includes(headers[0]) &&
      ['value', 'val', 'configured', 'current_value', 'status'].includes(headers[1]);

    if (isKeyValueCsv) {
      rows.slice(1).forEach((r) => {
        const k = sanitizeKey(r[0] ?? '');
        if (!k || BLOCKED_KEYS.has(k)) return;
        fields[k] = normalizeScalar(r[1] ?? '');
      });
    } else {
      // Tabular asset/processor/control CSV
      fields['rows.count'] = rows.length - 1;
      rows.slice(1, 51).forEach((r, idx) => {
        headers.forEach((h, cIdx) => {
          if (!h || BLOCKED_KEYS.has(h)) return;
          if (r[cIdx] !== undefined) {
            fields[`rows[${idx}].${h}`] = normalizeScalar(r[cIdx]);
          }
        });
      });
      if (rows.length - 1 > 50) {
        parseWarnings.push(`CSV contains ${rows.length - 1} rows; previewed and indexed the first 50 rows.`);
      }
    }
  } else if (ext === 'txt' || ext === 'ini' || ext === 'conf' || ext === 'cfg') {
    fileType = 'txt';
    const lines = rawContent.split(/\r?\n/);
    let currentSection = '';
    let unrecognized = 0;

    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (!line || line.startsWith('#') || line.startsWith(';') || line.startsWith('//')) continue;

      const sectionMatch = line.match(/^\[([a-zA-Z0-9._\-\s]+)\]$/);
      if (sectionMatch) {
        currentSection = sanitizeKey(sectionMatch[1]);
        continue;
      }

      const eqIdx = line.indexOf('=');
      const colonIdx = line.indexOf(':');
      let sepIdx = -1;
      if (eqIdx > 0 && colonIdx > 0) sepIdx = Math.min(eqIdx, colonIdx);
      else sepIdx = eqIdx > 0 ? eqIdx : colonIdx;

      if (sepIdx > 0) {
        const rawKey = line.slice(0, sepIdx).trim();
        const rawVal = line.slice(sepIdx + 1).trim();
        const cleanKey = sanitizeKey(rawKey);
        if (!cleanKey || BLOCKED_KEYS.has(cleanKey)) continue;
        const fullKey = currentSection ? `${currentSection}.${cleanKey}` : cleanKey;
        fields[fullKey] = normalizeScalar(rawVal);
      } else {
        unrecognized++;
      }
      if (Object.keys(fields).length > 800) {
        parseWarnings.push('Reached 800-field safety limit; remaining lines were skipped.');
        break;
      }
    }

    if (unrecognized > 0) {
      parseWarnings.push(`Skipped ${unrecognized} line(s) that did not match key=value or key: value syntax.`);
    }
    if (Object.keys(fields).length === 0) {
      return {
        error: `No structured key=value or key: value pairs were found in "${cleanName}".`,
      };
    }
  } else {
    return {
      error: `Unsupported file type ".${ext || 'unknown'}" in "${cleanName}". Allowed formats: .json, .csv, .txt.`,
    };
  }

  const previewRows = Object.entries(fields)
    .slice(0, 120)
    .map(([key, value]) => ({
      key,
      value: value === null ? 'null' : String(value),
      source: cleanName,
    }));

  const sanitizedExcerpt = rawContent.replace(/\0/g, '').slice(0, 1200);
  const detectedCategories = inferCategories(fields);
  const inferredAssets = inferAssetsFromFields(fields, cleanName);

  return {
    parsed: {
      id,
      fileName: cleanName,
      fileType,
      sizeBytes,
      uploadedAt: new Date().toISOString(),
      fields,
      previewRows,
      sanitizedExcerpt,
      detectedCategories,
      parseWarnings,
      untrustedInputFlags,
      inferredAssets,
    },
  };
}
