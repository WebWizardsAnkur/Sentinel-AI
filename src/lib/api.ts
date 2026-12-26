import type {
  AIExecutiveSummary,
  AIExplanation,
  AssetRecord,
  AuditCategoryId,
  AuditReportSnapshot,
  AuditRun,
  DataMode,
  OrganizationProfile,
  ParsedConfigFile,
  RemediationRecord,
  RemediationStatus,
  Severity,
  WorkspaceStoreSlice,
} from '../shared/types';

export interface WorkspaceResponse extends WorkspaceStoreSlice {
  mode: DataMode;
  aiConfigured: boolean;
}

async function handleJson<T>(res: Response): Promise<T> {
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const errMsg = (data as { error?: string }).error || `Request failed (${res.status})`;
    throw new Error(errMsg);
  }
  return data as T;
}

export async function fetchWorkspace(mode: DataMode): Promise<WorkspaceResponse> {
  const res = await fetch(`/api/workspace?mode=${encodeURIComponent(mode)}`);
  return handleJson<WorkspaceResponse>(res);
}

export async function resetDemoWorkspace(): Promise<WorkspaceResponse> {
  const res = await fetch('/api/demo/reset', { method: 'POST' });
  return handleJson<WorkspaceResponse>(res);
}

export async function saveOrganization(
  mode: DataMode,
  org: Omit<OrganizationProfile, 'updatedAt'>
): Promise<{ organization: OrganizationProfile }> {
  const res = await fetch('/api/organization', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ mode, ...org }),
  });
  return handleJson<{ organization: OrganizationProfile }>(res);
}

export async function createAsset(
  mode: DataMode,
  asset: {
    name: string;
    type: AssetRecord['type'];
    environment: AssetRecord['environment'];
    owner: string;
    riskLevel: AssetRecord['riskLevel'];
  }
): Promise<{ asset: AssetRecord }> {
  const res = await fetch('/api/assets', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ mode, ...asset }),
  });
  return handleJson<{ asset: AssetRecord }>(res);
}

export async function deleteAsset(mode: DataMode, id: string): Promise<void> {
  const res = await fetch(`/api/assets/${encodeURIComponent(id)}?mode=${encodeURIComponent(mode)}`, {
    method: 'DELETE',
  });
  await handleJson<{ ok: boolean }>(res);
}

export async function previewUploadFiles(
  files: File[]
): Promise<{ parsedFiles: ParsedConfigFile[]; errors: string[] }> {
  const formData = new FormData();
  files.forEach((f) => formData.append('files', f));
  const res = await fetch('/api/audits/parse-preview', {
    method: 'POST',
    body: formData,
  });
  return handleJson<{ parsedFiles: ParsedConfigFile[]; errors: string[] }>(res);
}

export async function runAudit(payload: {
  title: string;
  scopeDescription: string;
  selectedCategories: AuditCategoryId[];
  files: ParsedConfigFile[];
}): Promise<{
  audit: AuditRun;
  assets: AssetRecord[];
  remediations: Record<string, RemediationRecord>;
}> {
  const res = await fetch('/api/audits/run', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
  });
  return handleJson(res);
}

export async function deleteLiveAudit(auditId: string): Promise<void> {
  const res = await fetch(`/api/audits/${encodeURIComponent(auditId)}?mode=live`, {
    method: 'DELETE',
  });
  await handleJson<{ ok: boolean }>(res);
}

export async function updateRemediation(
  mode: DataMode,
  findingId: string,
  patch: {
    status?: RemediationStatus;
    owner?: string;
    dueDate?: string;
    priority?: Severity;
    resolutionNotes?: string;
    note?: string;
  }
): Promise<{ remediation: RemediationRecord }> {
  const res = await fetch(`/api/remediations/${encodeURIComponent(findingId)}`, {
    method: 'PATCH',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ mode, ...patch }),
  });
  return handleJson<{ remediation: RemediationRecord }>(res);
}

export async function logExportedReport(
  mode: DataMode,
  auditId: string,
  formatSummary: string
): Promise<{ report: AuditReportSnapshot }> {
  const res = await fetch('/api/reports', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ mode, auditId, formatSummary }),
  });
  return handleJson<{ report: AuditReportSnapshot }>(res);
}

export async function requestFindingExplanation(
  mode: DataMode,
  auditId: string,
  findingId: string
): Promise<{ explanation: AIExplanation }> {
  const res = await fetch('/api/ai/explain-finding', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ mode, auditId, findingId }),
  });
  return handleJson<{ explanation: AIExplanation }>(res);
}

export async function requestExecutiveSummary(
  mode: DataMode,
  auditId: string
): Promise<{ executiveSummary: AIExecutiveSummary }> {
  const res = await fetch('/api/ai/executive-summary', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ mode, auditId }),
  });
  return handleJson<{ executiveSummary: AIExecutiveSummary }>(res);
}
