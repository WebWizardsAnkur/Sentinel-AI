import { useRef, useState } from 'react';
import {
  AlertTriangle,
  Check,
  Download,
  FileCode2,
  Loader2,
  Play,
  Trash2,
  Upload,
} from 'lucide-react';
import { DOWNLOADABLE_SAMPLE_TEMPLATES } from '../shared/demoData';
import { AUDIT_CATEGORIES } from '../shared/types';
import type { AuditCategoryId, AuditRun, DataMode, ParsedConfigFile } from '../shared/types';
import { deleteLiveAudit, previewUploadFiles, runAudit } from '../lib/api';
import { downloadSampleFile } from '../lib/exports';
import { OutcomeText, SeverityText } from './StatusText';

interface AuditModuleViewProps {
  mode: DataMode;
  audits: AuditRun[];
  activeAudit: AuditRun | null;
  onAuditCompleted: (audit: AuditRun) => Promise<void>;
  onSelectAudit: (auditId: string) => void;
  onAuditDeleted: () => Promise<void>;
  onOpenRiskIntelligence: () => void;
}

export function AuditModuleView({
  mode,
  audits,
  activeAudit,
  onAuditCompleted,
  onSelectAudit,
  onAuditDeleted,
  onOpenRiskIntelligence,
}: AuditModuleViewProps) {
  const fileInputRef = useRef<HTMLInputElement>(null);
  const [parsedFiles, setParsedFiles] = useState<ParsedConfigFile[]>([]);
  const [selectedCategories, setSelectedCategories] = useState<AuditCategoryId[]>(
    AUDIT_CATEGORIES.map((c) => c.id)
  );
  const [auditTitle, setAuditTitle] = useState('Production Configuration Security Audit');
  const [scopeDescription, setScopeDescription] = useState('');
  const [isDragging, setIsDragging] = useState(false);
  const [isUploading, setIsUploading] = useState(false);
  const [isRunning, setIsRunning] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [warningList, setWarningList] = useState<string[]>([]);
  const [inspectFileId, setInspectFileId] = useState<string | null>(null);
  const [ruleFilter, setRuleFilter] = useState<'all' | 'issues' | 'insufficient' | 'pass'>('all');

  const handleFiles = async (fileList: FileList | File[]) => {
    const files = Array.from(fileList);
    if (files.length === 0) return;
    setErrorMsg(null);
    setWarningList([]);
    setIsUploading(true);
    try {
      const res = await previewUploadFiles(files);
      setParsedFiles((prev) => {
        const merged = [...prev, ...res.parsedFiles];
        if (!inspectFileId && merged.length > 0) setInspectFileId(merged[0].id);
        return merged;
      });
      if (res.errors.length > 0) {
        setWarningList(res.errors);
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to parse uploaded configuration file(s).');
    } finally {
      setIsUploading(false);
      if (fileInputRef.current) fileInputRef.current.value = '';
    }
  };

  const toggleCategory = (id: AuditCategoryId) => {
    setSelectedCategories((prev) =>
      prev.includes(id) ? prev.filter((c) => c !== id) : [...prev, id]
    );
  };

  const handleRunAudit = async () => {
    setErrorMsg(null);
    if (parsedFiles.length === 0) {
      setErrorMsg('Upload at least one valid configuration snapshot (.json, .csv, or .txt) before running an audit.');
      return;
    }
    if (selectedCategories.length === 0) {
      setErrorMsg('Select at least one audit category to evaluate.');
      return;
    }
    if (auditTitle.trim().length < 2) {
      setErrorMsg('Provide a descriptive title for this audit run.');
      return;
    }
    setIsRunning(true);
    try {
      const res = await runAudit({
        title: auditTitle.trim(),
        scopeDescription: scopeDescription.trim(),
        selectedCategories,
        files: parsedFiles,
      });
      setParsedFiles([]);
      setInspectFileId(null);
      setWarningList([]);
      await onAuditCompleted(res.audit);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Audit execution failed.');
    } finally {
      setIsRunning(false);
    }
  };

  const handleDeleteAudit = async (auditId: string) => {
    try {
      await deleteLiveAudit(auditId);
      await onAuditDeleted();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Could not delete audit.');
    }
  };

  const inspectedFile = parsedFiles.find((f) => f.id === inspectFileId) ?? parsedFiles[0] ?? null;

  const visibleRuleResults = (activeAudit?.ruleResults ?? []).filter((r) => {
    if (ruleFilter === 'issues') return r.outcome === 'fail' || r.outcome === 'partial';
    if (ruleFilter === 'insufficient') return r.outcome === 'insufficient_evidence';
    if (ruleFilter === 'pass') return r.outcome === 'pass';
    return true;
  });

  return (
    <div className="space-y-8">
      <div>
        <p className="text-xs font-mono text-slate-400">
          Security Audit Module · Safe Memory Parsing · Deterministic Rule Engine
        </p>
        <h1 className="mt-1 font-display text-2xl font-bold tracking-tight text-slate-50">
          Upload &amp; Assess Configuration Snapshots
        </h1>
        <p className="mt-1 text-sm text-slate-400 max-w-3xl">
          All uploaded files are treated strictly as untrusted data and stored in your <span className="text-slate-200 font-medium">Live Workspace</span> (never mixed with demonstration records). Sentinel AI never executes uploaded code or claims to inspect fields that were not provided.
        </p>
      </div>

      {mode === 'demo' && (
        <div className="rounded-md border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-xs text-amber-200 flex items-center gap-2.5">
          <AlertTriangle className="h-4 w-4 shrink-0 text-amber-400" />
          <span>
            You are currently viewing Demonstration Data. Running a new audit below automatically saves the result to your isolated <strong>Live Workspace</strong> so real and sample findings remain strictly separated.
          </span>
        </div>
      )}

      {/* Upload & Scope Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-7 space-y-5">
          {/* Drop Zone */}
          <div
            onDragOver={(e) => {
              e.preventDefault();
              setIsDragging(true);
            }}
            onDragLeave={() => setIsDragging(false)}
            onDrop={(e) => {
              e.preventDefault();
              setIsDragging(false);
              if (e.dataTransfer.files) void handleFiles(e.dataTransfer.files);
            }}
            className={`rounded-lg border border-dashed p-8 text-center transition-colors ${
              isDragging
                ? 'border-cyan-400 bg-cyan-400/5'
                : 'border-slate-700 bg-[#0B1220] hover:border-slate-500'
            }`}
          >
            <Upload className="mx-auto h-7 w-7 text-cyan-400 mb-3" />
            <h2 className="font-display text-base font-semibold text-slate-100">
              Drop configuration files or browse
            </h2>
            <p className="mt-1.5 text-xs text-slate-400">
              Supports JSON, CSV, and TXT / INI snapshots · Max 2 MB per file · Up to 10 files per run
            </p>
            <input
              ref={fileInputRef}
              type="file"
              accept=".json,.csv,.txt,.ini,.conf,.cfg"
              multiple
              onChange={(e) => e.target.files && void handleFiles(e.target.files)}
              className="sr-only"
            />
            <div className="mt-5 flex flex-wrap items-center justify-center gap-3">
              <button
                type="button"
                disabled={isUploading}
                onClick={() => fileInputRef.current?.click()}
                className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-[#060B14] bg-cyan-400 hover:bg-cyan-300 disabled:opacity-60 rounded-md transition-colors cursor-pointer"
              >
                {isUploading ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Upload className="h-3.5 w-3.5" />}
                {isUploading ? 'Parsing safely...' : 'Select Files'}
              </button>
              {(['json', 'txt', 'csv'] as const).map((ext) => (
                <button
                  key={ext}
                  type="button"
                  onClick={() =>
                    downloadSampleFile(
                      DOWNLOADABLE_SAMPLE_TEMPLATES[ext].fileName,
                      DOWNLOADABLE_SAMPLE_TEMPLATES[ext].content
                    )
                  }
                  className="inline-flex items-center gap-1.5 px-3 py-2 text-xs text-slate-300 border border-slate-700 hover:border-slate-500 rounded-md transition-colors cursor-pointer"
                >
                  <Download className="h-3.5 w-3.5" />
                  Template .{ext}
                </button>
              ))}
            </div>
          </div>

          {errorMsg && (
            <div className="rounded-md border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-200">
              {errorMsg}
            </div>
          )}

          {warningList.length > 0 && (
            <div className="rounded-md border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-xs text-amber-200 space-y-1">
              <p className="font-semibold">Some files could not be parsed:</p>
              {warningList.map((w, i) => (
                <p key={i}>{w}</p>
              ))}
            </div>
          )}

          {/* Review Parsed Data BEFORE analysis */}
          {parsedFiles.length > 0 && (
            <div className="rounded-lg border border-slate-800 bg-[#0B1220] overflow-hidden">
              <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between gap-4">
                <h3 className="font-display text-sm font-semibold text-slate-100">
                  Review Uploaded Data ({parsedFiles.length} file{parsedFiles.length === 1 ? '' : 's'})
                </h3>
                <button
                  type="button"
                  onClick={() => {
                    setParsedFiles([]);
                    setInspectFileId(null);
                  }}
                  className="text-xs text-slate-400 hover:text-rose-400 cursor-pointer"
                >
                  Clear All
                </button>
              </div>

              <div className="divide-y divide-slate-800/70">
                {parsedFiles.map((f) => (
                  <div
                    key={f.id}
                    className={`px-5 py-3 flex items-center justify-between gap-3 cursor-pointer transition-colors ${
                      inspectedFile?.id === f.id ? 'bg-slate-800/40' : 'hover:bg-slate-800/20'
                    }`}
                    onClick={() => setInspectFileId(f.id)}
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-2 text-xs font-medium text-slate-100">
                        <FileCode2 className="h-3.5 w-3.5 text-cyan-400 shrink-0" />
                        <span className="truncate">{f.fileName}</span>
                      </div>
                      <p className="mt-0.5 text-[11px] font-mono text-slate-500">
                        {f.fileType.toUpperCase()} · {Object.keys(f.fields).length} extracted field(s) · {(f.sizeBytes / 1024).toFixed(1)} KB
                      </p>
                      {f.untrustedInputFlags.length > 0 && (
                        <p className="mt-1 text-[11px] text-amber-300">
                          Flagged untrusted instruction-like content — neutralized and ignored as commands.
                        </p>
                      )}
                    </div>
                    <button
                      type="button"
                      aria-label={`Remove ${f.fileName}`}
                      onClick={(e) => {
                        e.stopPropagation();
                        setParsedFiles((prev) => prev.filter((item) => item.id !== f.id));
                      }}
                      className="p-1.5 text-slate-400 hover:text-rose-400 transition-colors cursor-pointer"
                    >
                      <Trash2 className="h-4 w-4" />
                    </button>
                  </div>
                ))}
              </div>

              {inspectedFile && (
                <div className="border-t border-slate-800 max-h-64 overflow-y-auto">
                  <table className="w-full text-left text-[11px]">
                    <thead className="sticky top-0 bg-[#0F172A] text-slate-400 border-b border-slate-800">
                      <tr>
                        <th className="px-5 py-2 font-medium">Normalized Field</th>
                        <th className="px-5 py-2 font-medium">Parsed Value</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/50 font-mono">
                      {inspectedFile.previewRows.map((row, idx) => (
                        <tr key={`${row.key}-${idx}`}>
                          <td className="px-5 py-1.5 text-cyan-300/90 break-all">{row.key}</td>
                          <td className="px-5 py-1.5 text-slate-300 break-all">{row.value}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}
        </div>

        {/* Audit Configuration Panel */}
        <div className="lg:col-span-5 space-y-5">
          <div className="rounded-lg border border-slate-800 bg-[#0B1220] p-6 space-y-5">
            <h2 className="font-display text-base font-semibold text-slate-100">Assessment Scope</h2>

            <div>
              <label htmlFor="audit-title" className="block text-xs font-medium text-slate-300 mb-1.5">
                Audit Title
              </label>
              <input
                id="audit-title"
                type="text"
                value={auditTitle}
                onChange={(e) => setAuditTitle(e.target.value)}
                className="w-full rounded-md border border-slate-700 bg-[#060B14] px-3 py-2 text-sm text-slate-100 focus:border-cyan-400 focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="audit-scope" className="block text-xs font-medium text-slate-300 mb-1.5">
                Scope Notes (optional)
              </label>
              <textarea
                id="audit-scope"
                rows={2}
                placeholder="e.g., Production AWS account, identity provider, and core processor registry."
                value={scopeDescription}
                onChange={(e) => setScopeDescription(e.target.value)}
                className="w-full rounded-md border border-slate-700 bg-[#060B14] px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-400 focus:outline-none resize-none"
              />
            </div>

            <div>
              <div className="flex items-center justify-between mb-2">
                <span className="text-xs font-medium text-slate-300">
                  Audit Categories ({selectedCategories.length}/{AUDIT_CATEGORIES.length})
                </span>
                <button
                  type="button"
                  onClick={() =>
                    setSelectedCategories(
                      selectedCategories.length === AUDIT_CATEGORIES.length
                        ? []
                        : AUDIT_CATEGORIES.map((c) => c.id)
                    )
                  }
                  className="text-xs text-cyan-400 hover:text-cyan-300 cursor-pointer"
                >
                  {selectedCategories.length === AUDIT_CATEGORIES.length ? 'Clear all' : 'Select all'}
                </button>
              </div>
              <div className="space-y-1.5">
                {AUDIT_CATEGORIES.map((cat) => {
                  const checked = selectedCategories.includes(cat.id);
                  return (
                    <button
                      key={cat.id}
                      type="button"
                      onClick={() => toggleCategory(cat.id)}
                      className={`w-full flex items-center justify-between gap-3 rounded-md border px-3 py-2 text-left text-xs transition-colors cursor-pointer ${
                        checked
                          ? 'border-cyan-500/50 bg-cyan-500/10 text-slate-100'
                          : 'border-slate-800 bg-[#060B14] text-slate-400 hover:border-slate-700'
                      }`}
                    >
                      <span className="truncate">{cat.label}</span>
                      {checked && <Check className="h-3.5 w-3.5 text-cyan-400 shrink-0" />}
                    </button>
                  );
                })}
              </div>
            </div>

            <button
              type="button"
              disabled={isRunning || parsedFiles.length === 0 || selectedCategories.length === 0}
              onClick={handleRunAudit}
              className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-semibold text-[#060B14] bg-cyan-400 hover:bg-cyan-300 disabled:opacity-45 disabled:cursor-not-allowed rounded-md transition-colors cursor-pointer"
            >
              {isRunning ? <Loader2 className="h-4 w-4 animate-spin" /> : <Play className="h-4 w-4" />}
              {isRunning ? 'Evaluating rules...' : 'Start Automated Assessment'}
            </button>
          </div>
        </div>
      </div>

      {/* Rule Evaluation Results Ledger */}
      {activeAudit && (
        <div className="rounded-lg border border-slate-800 bg-[#0B1220] overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-800 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
            <div>
              <h2 className="font-display text-base font-semibold text-slate-100">
                Rule-by-Rule Assessment Results · {activeAudit.id}
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                {activeAudit.metrics.rulesPassed} passed · {activeAudit.metrics.rulesFailed + activeAudit.metrics.rulesPartial} finding(s) · {activeAudit.metrics.rulesInsufficientEvidence} insufficient evidence
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <div className="flex items-center gap-1 rounded-md bg-[#060B14] p-1 border border-slate-800">
                {(
                  [
                    { id: 'all', label: 'All' },
                    { id: 'issues', label: 'Findings' },
                    { id: 'insufficient', label: 'No Evidence' },
                    { id: 'pass', label: 'Pass' },
                  ] as const
                ).map((tab) => (
                  <button
                    key={tab.id}
                    type="button"
                    onClick={() => setRuleFilter(tab.id)}
                    className={`px-2.5 py-1 text-xs font-medium rounded transition-colors cursor-pointer whitespace-nowrap ${
                      ruleFilter === tab.id
                        ? 'bg-slate-800 text-slate-100'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {tab.label}
                  </button>
                ))}
              </div>

              <button
                type="button"
                onClick={onOpenRiskIntelligence}
                className="px-3 py-1.5 text-xs font-medium text-cyan-300 border border-cyan-500/40 hover:bg-cyan-500/10 rounded-md transition-colors cursor-pointer whitespace-nowrap"
              >
                Open AI Risk Intelligence
              </button>
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="px-6 py-3 font-medium">Rule</th>
                  <th className="px-4 py-3 font-medium">Outcome</th>
                  <th className="px-4 py-3 font-medium">Severity</th>
                  <th className="px-4 py-3 font-medium">Observed Evidence &amp; Rationale</th>
                  <th className="px-6 py-3 font-medium">Controls</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {visibleRuleResults.map((r) => (
                  <tr key={r.ruleId} className="hover:bg-slate-800/25 align-top">
                    <td className="px-6 py-3.5 whitespace-nowrap">
                      <div className="font-mono text-cyan-300">{r.ruleId}</div>
                      <div className="text-slate-200 font-medium mt-0.5 max-w-[200px] whitespace-normal">{r.title}</div>
                    </td>
                    <td className="px-4 py-3.5">
                      <OutcomeText outcome={r.outcome} />
                    </td>
                    <td className="px-4 py-3.5">
                      <SeverityText severity={r.severity} />
                    </td>
                    <td className="px-4 py-3.5 text-slate-300 max-w-md">
                      <p>{r.description}</p>
                      {r.evidence.length > 0 && (
                        <div className="mt-1.5 space-y-0.5 font-mono text-[11px] text-slate-400">
                          {r.evidence.map((e, i) => (
                            <div key={i}>
                              {e.sourceFile} · <span className="text-cyan-300/90">{e.field}</span> = {e.value}
                            </div>
                          ))}
                        </div>
                      )}
                    </td>
                    <td className="px-6 py-3.5 font-mono text-[11px] text-slate-400 whitespace-nowrap">
                      {r.regulatoryControls.join(', ')}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Historical Audits List (Live deletion enabled) */}
      {audits.length > 0 && (
        <div className="rounded-lg border border-slate-800 bg-[#0B1220] overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-800">
            <h2 className="font-display text-sm font-semibold text-slate-100">
              Audit History ({mode === 'demo' ? 'Demonstration' : 'Live Workspace'})
            </h2>
          </div>
          <div className="divide-y divide-slate-800/60">
            {audits.map((a) => (
              <div key={a.id} className="px-6 py-3.5 flex flex-wrap items-center justify-between gap-4">
                <button
                  type="button"
                  onClick={() => onSelectAudit(a.id)}
                  className="text-left min-w-0 flex-1 cursor-pointer"
                >
                  <p className="text-sm font-medium text-slate-100 hover:text-cyan-300 transition-colors truncate">
                    {a.title}
                  </p>
                  <p className="text-xs font-mono text-slate-500 mt-0.5 tabular-nums">
                    {a.id} · {new Date(a.createdAt).toLocaleString('en-US')} · {a.findings.length} finding(s) · {a.metrics.evidenceCoveragePercent}% evidence coverage
                  </p>
                </button>
                {mode === 'live' && (
                  <button
                    type="button"
                    onClick={() => void handleDeleteAudit(a.id)}
                    className="p-1.5 text-slate-500 hover:text-rose-400 transition-colors cursor-pointer"
                    aria-label={`Delete audit ${a.id}`}
                  >
                    <Trash2 className="h-4 w-4" />
                  </button>
                )}
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
