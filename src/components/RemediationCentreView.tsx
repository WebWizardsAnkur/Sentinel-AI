import { useEffect, useState } from 'react';
import { ChevronDown, ChevronUp, History, Save } from 'lucide-react';
import type {
  AuditRun,
  DataMode,
  RemediationRecord,
  RemediationStatus,
  Severity,
} from '../shared/types';
import { updateRemediation } from '../lib/api';
import { RemediationStatusText, SeverityText } from './StatusText';

interface RemediationCentreViewProps {
  mode: DataMode;
  activeAudit: AuditRun | null;
  remediations: Record<string, RemediationRecord>;
  focusedFindingId: string | null;
  onRemediationUpdated: (record: RemediationRecord) => void;
  onGoToAudit: () => void;
}

export function RemediationCentreView({
  mode,
  activeAudit,
  remediations,
  focusedFindingId,
  onRemediationUpdated,
  onGoToAudit,
}: RemediationCentreViewProps) {
  const [statusFilter, setStatusFilter] = useState<RemediationStatus | 'ALL'>('ALL');
  const [expandedId, setExpandedId] = useState<string | null>(focusedFindingId);
  const [drafts, setDrafts] = useState<
    Record<
      string,
      {
        status: RemediationStatus;
        priority: Severity;
        owner: string;
        dueDate: string;
        resolutionNotes: string;
      }
    >
  >({});
  const [savingId, setSavingId] = useState<string | null>(null);
  const [toastMsg, setToastMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    if (focusedFindingId) setExpandedId(focusedFindingId);
  }, [focusedFindingId]);

  if (!activeAudit) {
    return (
      <div className="space-y-6">
        <h1 className="font-display text-2xl font-bold text-slate-50">Remediation Centre</h1>
        <div className="rounded-lg border border-slate-800 bg-[#0B1220] p-8 max-w-xl">
          <p className="text-sm text-slate-300">
            Run a security audit first to populate the remediation tracker with owners, deadlines, and audit trails.
          </p>
          <button
            type="button"
            onClick={onGoToAudit}
            className="mt-5 px-4 py-2 text-xs font-semibold text-[#060B14] bg-cyan-400 hover:bg-cyan-300 rounded-md cursor-pointer"
          >
            Start Security Audit
          </button>
        </div>
      </div>
    );
  }

  const getDraft = (findingId: string, rec: RemediationRecord | undefined, defaultPriority: Severity) => {
    if (drafts[findingId]) return drafts[findingId];
    return {
      status: rec?.status ?? 'Open',
      priority: rec?.priority ?? defaultPriority,
      owner: rec?.owner ?? '',
      dueDate: rec?.dueDate ?? '',
      resolutionNotes: rec?.resolutionNotes ?? '',
    };
  };

  const setDraftField = (
    findingId: string,
    rec: RemediationRecord | undefined,
    defaultPriority: Severity,
    patch: Partial<{
      status: RemediationStatus;
      priority: Severity;
      owner: string;
      dueDate: string;
      resolutionNotes: string;
    }>
  ) => {
    setDrafts((prev) => ({
      ...prev,
      [findingId]: {
        ...getDraft(findingId, rec, defaultPriority),
        ...patch,
      },
    }));
  };

  const handleSave = async (findingId: string, rec: RemediationRecord | undefined, defaultPriority: Severity) => {
    setErrorMsg(null);
    setToastMsg(null);
    const d = getDraft(findingId, rec, defaultPriority);
    setSavingId(findingId);
    try {
      const res = await updateRemediation(mode, findingId, {
        status: d.status,
        priority: d.priority,
        owner: d.owner,
        dueDate: d.dueDate,
        resolutionNotes: d.resolutionNotes,
      });
      onRemediationUpdated(res.remediation);
      setDrafts((prev) => {
        const next = { ...prev };
        delete next[findingId];
        return next;
      });
      setToastMsg(`Saved remediation changes for ${findingId}.`);
      setTimeout(() => setToastMsg(null), 3000);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to save remediation record.');
    } finally {
      setSavingId(null);
    }
  };

  const findings = activeAudit.findings.filter((f) => {
    const status = remediations[f.id]?.status ?? 'Open';
    if (statusFilter !== 'ALL' && status !== statusFilter) return false;
    return true;
  });

  const counts = {
    Open: activeAudit.findings.filter((f) => (remediations[f.id]?.status ?? 'Open') === 'Open').length,
    'In progress': activeAudit.findings.filter((f) => remediations[f.id]?.status === 'In progress').length,
    Resolved: activeAudit.findings.filter((f) => remediations[f.id]?.status === 'Resolved').length,
    'Accepted risk': activeAudit.findings.filter((f) => remediations[f.id]?.status === 'Accepted risk').length,
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div>
          <p className="text-xs font-mono text-slate-400">
            {mode === 'demo' ? 'DEMONSTRATION DATA' : 'LIVE WORKSPACE'} · {activeAudit.id}
          </p>
          <h1 className="mt-1 font-display text-2xl font-bold tracking-tight text-slate-50">
            Remediation Centre
          </h1>
          <p className="mt-1 text-sm text-slate-400 max-w-2xl">
            Assign ownership, target due dates, and closure notes for every finding. Every modification is logged chronologically in the item&apos;s change history.
          </p>
        </div>
      </div>

      {/* Summary Counts */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-px bg-slate-800/80 border border-slate-800/80 rounded-lg overflow-hidden">
        {(
          [
            { label: 'Open', val: counts.Open, color: 'text-rose-400' },
            { label: 'In progress', val: counts['In progress'], color: 'text-cyan-300' },
            { label: 'Resolved', val: counts.Resolved, color: 'text-emerald-400' },
            { label: 'Accepted risk', val: counts['Accepted risk'], color: 'text-amber-400' },
          ] as const
        ).map((item) => (
          <button
            key={item.label}
            type="button"
            onClick={() => setStatusFilter(statusFilter === item.label ? 'ALL' : item.label)}
            className={`bg-[#0B1220] p-4 text-left transition-colors hover:bg-slate-800/40 cursor-pointer ${
              statusFilter === item.label ? 'ring-1 ring-inset ring-cyan-400/60' : ''
            }`}
          >
            <p className="text-[11px] text-slate-400">{item.label}</p>
            <p className={`mt-1 font-display text-2xl font-bold tabular-nums ${item.color}`}>{item.val}</p>
          </button>
        ))}
      </div>

      {toastMsg && (
        <div className="rounded-md border border-emerald-500/30 bg-emerald-500/10 px-4 py-2.5 text-xs text-emerald-200">
          {toastMsg}
        </div>
      )}
      {errorMsg && (
        <div className="rounded-md border border-rose-500/40 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-200">
          {errorMsg}
        </div>
      )}

      {/* Remediation Accordion Table */}
      <div className="space-y-3">
        {findings.length === 0 ? (
          <div className="rounded-lg border border-slate-800 bg-[#0B1220] p-8 text-sm text-slate-400">
            No remediation items match the selected filter.
          </div>
        ) : (
          findings.map((f) => {
            const rec = remediations[f.id];
            const isOpen = expandedId === f.id;
            const draft = getDraft(f.id, rec, f.severity);
            const isDirty = Boolean(drafts[f.id]);

            return (
              <div key={f.id} className="rounded-lg border border-slate-800 bg-[#0B1220] overflow-hidden">
                <button
                  type="button"
                  onClick={() => setExpandedId(isOpen ? null : f.id)}
                  className="w-full px-5 py-4 flex flex-wrap items-center justify-between gap-4 text-left hover:bg-slate-800/30 transition-colors cursor-pointer"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-3 text-xs">
                      <span className="font-mono text-cyan-300 tabular-nums">{f.id}</span>
                      <SeverityText severity={rec?.priority ?? f.severity} />
                      <RemediationStatusText status={rec?.status ?? 'Open'} />
                      {rec?.owner && <span className="text-slate-400">Owner: {rec.owner}</span>}
                      {rec?.dueDate && <span className="font-mono text-slate-500">Due {rec.dueDate}</span>}
                    </div>
                    <p className="mt-1.5 text-sm font-semibold text-slate-100">{f.title}</p>
                  </div>
                  {isOpen ? (
                    <ChevronUp className="h-4 w-4 text-slate-400 shrink-0" />
                  ) : (
                    <ChevronDown className="h-4 w-4 text-slate-400 shrink-0" />
                  )}
                </button>

                {isOpen && (
                  <div className="border-t border-slate-800 p-5 space-y-5 bg-[#080E1A]">
                    <p className="text-xs leading-relaxed text-slate-300">
                      <span className="font-semibold text-slate-100">Suggested action:</span> {f.recommendedRemediation}
                    </p>

                    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
                      <div>
                        <label className="block text-[11px] font-medium text-slate-400 mb-1">Status</label>
                        <select
                          value={draft.status}
                          onChange={(e) =>
                            setDraftField(f.id, rec, f.severity, { status: e.target.value as RemediationStatus })
                          }
                          className="w-full rounded-md border border-slate-700 bg-[#060B14] px-3 py-2 text-xs text-slate-100 focus:border-cyan-400 focus:outline-none"
                        >
                          <option value="Open">Open</option>
                          <option value="In progress">In progress</option>
                          <option value="Resolved">Resolved</option>
                          <option value="Accepted risk">Accepted risk</option>
                        </select>
                      </div>

                      <div>
                        <label className="block text-[11px] font-medium text-slate-400 mb-1">Priority</label>
                        <select
                          value={draft.priority}
                          onChange={(e) =>
                            setDraftField(f.id, rec, f.severity, { priority: e.target.value as Severity })
                          }
                          className="w-full rounded-md border border-slate-700 bg-[#060B14] px-3 py-2 text-xs text-slate-100 focus:border-cyan-400 focus:outline-none"
                        >
                          <option value="Critical">Critical</option>
                          <option value="High">High</option>
                          <option value="Medium">Medium</option>
                          <option value="Low">Low</option>
                        </select>
                      </div>

                      <div>
                        <label className="block text-[11px] font-medium text-slate-400 mb-1">Responsible Person</label>
                        <input
                          type="text"
                          placeholder="e.g., Security Lead"
                          value={draft.owner}
                          onChange={(e) => setDraftField(f.id, rec, f.severity, { owner: e.target.value })}
                          className="w-full rounded-md border border-slate-700 bg-[#060B14] px-3 py-2 text-xs text-slate-100 placeholder:text-slate-600 focus:border-cyan-400 focus:outline-none"
                        />
                      </div>

                      <div>
                        <label className="block text-[11px] font-medium text-slate-400 mb-1">Due Date</label>
                        <input
                          type="date"
                          value={draft.dueDate}
                          onChange={(e) => setDraftField(f.id, rec, f.severity, { dueDate: e.target.value })}
                          className="w-full rounded-md border border-slate-700 bg-[#060B14] px-3 py-2 text-xs text-slate-100 focus:border-cyan-400 focus:outline-none"
                        />
                      </div>
                    </div>

                    <div>
                      <label className="block text-[11px] font-medium text-slate-400 mb-1">Resolution Notes</label>
                      <textarea
                        rows={2}
                        placeholder="Record change ticket IDs, mitigation details, or risk-acceptance justification..."
                        value={draft.resolutionNotes}
                        onChange={(e) => setDraftField(f.id, rec, f.severity, { resolutionNotes: e.target.value })}
                        className="w-full rounded-md border border-slate-700 bg-[#060B14] px-3 py-2 text-xs text-slate-100 placeholder:text-slate-600 focus:border-cyan-400 focus:outline-none resize-none"
                      />
                    </div>

                    <div className="flex items-center justify-between gap-4">
                      <span className="text-[11px] text-slate-500">
                        {rec ? `Last updated ${new Date(rec.updatedAt).toLocaleString('en-US')}` : 'Not yet updated'}
                      </span>
                      <button
                        type="button"
                        disabled={savingId === f.id || !isDirty}
                        onClick={() => void handleSave(f.id, rec, f.severity)}
                        className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-[#060B14] bg-cyan-400 hover:bg-cyan-300 disabled:opacity-40 rounded-md transition-colors cursor-pointer"
                      >
                        <Save className="h-3.5 w-3.5" />
                        {savingId === f.id ? 'Saving...' : 'Save Changes'}
                      </button>
                    </div>

                    {/* History Log */}
                    {rec && rec.history.length > 0 && (
                      <div className="pt-4 border-t border-slate-800/80">
                        <div className="flex items-center gap-1.5 text-[11px] font-semibold text-slate-300 mb-2">
                          <History className="h-3.5 w-3.5 text-cyan-400" />
                          Status Change History
                        </div>
                        <ul className="space-y-1.5 text-[11px] font-mono text-slate-400">
                          {rec.history.map((h) => (
                            <li key={h.id} className="flex flex-wrap items-baseline gap-x-2">
                              <span className="text-slate-500 tabular-nums">{new Date(h.timestamp).toLocaleString('en-US')}</span>
                              <span className="text-cyan-300 capitalize">{h.field}:</span>
                              <span>
                                {h.previousValue ? `${h.previousValue} → ` : ''}
                                <span className="text-slate-200">{h.newValue}</span>
                              </span>
                              {h.note && <span className="font-sans text-slate-500">— {h.note}</span>}
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </div>
                )}
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}
