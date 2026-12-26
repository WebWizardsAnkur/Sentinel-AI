import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Link2,
  Loader2,
  Search,
  Sparkles,
} from 'lucide-react';
import { AUDIT_CATEGORIES } from '../shared/types';
import type {
  AIExecutiveSummary,
  AIExplanation,
  AuditRun,
  DataMode,
  FindingRecord,
  Severity,
} from '../shared/types';
import { requestExecutiveSummary, requestFindingExplanation } from '../lib/api';
import { SeverityText } from './StatusText';

interface RiskIntelligenceViewProps {
  mode: DataMode;
  activeAudit: AuditRun | null;
  aiConfigured: boolean;
  initialFindingId?: string | null;
  onFindingAiUpdated: (findingId: string, explanation: AIExplanation) => void;
  onExecutiveSummaryUpdated: (summary: AIExecutiveSummary) => void;
  onGoToAudit: () => void;
  onJumpToRemediation: (findingId: string) => void;
}

export function RiskIntelligenceView({
  mode,
  activeAudit,
  aiConfigured,
  initialFindingId,
  onFindingAiUpdated,
  onExecutiveSummaryUpdated,
  onGoToAudit,
  onJumpToRemediation,
}: RiskIntelligenceViewProps) {
  const [selectedId, setSelectedId] = useState<string | null>(initialFindingId ?? null);
  const [severityFilter, setSeverityFilter] = useState<Severity | 'All'>('All');
  const [searchQuery, setSearchQuery] = useState('');
  const [loadingFindingId, setLoadingFindingId] = useState<string | null>(null);
  const [loadingSummary, setLoadingSummary] = useState(false);
  const [aiError, setAiError] = useState<string | null>(null);

  const findings = activeAudit?.findings ?? [];

  const filtered = findings.filter((f) => {
    if (severityFilter !== 'All' && f.severity !== severityFilter) return false;
    if (searchQuery.trim()) {
      const q = searchQuery.toLowerCase();
      return (
        f.id.toLowerCase().includes(q) ||
        f.title.toLowerCase().includes(q) ||
        f.description.toLowerCase().includes(q) ||
        f.ruleId.toLowerCase().includes(q)
      );
    }
    return true;
  });

  useEffect(() => {
    if (initialFindingId && findings.some((f) => f.id === initialFindingId)) {
      setSelectedId(initialFindingId);
    }
  }, [initialFindingId, findings]);

  useEffect(() => {
    if (!selectedId && filtered.length > 0) {
      setSelectedId(filtered[0].id);
    } else if (selectedId && !findings.some((f) => f.id === selectedId)) {
      setSelectedId(findings[0]?.id ?? null);
    }
  }, [activeAudit?.id, findings.length, selectedId]);

  if (!activeAudit) {
    return (
      <div className="space-y-6">
        <h1 className="font-display text-2xl font-bold text-slate-50">AI Risk Intelligence</h1>
        <div className="rounded-lg border border-slate-800 bg-[#0B1220] p-8 max-w-xl">
          <p className="text-sm text-slate-300">
            Run a security audit first to inspect evidence-backed findings and generate contextual Gemini risk explanations.
          </p>
          <button
            type="button"
            onClick={onGoToAudit}
            className="mt-5 px-4 py-2 text-xs font-semibold text-[#060B14] bg-cyan-400 hover:bg-cyan-300 rounded-md cursor-pointer"
          >
            Go to Security Audit
          </button>
        </div>
      </div>
    );
  }

  const activeFinding: FindingRecord | null =
    findings.find((f) => f.id === selectedId) ?? filtered[0] ?? null;

  const handleExplain = async (finding: FindingRecord) => {
    setAiError(null);
    setLoadingFindingId(finding.id);
    try {
      const res = await requestFindingExplanation(mode, activeAudit.id, finding.id);
      onFindingAiUpdated(finding.id, res.explanation);
    } catch (err) {
      setAiError(
        err instanceof Error
          ? err.message
          : 'AI explanation unavailable. All deterministic evidence and remediation guidance remain intact.'
      );
    } finally {
      setLoadingFindingId(null);
    }
  };

  const handleExecutiveSummary = async () => {
    setAiError(null);
    setLoadingSummary(true);
    try {
      const res = await requestExecutiveSummary(mode, activeAudit.id);
      onExecutiveSummaryUpdated(res.executiveSummary);
    } catch (err) {
      setAiError(
        err instanceof Error
          ? err.message
          : 'Executive summary unavailable. Deterministic audit reporting remains unaffected.'
      );
    } finally {
      setLoadingSummary(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div>
          <p className="text-xs font-mono text-slate-400">
            {mode === 'demo' ? 'DEMONSTRATION DATA' : 'LIVE WORKSPACE'} · {activeAudit.id}
          </p>
          <h1 className="mt-1 font-display text-2xl font-bold tracking-tight text-slate-50">
            AI Risk Intelligence
          </h1>
          <p className="mt-1 text-sm text-slate-400 max-w-2xl">
            Every finding below is grounded in uploaded configuration evidence. Gemini adds plain-language risk context, cross-finding relationships, and remediation guidance without altering deterministic outcomes.
          </p>
        </div>

        <button
          type="button"
          disabled={loadingSummary}
          onClick={() => void handleExecutiveSummary()}
          className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-[#060B14] bg-cyan-400 hover:bg-cyan-300 disabled:opacity-60 rounded-md transition-colors whitespace-nowrap self-start md:self-auto cursor-pointer"
        >
          {loadingSummary ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Sparkles className="h-3.5 w-3.5" />}
          {activeAudit.aiExecutiveSummary ? 'Refresh Executive Summary' : 'Generate AI Executive Summary'}
        </button>
      </div>

      {!aiConfigured && (
        <div className="rounded-md border border-amber-500/30 bg-amber-500/10 px-4 py-3 text-xs text-amber-200 flex items-center gap-2.5">
          <AlertTriangle className="h-4 w-4 shrink-0 text-amber-400" />
          <span>
            Gemini API key is not configured in this environment. Deterministic findings, evidence, and baseline remediations continue working normally.
          </span>
        </div>
      )}

      {aiError && (
        <div className="rounded-md border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-200">
          {aiError}
        </div>
      )}

      {/* Executive Summary Card */}
      {activeAudit.aiExecutiveSummary && (
        <div className="rounded-lg border border-cyan-500/30 bg-[#0B1220] p-6 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <h2 className="font-display text-base font-semibold text-slate-100">
              AI Executive Audit Synthesis
            </h2>
            <span className="text-[11px] font-mono text-slate-500">
              Generated {new Date(activeAudit.aiExecutiveSummary.generatedAt).toLocaleString('en-US')} · {activeAudit.aiExecutiveSummary.model}
            </span>
          </div>

          <p className="text-sm leading-relaxed text-slate-300">
            {activeAudit.aiExecutiveSummary.overview}
          </p>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-6 pt-3 border-t border-slate-800">
            <div>
              <h3 className="text-xs font-semibold text-cyan-300 mb-2">Key Risk Themes</h3>
              <ul className="space-y-1.5 text-xs text-slate-300 list-disc pl-4">
                {activeAudit.aiExecutiveSummary.keyThemes.map((t, i) => (
                  <li key={i}>{t}</li>
                ))}
              </ul>
            </div>
            <div>
              <h3 className="text-xs font-semibold text-cyan-300 mb-2">Cross-Finding Relationships</h3>
              <ul className="space-y-1.5 text-xs text-slate-300 list-disc pl-4">
                {activeAudit.aiExecutiveSummary.crossFindingRelationships.map((r, i) => (
                  <li key={i}>{r}</li>
                ))}
              </ul>
            </div>
          </div>

          {activeAudit.aiExecutiveSummary.priorityActions.length > 0 && (
            <div className="pt-3 border-t border-slate-800">
              <h3 className="text-xs font-semibold text-cyan-300 mb-2.5">Prioritized Remediation Sequence</h3>
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
                {activeAudit.aiExecutiveSummary.priorityActions.map((act) => (
                  <div key={act.priority} className="rounded-md border border-slate-800 bg-[#060B14] p-3.5">
                    <p className="text-[11px] font-mono text-cyan-400">Priority {act.priority} · {act.relatedControl}</p>
                    <p className="mt-1 text-xs font-semibold text-slate-100">{act.title}</p>
                    <p className="mt-1 text-[11px] text-slate-400 leading-relaxed">{act.rationale}</p>
                  </div>
                ))}
              </div>
            </div>
          )}

          <p className="text-[11px] text-slate-500 border-t border-slate-800 pt-3">
            {activeAudit.aiExecutiveSummary.evidenceLimitations}
          </p>
        </div>
      )}

      {/* Findings Master-Detail */}
      {findings.length === 0 ? (
        <div className="rounded-lg border border-slate-800 bg-[#0B1220] p-8 text-sm text-slate-300">
          No failing or partial rules were detected in this audit snapshot. Check the Compliance Centre for any insufficient-evidence gaps.
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          {/* Finding Selector List */}
          <div className="lg:col-span-5 rounded-lg border border-slate-800 bg-[#0B1220] flex flex-col max-h-[680px]">
            <div className="p-4 border-b border-slate-800 space-y-3">
              <div className="relative">
                <Search className="absolute left-3 top-1/2 -translate-y-1/2 h-3.5 w-3.5 text-slate-500" />
                <input
                  type="text"
                  placeholder="Search findings by ID, title, or rule..."
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  className="w-full rounded-md border border-slate-700 bg-[#060B14] pl-8 pr-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-400 focus:outline-none"
                />
              </div>
              <div className="flex flex-wrap items-center gap-1">
                {(['All', 'Critical', 'High', 'Medium', 'Low'] as const).map((sev) => (
                  <button
                    key={sev}
                    type="button"
                    onClick={() => setSeverityFilter(sev)}
                    className={`px-2.5 py-1 text-[11px] font-medium rounded transition-colors cursor-pointer whitespace-nowrap ${
                      severityFilter === sev
                        ? 'bg-slate-800 text-slate-100'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {sev}
                  </button>
                ))}
              </div>
            </div>

            <div className="overflow-y-auto divide-y divide-slate-800/70">
              {filtered.map((f) => {
                const selected = activeFinding?.id === f.id;
                return (
                  <button
                    key={f.id}
                    type="button"
                    onClick={() => setSelectedId(f.id)}
                    className={`w-full text-left px-4 py-3.5 transition-colors cursor-pointer ${
                      selected ? 'bg-slate-800/55' : 'hover:bg-slate-800/25'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-[11px] text-cyan-300 tabular-nums">{f.id}</span>
                      <SeverityText severity={f.severity} />
                    </div>
                    <p className="mt-1 text-xs font-semibold text-slate-100 line-clamp-2">{f.title}</p>
                    <p className="mt-1 text-[11px] text-slate-500">
                      {AUDIT_CATEGORIES.find((c) => c.id === f.category)?.label} · Confidence: {f.confidence}
                      {f.aiExplanation ? ' · AI Explained' : ''}
                    </p>
                  </button>
                );
              })}
              {filtered.length === 0 && (
                <p className="p-5 text-xs text-slate-500">No findings match your current filters.</p>
              )}
            </div>
          </div>

          {/* Detail Inspector */}
          <div className="lg:col-span-7">
            {activeFinding && (
              <div className="rounded-lg border border-slate-800 bg-[#0B1220] p-6 space-y-6">
                <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-800 pb-5">
                  <div>
                    <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
                      <span className="text-cyan-300">{activeFinding.id}</span>
                      <span aria-hidden="true">·</span>
                      <span>Rule {activeFinding.ruleId}</span>
                      <span aria-hidden="true">·</span>
                      <span>Confidence: {activeFinding.confidence}</span>
                    </div>
                    <h2 className="mt-2 font-display text-xl font-bold text-slate-50">
                      {activeFinding.title}
                    </h2>
                    <div className="mt-2 flex flex-wrap items-center gap-4 text-xs text-slate-400">
                      <SeverityText severity={activeFinding.severity} />
                      <span>
                        Outcome: <span className="text-slate-200 capitalize">{activeFinding.outcome}</span>
                      </span>
                      <span>
                        Controls: <span className="font-mono text-slate-300">{activeFinding.regulatoryControls.join(', ')}</span>
                      </span>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      disabled={loadingFindingId === activeFinding.id}
                      onClick={() => void handleExplain(activeFinding)}
                      className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-[#060B14] bg-cyan-400 hover:bg-cyan-300 disabled:opacity-60 rounded-md transition-colors cursor-pointer whitespace-nowrap"
                    >
                      {loadingFindingId === activeFinding.id ? (
                        <Loader2 className="h-3.5 w-3.5 animate-spin" />
                      ) : (
                        <Sparkles className="h-3.5 w-3.5" />
                      )}
                      {activeFinding.aiExplanation ? 'Re-run AI Analysis' : 'Explain with Gemini'}
                    </button>
                    <button
                      type="button"
                      onClick={() => onJumpToRemediation(activeFinding.id)}
                      className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-200 border border-slate-700 hover:border-slate-500 rounded-md cursor-pointer whitespace-nowrap"
                    >
                      Track Remediation
                      <ArrowRight className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>

                {/* Deterministic Evidence */}
                <div className="space-y-2">
                  <h3 className="text-xs font-semibold text-slate-200">Deterministic Finding Description</h3>
                  <p className="text-sm leading-relaxed text-slate-300">{activeFinding.description}</p>
                </div>

                <div className="space-y-2">
                  <h3 className="text-xs font-semibold text-slate-200">Supporting Evidence from Uploaded Data</h3>
                  <div className="rounded-md border border-slate-800 bg-[#060B14] p-4 font-mono text-xs space-y-1.5">
                    {activeFinding.evidence.length > 0 ? (
                      activeFinding.evidence.map((ev, i) => (
                        <div key={i} className="text-slate-300 break-all">
                          <span className="text-slate-500">{ev.sourceFile} · </span>
                          <span className="text-cyan-300">{ev.field}</span>
                          <span className="text-slate-500"> = </span>
                          <span className="text-slate-100">{ev.value}</span>
                          {ev.note && <span className="block text-[11px] text-amber-300 mt-0.5">{ev.note}</span>}
                        </div>
                      ))
                    ) : (
                      <p className="text-slate-500">No direct evidence captured.</p>
                    )}
                  </div>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                  <div>
                    <h3 className="text-xs font-semibold text-slate-200 mb-1.5">Potential Impact</h3>
                    <p className="text-xs leading-relaxed text-slate-400">{activeFinding.potentialImpact}</p>
                  </div>
                  <div>
                    <h3 className="text-xs font-semibold text-slate-200 mb-1.5">Baseline Remediation</h3>
                    <p className="text-xs leading-relaxed text-slate-400">{activeFinding.recommendedRemediation}</p>
                  </div>
                </div>

                {/* Gemini Contextual Explanation */}
                {activeFinding.aiExplanation && (
                  <div className="rounded-md border border-cyan-500/30 bg-cyan-500/[0.04] p-5 space-y-4">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <h3 className="font-display text-sm font-semibold text-cyan-300">
                        Gemini Contextual Risk Analysis
                      </h3>
                      <span className="text-[11px] font-mono text-slate-500">
                        {activeFinding.aiExplanation.model} · {new Date(activeFinding.aiExplanation.generatedAt).toLocaleString('en-US')}
                      </span>
                    </div>

                    <p className="text-xs leading-relaxed text-slate-200">{activeFinding.aiExplanation.summary}</p>

                    <div>
                      <h4 className="text-[11px] font-semibold text-slate-300 mb-1">Plain-Language Risk</h4>
                      <p className="text-xs leading-relaxed text-slate-400">{activeFinding.aiExplanation.plainLanguageRisk}</p>
                    </div>

                    <div>
                      <h4 className="text-[11px] font-semibold text-slate-300 mb-1.5">Actionable Remediation Steps</h4>
                      <ol className="list-decimal pl-4 space-y-1 text-xs text-slate-300">
                        {activeFinding.aiExplanation.contextualRemediation.map((step, i) => (
                          <li key={i}>{step}</li>
                        ))}
                      </ol>
                    </div>

                    <div>
                      <h4 className="text-[11px] font-semibold text-slate-300 mb-1.5">Verification Checks</h4>
                      <ul className="list-disc pl-4 space-y-1 text-xs text-slate-400">
                        {activeFinding.aiExplanation.verificationSteps.map((step, i) => (
                          <li key={i}>{step}</li>
                        ))}
                      </ul>
                    </div>

                    {activeFinding.aiExplanation.relatedFindingIds.length > 0 && (
                      <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-slate-800/80">
                        <span className="inline-flex items-center gap-1 text-[11px] text-slate-400">
                          <Link2 className="h-3.5 w-3.5" />
                          Related findings:
                        </span>
                        {activeFinding.aiExplanation.relatedFindingIds.map((rid) => (
                          <button
                            key={rid}
                            type="button"
                            onClick={() => setSelectedId(rid)}
                            className="font-mono text-[11px] text-cyan-300 hover:underline cursor-pointer"
                          >
                            {rid}
                          </button>
                        ))}
                      </div>
                    )}

                    <p className="text-[11px] text-slate-500 border-t border-slate-800/80 pt-2.5">
                      {activeFinding.aiExplanation.caveats}
                    </p>
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
