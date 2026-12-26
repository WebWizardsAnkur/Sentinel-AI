import { useState } from 'react';
import { Download, Info } from 'lucide-react';
import { LEGAL_ASSESSMENT_NOTICE } from '../shared/frameworks';
import type {
  AuditRun,
  ComplianceStatus,
  DataMode,
  FrameworkId,
} from '../shared/types';
import { exportComplianceCsv } from '../lib/exports';
import { ComplianceStatusText } from './StatusText';

interface ComplianceCentreViewProps {
  mode: DataMode;
  activeAudit: AuditRun | null;
  onGoToAudit: () => void;
  onOpenFinding: (findingId: string) => void;
}

export function ComplianceCentreView({
  mode,
  activeAudit,
  onGoToAudit,
  onOpenFinding,
}: ComplianceCentreViewProps) {
  const [frameworkFilter, setFrameworkFilter] = useState<FrameworkId | 'ALL'>('ALL');
  const [statusFilter, setStatusFilter] = useState<ComplianceStatus | 'ALL'>('ALL');

  if (!activeAudit) {
    return (
      <div className="space-y-6">
        <h1 className="font-display text-2xl font-bold text-slate-50">DPDP &amp; CERT-In Compliance Centre</h1>
        <div className="rounded-lg border border-slate-800 bg-[#0B1220] p-8 max-w-xl">
          <p className="text-sm text-slate-300">
            No audit results are available in this workspace yet. Run a security audit to map configuration evidence to DPDP Act 2023, DPDP Rules, and CERT-In Directions 2022.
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

  const controls = activeAudit.complianceEvaluations.filter((c) => {
    if (frameworkFilter !== 'ALL' && c.framework !== frameworkFilter) return false;
    if (statusFilter !== 'ALL' && c.status !== statusFilter) return false;
    return true;
  });

  const cc = activeAudit.metrics.complianceCounts;

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div>
          <p className="text-xs font-mono text-slate-400">
            {mode === 'demo' ? 'DEMONSTRATION DATA' : 'LIVE WORKSPACE'} · {activeAudit.id}
          </p>
          <h1 className="mt-1 font-display text-2xl font-bold tracking-tight text-slate-50">
            DPDP &amp; CERT-In Compliance Centre
          </h1>
          <p className="mt-1 text-sm text-slate-400 max-w-2xl">
            Automated mapping from deterministic rule outcomes to statutory technical requirements. Controls lacking configuration evidence remain explicitly marked Insufficient evidence.
          </p>
        </div>
        <button
          type="button"
          onClick={() => exportComplianceCsv(activeAudit)}
          className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-slate-200 border border-slate-700 hover:border-slate-500 rounded-md transition-colors whitespace-nowrap self-start md:self-auto cursor-pointer"
        >
          <Download className="h-3.5 w-3.5" />
          Export Compliance CSV
        </button>
      </div>

      {/* Explicit Legal vs Technical Distinction Notice */}
      <div className="rounded-md border border-slate-700/80 bg-[#0B1220] px-4 py-3 text-xs text-slate-300 flex items-start gap-2.5">
        <Info className="h-4 w-4 text-cyan-400 shrink-0 mt-0.5" />
        <p className="leading-relaxed">{LEGAL_ASSESSMENT_NOTICE}</p>
      </div>

      {/* Status Summary Strip */}
      <div className="grid grid-cols-2 sm:grid-cols-5 gap-px bg-slate-800/80 border border-slate-800/80 rounded-lg overflow-hidden">
        {(
          [
            { label: 'Compliant', val: cc.Compliant, color: 'text-emerald-400' },
            { label: 'Non-compliant', val: cc['Non-compliant'], color: 'text-rose-400' },
            { label: 'Partially compliant', val: cc['Partially compliant'], color: 'text-amber-400' },
            { label: 'Insufficient evidence', val: cc['Insufficient evidence'], color: 'text-cyan-300' },
            { label: 'Not applicable', val: cc['Not applicable'], color: 'text-slate-400' },
          ] as const
        ).map((item) => (
          <div key={item.label} className="bg-[#0B1220] p-4">
            <p className="text-[11px] text-slate-400">{item.label}</p>
            <p className={`mt-1 font-display text-2xl font-bold tabular-nums ${item.color}`}>{item.val}</p>
          </div>
        ))}
      </div>

      {/* Filter Bar */}
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-1 rounded-md bg-[#0B1220] p-1 border border-slate-800">
          {(
            [
              { id: 'ALL', label: 'All Frameworks' },
              { id: 'DPDP_ACT_2023', label: 'DPDP Act, 2023' },
              { id: 'DPDP_RULES', label: 'DPDP Rules' },
              { id: 'CERT_IN_2022', label: 'CERT-In 2022' },
            ] as const
          ).map((fw) => (
            <button
              key={fw.id}
              type="button"
              onClick={() => setFrameworkFilter(fw.id)}
              className={`px-3 py-1.5 text-xs font-medium rounded transition-colors cursor-pointer whitespace-nowrap ${
                frameworkFilter === fw.id ? 'bg-slate-800 text-slate-100' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {fw.label}
            </button>
          ))}
        </div>

        <select
          aria-label="Filter compliance status"
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value as ComplianceStatus | 'ALL')}
          className="rounded-md border border-slate-700 bg-[#0B1220] px-3 py-2 text-xs text-slate-200 focus:border-cyan-400 focus:outline-none"
        >
          <option value="ALL">All Statuses</option>
          <option value="Compliant">Compliant</option>
          <option value="Non-compliant">Non-compliant</option>
          <option value="Partially compliant">Partially compliant</option>
          <option value="Insufficient evidence">Insufficient evidence</option>
          <option value="Not applicable">Not applicable</option>
        </select>
      </div>

      {/* Control Matrix Table */}
      <div className="rounded-lg border border-slate-800 bg-[#0B1220] overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-slate-400">
              <tr>
                <th className="px-6 py-3.5 font-medium">Reference &amp; Control</th>
                <th className="px-4 py-3.5 font-medium">Requirement &amp; Evidence Needed</th>
                <th className="px-4 py-3.5 font-medium">Status</th>
                <th className="px-6 py-3.5 font-medium">Identified Gap &amp; Recommended Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70 align-top">
              {controls.map((c) => (
                <tr key={c.controlId} className="hover:bg-slate-800/25">
                  <td className="px-6 py-4 min-w-[200px]">
                    <p className="font-mono text-[11px] text-cyan-300">
                      {c.frameworkLabel} · {c.reference}
                    </p>
                    <p className="mt-1 font-semibold text-slate-100">{c.name}</p>
                    <p className="mt-1.5 text-[11px] font-mono text-slate-500 tabular-nums">
                      {c.passedRulesCount} pass · {c.failedRulesCount} gap · {c.insufficientEvidenceCount} no evidence
                    </p>
                  </td>
                  <td className="px-4 py-4 max-w-sm">
                    <p className="text-slate-300 leading-relaxed">{c.requirementSummary}</p>
                    <p className="mt-2 text-[11px] text-slate-500">
                      <span className="text-slate-400 font-medium">Evidence required:</span> {c.evidenceRequired}
                    </p>
                  </td>
                  <td className="px-4 py-4">
                    <ComplianceStatusText status={c.status} />
                    {c.linkedFindingIds.length > 0 && (
                      <div className="mt-2 flex flex-wrap gap-1.5">
                        {c.linkedFindingIds.map((fid) => (
                          <button
                            key={fid}
                            type="button"
                            onClick={() => onOpenFinding(fid)}
                            className="font-mono text-[10px] text-cyan-300 hover:underline cursor-pointer"
                          >
                            {fid}
                          </button>
                        ))}
                      </div>
                    )}
                  </td>
                  <td className="px-6 py-4 max-w-sm">
                    <p className="text-slate-200 leading-relaxed">{c.identifiedGap}</p>
                    <p className="mt-2 text-[11px] text-slate-400 leading-relaxed">
                      <span className="text-cyan-300/90 font-medium">Recommended action:</span> {c.recommendedAction}
                    </p>
                  </td>
                </tr>
              ))}
              {controls.length === 0 && (
                <tr>
                  <td colSpan={4} className="px-6 py-8 text-center text-slate-500">
                    No controls match the selected framework and status filter.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
