import { useState } from 'react';
import { Download, FileSpreadsheet, FileText, Loader2 } from 'lucide-react';
import { LEGAL_ASSESSMENT_NOTICE } from '../shared/frameworks';
import type {
  AuditReportSnapshot,
  AuditRun,
  DataMode,
  OrganizationProfile,
  RemediationRecord,
} from '../shared/types';
import { logExportedReport } from '../lib/api';
import {
  downloadAuditPdf,
  exportComplianceCsv,
  exportFindingsCsv,
} from '../lib/exports';
import { ComplianceStatusText, SeverityText } from './StatusText';

interface AuditReportsViewProps {
  mode: DataMode;
  organization: OrganizationProfile;
  activeAudit: AuditRun | null;
  remediations: Record<string, RemediationRecord>;
  reports: AuditReportSnapshot[];
  onReportLogged: (report: AuditReportSnapshot) => void;
  onGoToAudit: () => void;
}

export function AuditReportsView({
  mode,
  organization,
  activeAudit,
  remediations,
  reports,
  onReportLogged,
  onGoToAudit,
}: AuditReportsViewProps) {
  const [exportingType, setExportingType] = useState<'pdf' | 'csv' | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  if (!activeAudit) {
    return (
      <div className="space-y-6">
        <h1 className="font-display text-2xl font-bold text-slate-50">Audit Reports</h1>
        <div className="rounded-lg border border-slate-800 bg-[#0B1220] p-8 max-w-xl">
          <p className="text-sm text-slate-300">
            Complete a security audit before generating downloadable PDF dossiers and CSV registers.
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

  const handleDownloadPdf = async () => {
    setErrorMsg(null);
    setExportingType('pdf');
    try {
      downloadAuditPdf(activeAudit, organization, remediations);
      const res = await logExportedReport(mode, activeAudit.id, 'PDF Audit Report');
      onReportLogged(res.report);
      setNotice('PDF audit report downloaded and logged in report history.');
      setTimeout(() => setNotice(null), 3500);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'PDF generation failed.');
    } finally {
      setExportingType(null);
    }
  };

  const handleExportFindingsCsv = async () => {
    setErrorMsg(null);
    setExportingType('csv');
    try {
      exportFindingsCsv(activeAudit, remediations);
      const res = await logExportedReport(mode, activeAudit.id, 'CSV Findings Export');
      onReportLogged(res.report);
      setNotice('Findings CSV downloaded and logged in report history.');
      setTimeout(() => setNotice(null), 3500);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'CSV export failed.');
    } finally {
      setExportingType(null);
    }
  };

  const insufficientRules = activeAudit.ruleResults.filter((r) => r.outcome === 'insufficient_evidence');

  const finalAssessment =
    activeAudit.metrics.criticalCount > 0
      ? `High Exposure — ${activeAudit.metrics.criticalCount} critical finding(s) require immediate remediation before relying on these configurations for personal data processing.`
      : activeAudit.metrics.highCount > 0
        ? `Moderate-High Exposure — ${activeAudit.metrics.highCount} high-risk finding(s) require prioritized remediation.`
        : activeAudit.metrics.rulesInsufficientEvidence > 0
          ? 'Partial Visibility — No critical/high failures detected in supplied fields, but missing evidence limits full baseline assurance.'
          : 'Favorable Technical Baseline — No critical or high-risk gaps detected in provided configuration snapshots.';

  return (
    <div className="space-y-6">
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4">
        <div>
          <p className="text-xs font-mono text-slate-400">
            {mode === 'demo' ? 'DEMONSTRATION REPORT' : 'LIVE WORKSPACE REPORT'} · {activeAudit.id}
          </p>
          <h1 className="mt-1 font-display text-2xl font-bold tracking-tight text-slate-50">
            Audit Reports &amp; Exports
          </h1>
          <p className="mt-1 text-sm text-slate-400 max-w-2xl">
            Preview the full audit dossier below and export board-ready PDF documentation or spreadsheet-safe CSV registers.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <button
            type="button"
            disabled={exportingType !== null}
            onClick={() => void handleDownloadPdf()}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-[#060B14] bg-cyan-400 hover:bg-cyan-300 disabled:opacity-60 rounded-md transition-colors cursor-pointer whitespace-nowrap"
          >
            {exportingType === 'pdf' ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Download className="h-3.5 w-3.5" />}
            Download PDF Report
          </button>
          <button
            type="button"
            disabled={exportingType !== null}
            onClick={() => void handleExportFindingsCsv()}
            className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium text-slate-200 border border-slate-700 hover:border-slate-500 rounded-md transition-colors cursor-pointer whitespace-nowrap"
          >
            <FileSpreadsheet className="h-3.5 w-3.5" />
            Export Findings CSV
          </button>
          <button
            type="button"
            onClick={() => exportComplianceCsv(activeAudit)}
            className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium text-slate-200 border border-slate-700 hover:border-slate-500 rounded-md transition-colors cursor-pointer whitespace-nowrap"
          >
            <FileText className="h-3.5 w-3.5" />
            Export Compliance CSV
          </button>
        </div>
      </div>

      {notice && (
        <div className="rounded-md border border-emerald-500/30 bg-emerald-500/10 px-4 py-2.5 text-xs text-emerald-200">
          {notice}
        </div>
      )}
      {errorMsg && (
        <div className="rounded-md border border-rose-500/40 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-200">
          {errorMsg}
        </div>
      )}

      {/* Report Dossier Preview */}
      <article className="rounded-lg border border-slate-800 bg-[#0B1220] p-6 md:p-8 space-y-8">
        {/* Title Band */}
        <header className="border-b border-slate-800 pb-6 flex flex-col md:flex-row md:items-start justify-between gap-4">
          <div>
            <p className="text-xs font-mono text-cyan-400">
              SENTINEL AI · TECHNICAL SECURITY AUDIT DOSSIER
              {activeAudit.isDemo ? ' · DEMONSTRATION DATA' : ''}
            </p>
            <h2 className="mt-2 font-display text-2xl font-bold text-slate-50">{activeAudit.title}</h2>
            <p className="mt-1.5 text-xs font-mono text-slate-400 tabular-nums">
              Audit ID: {activeAudit.id} · Date: {new Date(activeAudit.createdAt).toLocaleString('en-US')} · Prepared via Sentinel AI (Team NULL THEORY)
            </p>
          </div>
          <div className="text-left md:text-right shrink-0">
            <p className="text-[11px] text-slate-400">Technical Posture Score</p>
            <p className="font-display text-3xl font-bold text-cyan-300 tabular-nums">
              {activeAudit.metrics.technicalPostureScore === null ? 'N/A' : `${activeAudit.metrics.technicalPostureScore}/100`}
            </p>
            <p className="text-[11px] font-mono text-slate-500">
              Evidence Coverage: {activeAudit.metrics.evidenceCoveragePercent}%
            </p>
          </div>
        </header>

        {/* Organization, Scope & Methodology */}
        <section className="grid grid-cols-1 md:grid-cols-2 gap-6 text-xs">
          <div className="space-y-2.5">
            <h3 className="font-display text-sm font-semibold text-slate-100">1. Organization Details &amp; Scope</h3>
            <dl className="space-y-1.5 text-slate-300">
              <div>
                <dt className="inline text-slate-500">Organization: </dt>
                <dd className="inline">{organization.name || activeAudit.organizationSnapshot.name || 'Unnamed Organization'}</dd>
              </div>
              <div>
                <dt className="inline text-slate-500">Industry / Region: </dt>
                <dd className="inline">{organization.industry || 'Not specified'} · {organization.country || 'India'}</dd>
              </div>
              <div>
                <dt className="inline text-slate-500">DPO / Contact: </dt>
                <dd className="inline">{organization.dpoName || 'Not specified'} {organization.dpoEmail ? `(${organization.dpoEmail})` : ''}</dd>
              </div>
              <div>
                <dt className="inline text-slate-500">Scope: </dt>
                <dd className="inline leading-relaxed">{activeAudit.scopeDescription}</dd>
              </div>
            </dl>
          </div>

          <div className="space-y-2.5">
            <h3 className="font-display text-sm font-semibold text-slate-100">2. Files Assessed &amp; Methodology</h3>
            <ul className="space-y-1 font-mono text-[11px] text-slate-300">
              {activeAudit.files.map((f) => (
                <li key={f.id}>
                  {f.fileName} ({f.fileType.toUpperCase()}, {f.fieldCount} field(s))
                </li>
              ))}
            </ul>
            <p className="text-slate-400 leading-relaxed pt-1">
              Deterministic configuration parsing and rule evaluation mapped to DPDP Act 2023, DPDP Rules, and CERT-In Directions 2022. Missing evidence yields Insufficient Evidence and is never marked compliant.
            </p>
          </div>
        </section>

        {/* Risk Breakdown */}
        <section className="space-y-3 border-t border-slate-800 pt-6">
          <h3 className="font-display text-sm font-semibold text-slate-100">3. Findings Summary &amp; Risk Breakdown</h3>
          <div className="grid grid-cols-2 sm:grid-cols-5 gap-3 text-xs">
            {[
              { label: 'Critical', val: activeAudit.metrics.criticalCount, color: 'text-rose-400' },
              { label: 'High', val: activeAudit.metrics.highCount, color: 'text-amber-400' },
              { label: 'Medium', val: activeAudit.metrics.mediumCount, color: 'text-sky-400' },
              { label: 'Low', val: activeAudit.metrics.lowCount, color: 'text-slate-300' },
              { label: 'Checks Passed', val: activeAudit.metrics.rulesPassed, color: 'text-emerald-400' },
            ].map((k) => (
              <div key={k.label} className="rounded-md border border-slate-800 bg-[#060B14] px-4 py-3">
                <p className="text-slate-500">{k.label}</p>
                <p className={`mt-1 font-display text-xl font-bold tabular-nums ${k.color}`}>{k.val}</p>
              </div>
            ))}
          </div>

          {activeAudit.aiExecutiveSummary && (
            <div className="rounded-md border border-cyan-500/25 bg-cyan-500/[0.04] p-4 mt-3 space-y-1.5">
              <p className="text-[11px] font-mono text-cyan-300">AI-Assisted Executive Synthesis ({activeAudit.aiExecutiveSummary.model})</p>
              <p className="text-xs leading-relaxed text-slate-300">{activeAudit.aiExecutiveSummary.overview}</p>
            </div>
          )}

          <div className="overflow-x-auto pt-2">
            <table className="w-full text-left text-xs border-t border-slate-800">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="py-2.5 pr-4 font-medium">ID</th>
                  <th className="py-2.5 pr-4 font-medium">Severity</th>
                  <th className="py-2.5 pr-4 font-medium">Finding &amp; Evidence</th>
                  <th className="py-2.5 font-medium">Recommended Remediation</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 align-top">
                {activeAudit.findings.map((f) => (
                  <tr key={f.id}>
                    <td className="py-3 pr-4 font-mono text-cyan-300 whitespace-nowrap">{f.id}</td>
                    <td className="py-3 pr-4"><SeverityText severity={f.severity} /></td>
                    <td className="py-3 pr-4 text-slate-200 max-w-sm">
                      <p className="font-medium">{f.title}</p>
                      <p className="text-[11px] text-slate-400 mt-0.5">{f.description}</p>
                    </td>
                    <td className="py-3 text-slate-400 max-w-sm">{f.recommendedRemediation}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        {/* Compliance Mapping */}
        <section className="space-y-3 border-t border-slate-800 pt-6">
          <h3 className="font-display text-sm font-semibold text-slate-100">4. Compliance Mapping Summary</h3>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs border-t border-slate-800">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="py-2.5 pr-4 font-medium">Reference</th>
                  <th className="py-2.5 pr-4 font-medium">Control</th>
                  <th className="py-2.5 pr-4 font-medium">Status</th>
                  <th className="py-2.5 font-medium">Identified Gap</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 align-top">
                {activeAudit.complianceEvaluations.map((c) => (
                  <tr key={c.controlId}>
                    <td className="py-2.5 pr-4 font-mono text-[11px] text-slate-300 whitespace-nowrap">
                      {c.frameworkLabel} · {c.reference}
                    </td>
                    <td className="py-2.5 pr-4 text-slate-200">{c.name}</td>
                    <td className="py-2.5 pr-4"><ComplianceStatusText status={c.status} /></td>
                    <td className="py-2.5 text-slate-400">{c.identifiedGap}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        {/* Limitations & Final Assessment */}
        <section className="space-y-3 border-t border-slate-800 pt-6">
          <h3 className="font-display text-sm font-semibold text-slate-100">
            5. Limitations, Insufficient Evidence &amp; Final Assessment
          </h3>
          <p className="text-xs leading-relaxed text-slate-400">
            {insufficientRules.length > 0
              ? `${insufficientRules.length} applicable rule(s) lacked required evidence fields and are reported as Insufficient Evidence: ${insufficientRules.map((r) => `${r.ruleId} (${r.title})`).join(', ')}.`
              : 'All applicable rules in the selected audit categories had supporting evidence fields in the uploaded snapshots.'}
          </p>
          <p className="text-sm font-semibold text-slate-100 pt-1">{finalAssessment}</p>
          <p className="text-[11px] leading-relaxed text-slate-500 pt-2 border-t border-slate-800/70">
            {LEGAL_ASSESSMENT_NOTICE}
          </p>
        </section>
      </article>

      {/* Persisted Report History */}
      <div className="rounded-lg border border-slate-800 bg-[#0B1220] overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-800">
          <h2 className="font-display text-sm font-semibold text-slate-100">
            Exported Report History ({mode === 'demo' ? 'Demonstration' : 'Live Workspace'})
          </h2>
        </div>
        {reports.length === 0 ? (
          <p className="px-6 py-5 text-xs text-slate-500">
            No reports have been exported yet. Download a PDF or CSV above to record a snapshot here.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="px-6 py-3 font-medium">Report ID</th>
                  <th className="px-4 py-3 font-medium">Audit</th>
                  <th className="px-4 py-3 font-medium">Format</th>
                  <th className="px-4 py-3 font-medium">Score</th>
                  <th className="px-6 py-3 font-medium text-right">Generated</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {reports.map((r) => (
                  <tr key={r.id}>
                    <td className="px-6 py-3 font-mono text-cyan-300 whitespace-nowrap">{r.id}</td>
                    <td className="px-4 py-3 text-slate-200 max-w-xs truncate">{r.auditTitle}</td>
                    <td className="px-4 py-3 text-slate-400 whitespace-nowrap">{r.formatSummary}</td>
                    <td className="px-4 py-3 font-mono text-slate-200 tabular-nums">
                      {r.technicalPostureScore === null ? 'N/A' : `${r.technicalPostureScore}/100`}
                    </td>
                    <td className="px-6 py-3 text-right font-mono text-slate-500 whitespace-nowrap tabular-nums">
                      {new Date(r.generatedAt).toLocaleString('en-US')}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
