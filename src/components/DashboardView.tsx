import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { ArrowRight, Play, ShieldAlert, Upload } from 'lucide-react';
import type { AuditRun, DataMode, OrganizationProfile, RemediationRecord } from '../shared/types';
import { SeverityText } from './StatusText';

interface DashboardViewProps {
  mode: DataMode;
  organization: OrganizationProfile;
  audits: AuditRun[];
  activeAudit: AuditRun | null;
  assetsCount: number;
  remediations: Record<string, RemediationRecord>;
  onSelectAudit: (auditId: string) => void;
  onGoToAuditModule: () => void;
  onSwitchToDemo: () => void;
  onOpenFindings: () => void;
  onOpenCompliance: () => void;
}

export function DashboardView({
  mode,
  organization,
  audits,
  activeAudit,
  assetsCount,
  remediations,
  onSelectAudit,
  onGoToAuditModule,
  onSwitchToDemo,
  onOpenFindings,
  onOpenCompliance,
}: DashboardViewProps) {
  if (!activeAudit) {
    return (
      <div className="space-y-8">
        <div>
          <h1 className="font-display text-2xl font-bold text-slate-50 tracking-tight">Security Audit Dashboard</h1>
          <p className="mt-1 text-sm text-slate-400">
            Live workspace · No configuration audits have been executed yet.
          </p>
        </div>

        <div className="rounded-lg border border-slate-800 bg-[#0B1220] p-10 max-w-2xl">
          <h2 className="font-display text-lg font-semibold text-slate-100">
            Begin your first configuration assessment
          </h2>
          <p className="mt-2 text-sm leading-relaxed text-slate-400">
            Upload exported JSON, CSV, or TXT configuration files to generate evidence-backed findings, regulatory compliance mappings, and remediation plans. Live audits remain strictly isolated from demonstration data.
          </p>
          <div className="mt-6 flex flex-wrap items-center gap-3">
            <button
              type="button"
              onClick={onGoToAuditModule}
              className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-semibold text-[#060B14] bg-cyan-400 hover:bg-cyan-300 rounded-md transition-colors cursor-pointer"
            >
              <Upload className="h-4 w-4 shrink-0" />
              Upload Configuration Files
            </button>
            <button
              type="button"
              onClick={onSwitchToDemo}
              className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium text-slate-200 border border-slate-700 hover:border-slate-500 rounded-md transition-colors cursor-pointer"
            >
              <Play className="h-4 w-4 shrink-0" />
              Explore Demonstration Audit
            </button>
          </div>
        </div>
      </div>
    );
  }

  const m = activeAudit.metrics;
  const riskChartData = [
    { name: 'Critical', count: m.criticalCount, fill: '#F43F5E' },
    { name: 'High', count: m.highCount, fill: '#F59E0B' },
    { name: 'Medium', count: m.mediumCount, fill: '#38BDF8' },
    { name: 'Low', count: m.lowCount, fill: '#94A3B8' },
  ];

  const complianceChartData = m.frameworkBreakdown.map((fw) => ({
    name: fw.label.replace(' Directions, 2022', '').replace(', 2023', ''),
    Compliant: fw.compliant,
    Partial: fw.partial,
    'Non-compliant': fw.nonCompliant,
    'No Evidence': fw.insufficientEvidence,
  }));

  const openRemediationCount = activeAudit.findings.filter((f) => {
    const s = remediations[f.id]?.status ?? 'Open';
    return s === 'Open' || s === 'In progress';
  }).length;

  return (
    <div className="space-y-8">
      {/* Header Row */}
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div>
          <p className="text-xs font-mono text-slate-400">
            {mode === 'demo' ? 'DEMONSTRATION DATA · Sample Organization' : 'LIVE WORKSPACE'}
            <span className="mx-2" aria-hidden="true">·</span>
            <span>{organization.name || 'Unnamed Organization'}</span>
          </p>
          <h1 className="mt-1 font-display text-2xl font-bold tracking-tight text-slate-50">
            Security Posture Overview
          </h1>
          <p className="mt-1 text-sm text-slate-400 max-w-2xl">
            Active audit: <span className="text-slate-200 font-medium">{activeAudit.title}</span>
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          {audits.length > 1 && (
            <select
              aria-label="Select audit run"
              value={activeAudit.id}
              onChange={(e) => onSelectAudit(e.target.value)}
              className="rounded-md border border-slate-700 bg-[#0B1220] px-3 py-2 text-xs text-slate-200 focus:border-cyan-400 focus:outline-none"
            >
              {audits.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.id} · {a.title.slice(0, 36)}
                </option>
              ))}
            </select>
          )}
          <button
            type="button"
            onClick={onGoToAuditModule}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-[#060B14] bg-cyan-400 hover:bg-cyan-300 rounded-md transition-colors whitespace-nowrap cursor-pointer"
          >
            New Security Audit
            <ArrowRight className="h-3.5 w-3.5 shrink-0" />
          </button>
        </div>
      </div>

      {/* KPI Metrics Grid */}
      <div className="grid grid-cols-2 lg:grid-cols-5 gap-px bg-slate-800/80 border border-slate-800/80 rounded-lg overflow-hidden">
        <div className="bg-[#0B1220] p-5">
          <p className="text-xs text-slate-400">Assets Assessed</p>
          <p className="mt-2 font-display text-3xl font-bold text-slate-50 tabular-nums">
            {Math.max(m.totalAssetsAssessed, assetsCount)}
          </p>
          <p className="mt-1 text-xs text-slate-500">{activeAudit.files.length} file(s) parsed</p>
        </div>

        <div className="bg-[#0B1220] p-5">
          <p className="text-xs text-slate-400">Checks Completed</p>
          <p className="mt-2 font-display text-3xl font-bold text-slate-50 tabular-nums">
            {m.totalRulesEvaluated - m.rulesInsufficientEvidence}
            <span className="text-base font-normal text-slate-500">/{m.totalRulesEvaluated}</span>
          </p>
          <p className="mt-1 text-xs text-slate-500">{m.evidenceCoveragePercent}% evidence coverage</p>
        </div>

        <div className="bg-[#0B1220] p-5">
          <p className="text-xs text-slate-400">Critical Findings</p>
          <p className="mt-2 font-display text-3xl font-bold text-rose-400 tabular-nums">
            {m.criticalCount}
          </p>
          <p className="mt-1 text-xs text-slate-500">Immediate action priority</p>
        </div>

        <div className="bg-[#0B1220] p-5">
          <p className="text-xs text-slate-400">High-Risk Findings</p>
          <p className="mt-2 font-display text-3xl font-bold text-amber-400 tabular-nums">
            {m.highCount}
          </p>
          <p className="mt-1 text-xs text-slate-500">{openRemediationCount} open/in progress</p>
        </div>

        <div className="bg-[#0B1220] p-5 col-span-2 lg:col-span-1">
          <p className="text-xs text-slate-400">Technical Posture</p>
          <p className="mt-2 font-display text-3xl font-bold text-cyan-300 tabular-nums">
            {m.technicalPostureScore === null ? '—' : `${m.technicalPostureScore}%`}
          </p>
          <p className="mt-1 text-xs text-slate-500">Assessed rules only</p>
        </div>
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="rounded-lg border border-slate-800 bg-[#0B1220] p-6">
          <div className="flex items-center justify-between gap-4 mb-5">
            <div>
              <h2 className="font-display text-base font-semibold text-slate-100">Risk Distribution by Severity</h2>
              <p className="text-xs text-slate-400 mt-0.5">
                {activeAudit.findings.length} total evidence-backed finding(s) detected
              </p>
            </div>
            <button
              type="button"
              onClick={onOpenFindings}
              className="text-xs font-medium text-cyan-400 hover:text-cyan-300 whitespace-nowrap cursor-pointer"
            >
              Inspect Findings
            </button>
          </div>
          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={riskChartData} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" vertical={false} />
                <XAxis dataKey="name" tick={{ fill: '#94A3B8', fontSize: 12 }} axisLine={false} tickLine={false} />
                <YAxis allowDecimals={false} tick={{ fill: '#94A3B8', fontSize: 12 }} axisLine={false} tickLine={false} />
                <Tooltip
                  cursor={{ fill: 'rgba(148,163,184,0.06)' }}
                  contentStyle={{
                    backgroundColor: '#0F172A',
                    borderColor: 'rgba(148,163,184,0.22)',
                    borderRadius: '6px',
                    fontSize: '12px',
                    color: '#F8FAFC',
                  }}
                />
                <Bar dataKey="count" radius={[4, 4, 0, 0]} maxBarSize={56}>
                  {riskChartData.map((entry) => (
                    <Cell key={entry.name} fill={entry.fill} />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="rounded-lg border border-slate-800 bg-[#0B1220] p-6">
          <div className="flex items-center justify-between gap-4 mb-5">
            <div>
              <h2 className="font-display text-base font-semibold text-slate-100">Regulatory Compliance Coverage</h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Technical control alignment across DPDP &amp; CERT-In
              </p>
            </div>
            <button
              type="button"
              onClick={onOpenCompliance}
              className="text-xs font-medium text-cyan-400 hover:text-cyan-300 whitespace-nowrap cursor-pointer"
            >
              Open Matrix
            </button>
          </div>
          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={complianceChartData} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="rgba(148,163,184,0.12)" vertical={false} />
                <XAxis dataKey="name" tick={{ fill: '#94A3B8', fontSize: 12 }} axisLine={false} tickLine={false} />
                <YAxis allowDecimals={false} tick={{ fill: '#94A3B8', fontSize: 12 }} axisLine={false} tickLine={false} />
                <Tooltip
                  cursor={{ fill: 'rgba(148,163,184,0.06)' }}
                  contentStyle={{
                    backgroundColor: '#0F172A',
                    borderColor: 'rgba(148,163,184,0.22)',
                    borderRadius: '6px',
                    fontSize: '12px',
                    color: '#F8FAFC',
                  }}
                />
                <Bar dataKey="Compliant" stackId="a" fill="#10B981" maxBarSize={56} />
                <Bar dataKey="Partial" stackId="a" fill="#F59E0B" maxBarSize={56} />
                <Bar dataKey="Non-compliant" stackId="a" fill="#F43F5E" maxBarSize={56} />
                <Bar dataKey="No Evidence" stackId="a" fill="#22D3EE" radius={[4, 4, 0, 0]} maxBarSize={56} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Priority Findings & Insufficient Evidence Summary */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 rounded-lg border border-slate-800 bg-[#0B1220] overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-800 flex items-center justify-between gap-4">
            <h2 className="font-display text-base font-semibold text-slate-100">Highest-Priority Findings</h2>
            <button
              type="button"
              onClick={onOpenFindings}
              className="text-xs font-medium text-cyan-400 hover:text-cyan-300 cursor-pointer whitespace-nowrap"
            >
              View All ({activeAudit.findings.length})
            </button>
          </div>
          {activeAudit.findings.length === 0 ? (
            <div className="p-6 text-sm text-slate-400">
              No configuration failures were detected in the uploaded evidence. Review insufficient-evidence controls below to confirm full coverage.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800/80 text-slate-400">
                  <tr>
                    <th className="px-6 py-3 font-medium">ID</th>
                    <th className="px-4 py-3 font-medium">Finding</th>
                    <th className="px-4 py-3 font-medium">Severity</th>
                    <th className="px-6 py-3 font-medium text-right">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/60">
                  {activeAudit.findings.slice(0, 6).map((f) => (
                    <tr key={f.id} className="hover:bg-slate-800/30 transition-colors">
                      <td className="px-6 py-3 font-mono text-slate-300 whitespace-nowrap tabular-nums">{f.id}</td>
                      <td className="px-4 py-3 text-slate-200 max-w-xs truncate">{f.title}</td>
                      <td className="px-4 py-3">
                        <SeverityText severity={f.severity} />
                      </td>
                      <td className="px-6 py-3 text-right text-slate-400 whitespace-nowrap">
                        {remediations[f.id]?.status ?? 'Open'}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="rounded-lg border border-slate-800 bg-[#0B1220] p-6 flex flex-col justify-between">
          <div>
            <div className="flex items-center gap-2 text-cyan-400 mb-3">
              <ShieldAlert className="h-4 w-4 shrink-0" />
              <h2 className="font-display text-base font-semibold text-slate-100">Audit Activity &amp; Evidence Gaps</h2>
            </div>
            <p className="text-xs leading-relaxed text-slate-400">
              {m.rulesInsufficientEvidence} of {m.totalRulesEvaluated} applicable rule(s) lacked required fields in the uploaded snapshot and are marked Insufficient Evidence.
            </p>
            <div className="mt-5 space-y-3 border-t border-slate-800 pt-4">
              {audits.slice(0, 4).map((a) => (
                <button
                  key={a.id}
                  type="button"
                  onClick={() => onSelectAudit(a.id)}
                  className="w-full text-left block hover:bg-slate-800/40 rounded px-2 py-1.5 -mx-2 transition-colors cursor-pointer"
                >
                  <p className="text-xs font-medium text-slate-200 truncate">{a.title}</p>
                  <p className="text-[11px] font-mono text-slate-500 mt-0.5 tabular-nums">
                    {new Date(a.createdAt).toLocaleDateString('en-US')} · {a.findings.length} finding(s) · {a.metrics.evidenceCoveragePercent}% coverage
                  </p>
                </button>
              ))}
            </div>
          </div>

          <p className="mt-6 text-[11px] leading-relaxed text-slate-500 border-t border-slate-800 pt-3">
            Technical posture scores reflect only assessed evidence. Sentinel AI does not issue formal legal compliance certification.
          </p>
        </div>
      </div>
    </div>
  );
}
