import jsPDF from 'jspdf';
import autoTable from 'jspdf-autotable';
import { LEGAL_ASSESSMENT_NOTICE } from '../shared/frameworks';
import { AUDIT_CATEGORIES } from '../shared/types';
import type { AuditRun, OrganizationProfile, RemediationRecord } from '../shared/types';

/** Neutralizes spreadsheet formula injection before quoting RFC-4180 CSV cells */
function safeCsvCell(value: unknown): string {
  let str = value === null || value === undefined ? '' : String(value);
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  const escaped = str.replace(/"/g, '""');
  return `"${escaped}"`;
}

function triggerDownload(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function exportFindingsCsv(
  audit: AuditRun,
  remediations: Record<string, RemediationRecord>
): void {
  const headers = [
    'Finding ID',
    'Rule ID',
    'Title',
    'Category',
    'Outcome',
    'Severity',
    'Confidence',
    'Description',
    'Evidence',
    'Regulatory Controls',
    'Remediation Status',
    'Owner',
    'Due Date',
    'Recommended Remediation',
    'Data Mode',
  ];

  const rows = audit.findings.map((f) => {
    const rem = remediations[f.id];
    const cat = AUDIT_CATEGORIES.find((c) => c.id === f.category)?.label ?? f.category;
    const evText = f.evidence.map((e) => `${e.sourceFile}: ${e.field}=${e.value}`).join(' | ');
    return [
      f.id,
      f.ruleId,
      f.title,
      cat,
      f.outcome,
      f.severity,
      f.confidence,
      f.description,
      evText || 'No evidence recorded',
      f.regulatoryControls.join(', '),
      rem?.status ?? 'Open',
      rem?.owner ?? '',
      rem?.dueDate ?? '',
      f.recommendedRemediation,
      audit.isDemo ? 'DEMONSTRATION DATA' : 'LIVE AUDIT',
    ];
  });

  const csvContent = [headers.map(safeCsvCell).join(','), ...rows.map((r) => r.map(safeCsvCell).join(','))].join('\r\n');
  const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
  const slug = audit.id.toLowerCase().replace(/[^a-z0-9-]+/g, '-');
  triggerDownload(blob, `sentinel-ai-findings-${slug}.csv`);
}

export function exportComplianceCsv(audit: AuditRun): void {
  const headers = [
    'Framework',
    'Reference',
    'Control Name',
    'Status',
    'Identified Gap',
    'Assessed Rules',
    'Passed Rules',
    'Failed/Partial Rules',
    'Insufficient Evidence Rules',
    'Linked Finding IDs',
    'Recommended Action',
    'Data Mode',
  ];
  const rows = audit.complianceEvaluations.map((c) => [
    c.frameworkLabel,
    c.reference,
    c.name,
    c.status,
    c.identifiedGap,
    c.assessedRulesCount,
    c.passedRulesCount,
    c.failedRulesCount,
    c.insufficientEvidenceCount,
    c.linkedFindingIds.join(', '),
    c.recommendedAction,
    audit.isDemo ? 'DEMONSTRATION DATA' : 'LIVE AUDIT',
  ]);
  const csvContent = [headers.map(safeCsvCell).join(','), ...rows.map((r) => r.map(safeCsvCell).join(','))].join('\r\n');
  const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
  const slug = audit.id.toLowerCase().replace(/[^a-z0-9-]+/g, '-');
  triggerDownload(blob, `sentinel-ai-compliance-${slug}.csv`);
}

export function downloadSampleFile(fileName: string, content: string): void {
  const ext = fileName.split('.').pop()?.toLowerCase();
  const mime =
    ext === 'json'
      ? 'application/json;charset=utf-8;'
      : ext === 'csv'
        ? 'text/csv;charset=utf-8;'
        : 'text/plain;charset=utf-8;';
  triggerDownload(new Blob([content], { type: mime }), fileName);
}

export function downloadAuditPdf(
  audit: AuditRun,
  organization: OrganizationProfile,
  remediations: Record<string, RemediationRecord>
): void {
  const doc = new jsPDF({ orientation: 'portrait', unit: 'pt', format: 'a4' });
  const pageWidth = doc.internal.pageSize.getWidth();
  const margin = 42;
  let y = 48;

  const ensureSpace = (needed: number) => {
    if (y + needed > doc.internal.pageSize.getHeight() - 56) {
      doc.addPage();
      y = 48;
    }
  };

  // Header band
  doc.setFillColor(10, 18, 34);
  doc.rect(0, 0, pageWidth, 108, 'F');
  doc.setTextColor(34, 211, 238);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(10);
  doc.text('SENTINEL AI  |  TECHNICAL SECURITY AUDIT REPORT', margin, 34);

  if (audit.isDemo) {
    doc.setTextColor(251, 191, 36);
    doc.setFontSize(8);
    doc.text('DEMONSTRATION DATA — SAMPLE ORGANIZATION', pageWidth - margin, 34, { align: 'right' });
  }

  doc.setTextColor(248, 250, 252);
  doc.setFontSize(18);
  const titleLines = doc.splitTextToSize(audit.title, pageWidth - margin * 2);
  doc.text(titleLines, margin, 60);

  doc.setTextColor(148, 163, 184);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9);
  doc.text(
    `Audit ID: ${audit.id}   |   Date: ${new Date(audit.createdAt).toLocaleString('en-US')}   |   Team NULL THEORY`,
    margin,
    92
  );

  y = 132;

  // Section 1: Organization & Scope
  doc.setTextColor(15, 23, 42);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(12);
  doc.text('1. Organization & Audit Scope', margin, y);
  y += 10;

  autoTable(doc, {
    startY: y,
    margin: { left: margin, right: margin },
    theme: 'grid',
    styles: { fontSize: 8.5, cellPadding: 5, textColor: [30, 41, 59], lineColor: [203, 213, 225] },
    headStyles: { fillColor: [15, 23, 42], textColor: [248, 250, 252] },
    body: [
      ['Organization', organization.name || audit.organizationSnapshot.name || 'Unnamed Organization'],
      ['Industry / Region', `${organization.industry || 'Not specified'} — ${organization.country || 'India'}`],
      ['DPO / Contact', organization.dpoName ? `${organization.dpoName} (${organization.dpoEmail || 'no email'})` : 'Not specified'],
      ['Scope Description', audit.scopeDescription],
      [
        'Files Assessed',
        audit.files.map((f) => `${f.fileName} (${f.fileType.toUpperCase()}, ${f.fieldCount} fields)`).join('; '),
      ],
      [
        'Methodology',
        'Deterministic rule-based configuration parsing & evaluation mapped to DPDP Act 2023, DPDP Rules, and CERT-In Directions 2022. Missing evidence yields Insufficient Evidence.',
      ],
    ],
  });

  y = (doc as unknown as { lastAutoTable: { finalY: number } }).lastAutoTable.finalY + 22;

  // Section 2: Findings Summary & Metrics
  ensureSpace(120);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(12);
  doc.setTextColor(15, 23, 42);
  doc.text('2. Executive Metrics & Risk Breakdown', margin, y);
  y += 10;

  autoTable(doc, {
    startY: y,
    margin: { left: margin, right: margin },
    theme: 'grid',
    head: [['Assets', 'Checks Run', 'Passed', 'Failed / Partial', 'Insufficient Evidence', 'Posture Score', 'Evidence Coverage']],
    body: [
      [
        String(audit.metrics.totalAssetsAssessed),
        String(audit.metrics.totalRulesEvaluated),
        String(audit.metrics.rulesPassed),
        String(audit.metrics.rulesFailed + audit.metrics.rulesPartial),
        String(audit.metrics.rulesInsufficientEvidence),
        audit.metrics.technicalPostureScore === null ? 'N/A' : `${audit.metrics.technicalPostureScore}/100`,
        `${audit.metrics.evidenceCoveragePercent}%`,
      ],
    ],
    styles: { fontSize: 8.5, halign: 'center', cellPadding: 6 },
    headStyles: { fillColor: [14, 116, 144], textColor: [255, 255, 255] },
  });

  y = (doc as unknown as { lastAutoTable: { finalY: number } }).lastAutoTable.finalY + 14;

  autoTable(doc, {
    startY: y,
    margin: { left: margin, right: margin },
    theme: 'grid',
    head: [['Critical Findings', 'High Findings', 'Medium Findings', 'Low Findings']],
    body: [
      [
        String(audit.metrics.criticalCount),
        String(audit.metrics.highCount),
        String(audit.metrics.mediumCount),
        String(audit.metrics.lowCount),
      ],
    ],
    styles: { fontSize: 9, halign: 'center', cellPadding: 5 },
    headStyles: { fillColor: [30, 41, 59], textColor: [255, 255, 255] },
  });

  y = (doc as unknown as { lastAutoTable: { finalY: number } }).lastAutoTable.finalY + 20;

  // Optional AI Executive Summary
  if (audit.aiExecutiveSummary) {
    ensureSpace(90);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(11);
    doc.setTextColor(15, 23, 42);
    doc.text('AI-Assisted Executive Synthesis (Gemini)', margin, y);
    y += 14;
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(8.5);
    doc.setTextColor(51, 65, 85);
    const overviewLines = doc.splitTextToSize(audit.aiExecutiveSummary.overview, pageWidth - margin * 2);
    doc.text(overviewLines, margin, y);
    y += overviewLines.length * 11 + 12;
  }

  // Section 3: Detailed Findings
  ensureSpace(90);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(12);
  doc.setTextColor(15, 23, 42);
  doc.text('3. Evidence-Backed Findings & Remediation Tracker', margin, y);
  y += 10;

  autoTable(doc, {
    startY: y,
    margin: { left: margin, right: margin },
    theme: 'striped',
    styles: { fontSize: 7.4, cellPadding: 4, overflow: 'linebreak', textColor: [30, 41, 59] },
    headStyles: { fillColor: [15, 23, 42], textColor: [248, 250, 252] },
    columnStyles: {
      0: { cellWidth: 52 },
      1: { cellWidth: 46 },
      2: { cellWidth: 104 },
      3: { cellWidth: 112 },
      4: { cellWidth: 122 },
      5: { cellWidth: 74 },
    },
    head: [['ID', 'Severity', 'Finding', 'Evidence', 'Recommended Action', 'Status / Owner']],
    body:
      audit.findings.length > 0
        ? audit.findings.map((f) => {
            const rem = remediations[f.id];
            const evStr = f.evidence.map((e) => `${e.field}=${e.value} (${e.sourceFile})`).join('; ');
            return [
              f.id,
              f.severity,
              `${f.title}\n${f.description}`,
              evStr || 'See snapshot',
              f.recommendedRemediation,
              `${rem?.status ?? 'Open'}\n${rem?.owner || 'Unassigned'}`,
            ];
          })
        : [['—', '—', 'No configuration failures detected within assessed evidence.', '—', 'Continue periodic snapshot reviews.', '—']],
  });

  y = (doc as unknown as { lastAutoTable: { finalY: number } }).lastAutoTable.finalY + 22;

  // Section 4: Regulatory Compliance Mapping
  ensureSpace(90);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(12);
  doc.setTextColor(15, 23, 42);
  doc.text('4. DPDP & CERT-In Compliance Mapping', margin, y);
  y += 10;

  autoTable(doc, {
    startY: y,
    margin: { left: margin, right: margin },
    theme: 'striped',
    styles: { fontSize: 7.4, cellPadding: 4, textColor: [30, 41, 59] },
    headStyles: { fillColor: [14, 116, 144], textColor: [255, 255, 255] },
    columnStyles: {
      0: { cellWidth: 94 },
      1: { cellWidth: 106 },
      2: { cellWidth: 78 },
      3: { cellWidth: 232 },
    },
    head: [['Framework & Ref', 'Control', 'Status', 'Identified Gap / Action']],
    body: audit.complianceEvaluations.map((c) => [
      `${c.frameworkLabel}\n${c.reference}`,
      c.name,
      c.status,
      `${c.identifiedGap}\nAction: ${c.recommendedAction}`,
    ]),
  });

  y = (doc as unknown as { lastAutoTable: { finalY: number } }).lastAutoTable.finalY + 22;

  // Section 5: Limitations & Insufficient Evidence
  const insufficientRules = audit.ruleResults.filter((r) => r.outcome === 'insufficient_evidence');
  ensureSpace(100);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(12);
  doc.setTextColor(15, 23, 42);
  doc.text('5. Limitations, Insufficient Evidence & Final Assessment', margin, y);
  y += 14;

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8.2);
  doc.setTextColor(51, 65, 85);
  const insufficientSummary =
    insufficientRules.length > 0
      ? `${insufficientRules.length} applicable rule(s) could not be evaluated due to missing configuration fields: ${insufficientRules
          .map((r) => `${r.ruleId} (${r.title})`)
          .join(', ')}. These controls are reported strictly as Insufficient Evidence and were excluded from the technical posture score.`
      : 'All applicable rules in the selected audit categories had supporting evidence fields in the uploaded snapshots.';
  const limLines = doc.splitTextToSize(insufficientSummary, pageWidth - margin * 2);
  doc.text(limLines, margin, y);
  y += limLines.length * 10 + 12;

  const finalAssessment =
    audit.metrics.criticalCount > 0
      ? `Final Technical Assessment: HIGH EXPOSURE — ${audit.metrics.criticalCount} critical finding(s) require immediate remediation prior to relying on this environment for personal data processing.`
      : audit.metrics.highCount > 0
        ? `Final Technical Assessment: MODERATE-HIGH EXPOSURE — ${audit.metrics.highCount} high-risk finding(s) require prioritized remediation.`
        : audit.metrics.rulesInsufficientEvidence > 0
          ? 'Final Technical Assessment: PARTIAL VISIBILITY — Provide missing configuration evidence to complete full technical baseline verification.'
          : 'Final Technical Assessment: FAVORABLE BASELINE — No critical or high-risk gaps observed in provided snapshot evidence.';

  doc.setFont('helvetica', 'bold');
  doc.setTextColor(15, 23, 42);
  const faLines = doc.splitTextToSize(finalAssessment, pageWidth - margin * 2);
  doc.text(faLines, margin, y);
  y += faLines.length * 11 + 10;

  doc.setFont('helvetica', 'italic');
  doc.setFontSize(7.6);
  doc.setTextColor(100, 116, 139);
  const discLines = doc.splitTextToSize(LEGAL_ASSESSMENT_NOTICE, pageWidth - margin * 2);
  doc.text(discLines, margin, y);

  // Page numbers
  const totalPages = doc.getNumberOfPages();
  for (let p = 1; p <= totalPages; p++) {
    doc.setPage(p);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(7.5);
    doc.setTextColor(148, 163, 184);
    doc.text(
      `Sentinel AI · Team NULL THEORY · BrainWave Hackathon 2026`,
      margin,
      doc.internal.pageSize.getHeight() - 24
    );
    doc.text(
      `Page ${p} of ${totalPages}`,
      pageWidth - margin,
      doc.internal.pageSize.getHeight() - 24,
      { align: 'right' }
    );
  }

  const slug = audit.id.toLowerCase().replace(/[^a-z0-9-]+/g, '-');
  doc.save(`sentinel-ai-report-${slug}.pdf`);
}
