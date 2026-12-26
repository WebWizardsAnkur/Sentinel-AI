import { useEffect } from 'react';
import {
  ArrowLeft,
  ArrowRight,
  CheckCircle2,
  ClipboardCheck,
  FileBarChart2,
  LayoutDashboard,
  Scale,
  ShieldAlert,
  Upload,
  X,
} from 'lucide-react';
import type { DataMode } from '../shared/types';

export type TutorialPage =
  | 'dashboard'
  | 'audit'
  | 'intelligence'
  | 'compliance'
  | 'remediation'
  | 'reports'
  | 'organization';

interface TutorialStep {
  id: string;
  targetPage: TutorialPage;
  suggestedMode?: DataMode;
  title: string;
  whatItDoes: string;
  howToSteps: string[];
  tip: string;
  ctaLabel: string;
  icon: typeof LayoutDashboard;
}

const TUTORIAL_STEPS: TutorialStep[] = [
  {
    id: 'welcome',
    targetPage: 'dashboard',
    title: 'Welcome to Sentinel AI',
    whatItDoes:
      'Sentinel AI audits your technical security configurations against 31 deterministic rules and maps every result to India’s DPDP Act 2023, DPDP Rules, and CERT-In Directions 2022.',
    howToSteps: [
      'Use the workspace switcher in the left sidebar to toggle between Demo Data (a ready-to-explore sample company) and Live Audit (your own real uploads).',
      'Demo and Live findings are stored separately so sample results never mix with your organization’s records.',
      'Start on the Dashboard to check assets assessed, critical findings, technical posture score, and evidence coverage.',
    ],
    tip: 'New here? Step through this short guide to walk through every module. Existing users can click Skip tutorial at any time.',
    ctaLabel: 'Explore Dashboard',
    icon: LayoutDashboard,
  },
  {
    id: 'audit',
    targetPage: 'audit',
    title: 'Upload & Run a Security Audit',
    whatItDoes:
      'This is where real configuration analysis begins. Sentinel AI parses snapshots in memory and never executes uploaded scripts.',
    howToSteps: [
      'Upload one or more .json, .csv, or .txt configuration files — or download a ready-made starter template (.json / .txt / .csv) right below the upload box.',
      'Review every extracted key and value in the preview table before running the assessment.',
      'Pick an audit title, choose any of the 8 security categories, and click Start Automated Assessment.',
    ],
    tip: 'If a required field is missing from your files, Sentinel AI marks that rule Insufficient evidence rather than guessing a pass or failure.',
    ctaLabel: 'Go to Security Audit',
    icon: Upload,
  },
  {
    id: 'intelligence',
    targetPage: 'intelligence',
    title: 'Inspect Findings with AI Risk Intelligence',
    whatItDoes:
      'Review every detected issue alongside the exact uploaded field, value, and filename that triggered it — plus optional Gemini AI explanations.',
    howToSteps: [
      'Filter findings by severity (Critical, High, Medium, Low) or search by Finding ID or rule name on the left.',
      'Click any finding to inspect supporting evidence, impact, and baseline remediation.',
      'Click Explain with Gemini or Generate AI Executive Summary for plain-language risk context and cross-finding relationships.',
    ],
    tip: 'All core findings and baseline fixes remain available even if AI analysis is offline or unconfigured.',
    ctaLabel: 'Open AI Risk Intelligence',
    icon: ShieldAlert,
  },
  {
    id: 'compliance',
    targetPage: 'compliance',
    title: 'Check DPDP & CERT-In Compliance',
    whatItDoes:
      'See how your rule results map to statutory requirements across DPDP Act 2023, DPDP Rules, and CERT-In Directions 2022.',
    howToSteps: [
      'Use the framework tabs and status dropdown to focus on Non-compliant, Partially compliant, or Insufficient evidence controls.',
      'Click any linked Finding ID (for example, FND-001) to jump directly to its underlying technical evidence.',
      'Export the full matrix anytime with Export Compliance CSV.',
    ],
    tip: 'Remember: this view is a technical configuration assessment, not formal legal compliance certification.',
    ctaLabel: 'View Compliance Matrix',
    icon: Scale,
  },
  {
    id: 'remediation',
    targetPage: 'remediation',
    title: 'Track Fixes in the Remediation Centre',
    whatItDoes:
      'Turn detected risks into owned, scheduled action items with a chronological audit trail of every change.',
    howToSteps: [
      'Click any finding row to expand its editor panel.',
      'Assign a Responsible Person, adjust priority or due date, add resolution notes, and update status (Open, In progress, Resolved, Accepted risk).',
      'Click Save Changes — every transition is automatically recorded in Status Change History.',
    ],
    tip: 'Click the summary counters at the top (Open, In progress, Resolved, Accepted risk) to quickly filter your queue.',
    ctaLabel: 'Open Remediation Centre',
    icon: ClipboardCheck,
  },
  {
    id: 'reports',
    targetPage: 'reports',
    title: 'Generate PDF & CSV Audit Reports',
    whatItDoes:
      'Preview a complete audit dossier containing organization details, scope, methodology, risk breakdown, compliance mapping, and evidence limitations.',
    howToSteps: [
      'Update your Organization Profile and Asset Inventory under Org & Assets so they appear accurately in report headers.',
      'Click Download PDF Report for a formatted multi-page report ready for leadership or audit review.',
      'Use Export Findings CSV or Export Compliance CSV for spreadsheet-safe tracking; every export is saved to Report History.',
    ],
    tip: 'You can replay this tutorial anytime from the Quick Guide button at the bottom of the left sidebar.',
    ctaLabel: 'Open Audit Reports',
    icon: FileBarChart2,
  },
];

export const TUTORIAL_STORAGE_KEY = 'sentinel_ai_tutorial_completed_v1';

interface OnboardingTutorialProps {
  isOpen: boolean;
  stepIndex: number;
  onStepChange: (nextIndex: number, targetPage: TutorialPage) => void;
  onSkip: () => void;
  onFinish: () => void;
}

export function OnboardingTutorial({
  isOpen,
  stepIndex,
  onStepChange,
  onSkip,
  onFinish,
}: OnboardingTutorialProps) {
  const step = TUTORIAL_STEPS[stepIndex] ?? TUTORIAL_STEPS[0];
  const isFirst = stepIndex === 0;
  const isLast = stepIndex === TUTORIAL_STEPS.length - 1;
  const Icon = step.icon;

  useEffect(() => {
    if (!isOpen) return;
    const handleKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onSkip();
      } else if (e.key === 'ArrowRight' && !isLast) {
        const next = TUTORIAL_STEPS[stepIndex + 1];
        onStepChange(stepIndex + 1, next.targetPage);
      } else if (e.key === 'ArrowLeft' && !isFirst) {
        const prev = TUTORIAL_STEPS[stepIndex - 1];
        onStepChange(stepIndex - 1, prev.targetPage);
      }
    };
    window.addEventListener('keydown', handleKey);
    return () => window.removeEventListener('keydown', handleKey);
  }, [isOpen, stepIndex, isFirst, isLast, onSkip, onStepChange]);

  if (!isOpen) return null;

  const progressPct = Math.round(((stepIndex + 1) / TUTORIAL_STEPS.length) * 100);

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-[#030711]/75 backdrop-blur-sm"
      role="dialog"
      aria-modal="true"
      aria-labelledby="tutorial-heading"
    >
      <div className="w-full max-w-xl rounded-lg border border-slate-700/80 bg-[#0B1220] shadow-2xl overflow-hidden">
        {/* Progress hairline */}
        <div className="h-1 w-full bg-slate-800">
          <div
            className="h-full bg-cyan-400 transition-transform duration-200 origin-left"
            style={{ transform: `scaleX(${progressPct / 100})` }}
          />
        </div>

        {/* Header */}
        <div className="px-6 pt-5 pb-4 border-b border-slate-800/80 flex items-start justify-between gap-4">
          <div className="flex items-start gap-3.5 min-w-0">
            <div className="mt-0.5 rounded-md border border-cyan-500/30 bg-cyan-500/10 p-2 text-cyan-300 shrink-0">
              <Icon className="h-4 w-4" />
            </div>
            <div className="min-w-0">
              <p className="text-[11px] font-mono text-cyan-300">
                Quick Start Guide · Step {stepIndex + 1} of {TUTORIAL_STEPS.length}
              </p>
              <h2
                id="tutorial-heading"
                className="mt-1 font-display text-lg font-bold tracking-tight text-slate-50"
              >
                {step.title}
              </h2>
            </div>
          </div>

          <button
            type="button"
            onClick={onSkip}
            aria-label="Close and skip tutorial"
            className="p-1.5 text-slate-400 hover:text-slate-100 rounded transition-colors cursor-pointer shrink-0"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Body */}
        <div className="px-6 py-5 space-y-5">
          <p className="text-sm leading-relaxed text-slate-300">{step.whatItDoes}</p>

          <div className="space-y-2.5">
            <p className="text-xs font-semibold text-slate-200">How to use this step</p>
            <ol className="space-y-2.5">
              {step.howToSteps.map((line, i) => (
                <li key={i} className="flex items-start gap-2.5 text-xs leading-relaxed text-slate-300">
                  <CheckCircle2 className="h-3.5 w-3.5 text-cyan-400 shrink-0 mt-0.5" />
                  <span>{line}</span>
                </li>
              ))}
            </ol>
          </div>

          <div className="rounded-md border border-slate-800 bg-[#060B14] px-4 py-3 text-xs leading-relaxed text-slate-400">
            <span className="font-semibold text-slate-200">Tip: </span>
            {step.tip}
          </div>

          {/* Step jump dots (interactive navigation controls) */}
          <div className="flex items-center justify-center gap-1.5 pt-1">
            {TUTORIAL_STEPS.map((s, idx) => (
              <button
                key={s.id}
                type="button"
                aria-label={`Jump to step ${idx + 1}: ${s.title}`}
                onClick={() => onStepChange(idx, s.targetPage)}
                className={`h-1.5 rounded-full transition-colors cursor-pointer ${
                  idx === stepIndex ? 'w-6 bg-cyan-400' : 'w-2 bg-slate-700 hover:bg-slate-500'
                }`}
              />
            ))}
          </div>
        </div>

        {/* Footer Actions */}
        <div className="px-6 py-4 border-t border-slate-800/80 bg-[#080E1A] flex flex-wrap items-center justify-between gap-3">
          <button
            type="button"
            onClick={onSkip}
            className="text-xs font-medium text-slate-400 hover:text-slate-100 underline underline-offset-4 transition-colors cursor-pointer whitespace-nowrap"
          >
            Skip tutorial
          </button>

          <div className="flex items-center gap-2.5">
            {!isFirst && (
              <button
                type="button"
                onClick={() => {
                  const prev = TUTORIAL_STEPS[stepIndex - 1];
                  onStepChange(stepIndex - 1, prev.targetPage);
                }}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-200 border border-slate-700 hover:border-slate-500 rounded-md transition-colors cursor-pointer whitespace-nowrap"
              >
                <ArrowLeft className="h-3.5 w-3.5" />
                Back
              </button>
            )}

            {!isLast ? (
              <button
                type="button"
                onClick={() => {
                  const next = TUTORIAL_STEPS[stepIndex + 1];
                  onStepChange(stepIndex + 1, next.targetPage);
                }}
                className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-[#060B14] bg-cyan-400 hover:bg-cyan-300 rounded-md transition-colors cursor-pointer whitespace-nowrap"
              >
                Next step
                <ArrowRight className="h-3.5 w-3.5" />
              </button>
            ) : (
              <button
                type="button"
                onClick={onFinish}
                className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-[#060B14] bg-cyan-400 hover:bg-cyan-300 rounded-md transition-colors cursor-pointer whitespace-nowrap"
              >
                Finish &amp; start auditing
                <ArrowRight className="h-3.5 w-3.5" />
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
