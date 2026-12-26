import { useState } from 'react';
import {
  ArrowRight,
  Check,
  FileSpreadsheet,
  Lock,
  Scale,
  Shield,
  Sliders,
} from 'lucide-react';
import { AUDIT_CATEGORIES } from '../shared/types';
import { COMPLIANCE_CONTROLS } from '../shared/frameworks';
import { AUDIT_RULES } from '../shared/rules';

interface LandingPageProps {
  onStartAudit: () => void;
  onOpenDemo: () => void;
  onOpenWorkspace: () => void;
  onStartTutorial: () => void;
}

const HERO_IMG = '/src/assets/images/hero_security_architecture_1798262545873.jpg';
const METHOD_IMG = '/src/assets/images/methodology_audit_visual_1798262544415.jpg';

export function LandingPage({
  onStartAudit,
  onOpenDemo,
  onOpenWorkspace,
  onStartTutorial,
}: LandingPageProps) {
  const [heroImgFailed, setHeroImgFailed] = useState(false);
  const [methodImgFailed, setMethodImgFailed] = useState(false);

  const dpdpActCount = COMPLIANCE_CONTROLS.filter((c) => c.framework === 'DPDP_ACT_2023').length;
  const dpdpRulesCount = COMPLIANCE_CONTROLS.filter((c) => c.framework === 'DPDP_RULES').length;
  const certInCount = COMPLIANCE_CONTROLS.filter((c) => c.framework === 'CERT_IN_2022').length;

  return (
    <div className="min-h-screen bg-[#060B14] text-slate-100">
      {/* Strict 3-Zone Top Bar Contract */}
      <header className="sticky top-0 z-40 border-b border-slate-800/80 bg-[#060B14]/90 backdrop-blur-md">
        <div className="mx-auto flex max-w-7xl items-center justify-between gap-8 px-6 py-4">
          <button
            type="button"
            onClick={() => window.scrollTo({ top: 0, behavior: 'smooth' })}
            className="font-display text-lg font-bold tracking-tight text-slate-100 whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 rounded-sm"
          >
            Sentinel AI
          </button>

          <nav className="hidden md:flex items-center gap-7 text-sm font-medium text-slate-400">
            <a href="#capabilities" className="hover:text-slate-100 transition-colors whitespace-nowrap shrink-0">
              Capabilities
            </a>
            <a href="#methodology" className="hover:text-slate-100 transition-colors whitespace-nowrap shrink-0">
              Methodology
            </a>
            <a href="#frameworks" className="hover:text-slate-100 transition-colors whitespace-nowrap shrink-0">
              Frameworks
            </a>
            <button
              type="button"
              onClick={onOpenDemo}
              className="hover:text-slate-100 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              Demo
            </button>
          </nav>

          <div className="flex items-center shrink-0">
            <button
              type="button"
              onClick={onStartAudit}
              className="px-4 py-2 text-xs font-semibold text-[#060B14] bg-cyan-400 hover:bg-cyan-300 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300"
            >
              Start Security Audit
            </button>
          </div>
        </div>
      </header>

      <main>
        {/* Hero Split Section */}
        <section className="mx-auto max-w-7xl px-6 pt-16 pb-16 lg:pt-24 lg:pb-20">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-12 items-stretch">
            <div className="lg:col-span-6 flex flex-col justify-center">
              <p className="text-xs font-mono text-cyan-400 tracking-wide mb-5">
                BrainWave Hackathon 2026 · Track TRK-01 · Team NULL THEORY
              </p>
              <h1 className="font-display text-[clamp(2.25rem,4vw,3.6rem)] font-bold leading-[1.08] tracking-tight text-slate-50 text-balance">
                See the risks before they become disasters.
              </h1>
              <p className="mt-6 text-base leading-relaxed text-slate-300 max-w-xl">
                Sentinel AI transforms fragmented security configurations into actionable security intelligence and evidence-backed compliance assessments mapped to India&apos;s DPDP Act, 2023 and CERT-In Directions, 2022.
              </p>

              <div className="mt-9 flex flex-wrap items-center gap-4">
                <button
                  type="button"
                  onClick={onStartAudit}
                  className="inline-flex items-center gap-2 px-5 py-3 text-sm font-semibold text-[#060B14] bg-cyan-400 hover:bg-cyan-300 rounded-md transition-colors whitespace-nowrap cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-300"
                >
                  Start Security Audit
                  <ArrowRight className="h-4 w-4 shrink-0" />
                </button>
                <button
                  type="button"
                  onClick={onOpenDemo}
                  className="inline-flex items-center gap-2 px-5 py-3 text-sm font-medium text-slate-200 border border-slate-700 hover:border-slate-500 hover:text-white rounded-md transition-colors whitespace-nowrap cursor-pointer"
                >
                  Explore Demonstration Audit
                </button>
                <button
                  type="button"
                  onClick={onOpenWorkspace}
                  className="text-sm font-medium text-slate-400 hover:text-cyan-300 transition-colors underline underline-offset-4 cursor-pointer"
                >
                  Open Dashboard
                </button>
                <button
                  type="button"
                  onClick={onStartTutorial}
                  className="text-sm font-medium text-cyan-400 hover:text-cyan-300 transition-colors underline underline-offset-4 cursor-pointer"
                >
                  Take a Quick Tour
                </button>
              </div>
            </div>

            <div className="lg:col-span-6">
              <div className="relative h-full min-h-[300px] lg:min-h-[420px] w-full overflow-hidden rounded-lg border border-slate-800 bg-[#0B1220]">
                {!heroImgFailed ? (
                  <img
                    src={HERO_IMG}
                    alt="Precision architectural server security corridor rendered in dark anodized aluminum and subtle cyan glass"
                    referrerPolicy="no-referrer"
                    onError={() => setHeroImgFailed(true)}
                    className="h-full w-full object-cover"
                  />
                ) : (
                  <div className="flex h-full w-full flex-col items-center justify-center bg-gradient-to-br from-[#0B1220] via-[#0F1E33] to-[#060B14] p-8 text-center">
                    <Shield className="h-12 w-12 text-cyan-400/70 mb-3" />
                    <p className="text-sm font-medium text-slate-300">Deterministic Configuration Audit Platform</p>
                  </div>
                )}
                <div className="pointer-events-none absolute inset-0 bg-gradient-to-t from-[#060B14]/85 via-[#060B14]/15 to-transparent" />
                <div className="absolute bottom-5 left-5 right-5 flex flex-wrap items-center justify-between gap-3 text-xs text-slate-300 font-mono">
                  <span>Evidence-backed rule validation</span>
                  <span className="text-cyan-300">DPDP Act 2023 · CERT-In 2022</span>
                </div>
              </div>
            </div>
          </div>

          {/* Full-width Quantitative Baseline Strip */}
          <div className="mt-14 grid grid-cols-2 lg:grid-cols-4 gap-px bg-slate-800/80 border border-slate-800/80 rounded-lg overflow-hidden">
            {[
              { label: 'Audit Domains', value: `${AUDIT_CATEGORIES.length} Categories`, sub: 'Access to processor inventory' },
              { label: 'Deterministic Rules', value: `${AUDIT_RULES.length} Checks`, sub: 'Evidence-required logic' },
              { label: 'Input Formats', value: 'JSON · CSV · TXT', sub: 'Safe sandboxed parsing' },
              { label: 'Regulatory Controls', value: `${COMPLIANCE_CONTROLS.length} Mapped`, sub: 'DPDP Act, Rules & CERT-In' },
            ].map((item) => (
              <div key={item.label} className="bg-[#0B1220] px-6 py-5">
                <p className="text-xs text-slate-400">{item.label}</p>
                <p className="mt-1.5 font-display text-xl font-semibold text-slate-100 tabular-nums">{item.value}</p>
                <p className="mt-1 text-xs text-slate-500">{item.sub}</p>
              </div>
            ))}
          </div>
        </section>

        {/* Capabilities Asymmetric Grid */}
        <section id="capabilities" className="border-t border-slate-800/70 bg-[#080E1A]">
          <div className="mx-auto max-w-7xl px-6 py-20">
            <div className="max-w-2xl">
              <p className="text-xs font-mono text-cyan-400 mb-3">Platform Capabilities</p>
              <h2 className="font-display text-3xl font-bold tracking-tight text-slate-50 text-balance">
                Deterministic auditing paired with contextual AI risk intelligence.
              </h2>
              <p className="mt-4 text-sm leading-relaxed text-slate-400">
                Built for authorized, defensive configuration reviews. Every finding cites exact uploaded fields and never assumes compliance where evidence is missing.
              </p>
            </div>

            <div className="mt-12 grid grid-cols-1 md:grid-cols-3 gap-6">
              <div className="md:col-span-2 rounded-lg border border-slate-800 bg-[#0B1220] p-7">
                <div className="flex items-center gap-2 text-cyan-400 text-xs font-mono mb-3">
                  <Sliders className="h-4 w-4 shrink-0" />
                  <span>01. Automated Configuration Rule Engine</span>
                </div>
                <h3 className="font-display text-xl font-semibold text-slate-100">
                  Real parsing and validation across eight technical security domains
                </h3>
                <p className="mt-2.5 text-sm leading-relaxed text-slate-400 max-w-2xl">
                  Upload exported JSON, CSV, or TXT configuration snapshots, review extracted fields before execution, and evaluate them against deterministic security rules covering encryption, MFA, firewall ingress, NTP time sync, 180-day log retention, retention erasure, and third-party processors.
                </p>
                <div className="mt-6 grid grid-cols-2 sm:grid-cols-4 gap-y-2.5 gap-x-4 text-xs text-slate-300">
                  {AUDIT_CATEGORIES.map((cat) => (
                    <div key={cat.id} className="flex items-center gap-2">
                      <Check className="h-3.5 w-3.5 text-cyan-400 shrink-0" />
                      <span className="truncate">{cat.shortLabel}</span>
                    </div>
                  ))}
                </div>
              </div>

              <div className="rounded-lg border border-slate-800 bg-[#0B1220] p-7">
                <div className="flex items-center gap-2 text-cyan-400 text-xs font-mono mb-3">
                  <Lock className="h-4 w-4 shrink-0" />
                  <span>02. Evidence Honesty</span>
                </div>
                <h3 className="font-display text-lg font-semibold text-slate-100">
                  Insufficient evidence is reported plainly
                </h3>
                <p className="mt-2.5 text-sm leading-relaxed text-slate-400">
                  When a configuration file omits required fields, Sentinel AI records an Insufficient Evidence status and excludes it from posture scoring rather than fabricating a pass or automatic failure.
                </p>
              </div>

              <div className="rounded-lg border border-slate-800 bg-[#0B1220] p-7">
                <div className="flex items-center gap-2 text-cyan-400 text-xs font-mono mb-3">
                  <Scale className="h-4 w-4 shrink-0" />
                  <span>03. Regulatory Mapping</span>
                </div>
                <h3 className="font-display text-lg font-semibold text-slate-100">
                  DPDP Act 2023 &amp; CERT-In alignment
                </h3>
                <p className="mt-2.5 text-sm leading-relaxed text-slate-400">
                  Automatically connects rule outcomes to statutory references, distinguishing technical assessment findings from formal legal compliance certification.
                </p>
              </div>

              <div className="md:col-span-2 rounded-lg border border-slate-800 bg-[#0B1220] p-7">
                <div className="flex items-center gap-2 text-cyan-400 text-xs font-mono mb-3">
                  <FileSpreadsheet className="h-4 w-4 shrink-0" />
                  <span>04. Remediation Tracking &amp; Audit-Ready Exports</span>
                </div>
                <h3 className="font-display text-xl font-semibold text-slate-100">
                  Close gaps with immutable status history and downloadable PDF / CSV reports
                </h3>
                <p className="mt-2.5 text-sm leading-relaxed text-slate-400 max-w-2xl">
                  Assign owners, priorities, due dates, and resolution notes for every finding. Track every transition from Open to In progress, Resolved, or Accepted risk, and export complete PDF audit dossiers or formula-safe CSV registers.
                </p>
              </div>
            </div>
          </div>
        </section>

        {/* How It Works */}
        <section id="methodology" className="border-t border-slate-800/70">
          <div className="mx-auto max-w-7xl px-6 py-20">
            <div className="grid grid-cols-1 lg:grid-cols-12 gap-12 items-center">
              <div className="lg:col-span-6">
                <p className="text-xs font-mono text-cyan-400 mb-3">How It Works</p>
                <h2 className="font-display text-3xl font-bold tracking-tight text-slate-50 text-balance">
                  Four traceable stages from raw snapshot to boardroom dossier.
                </h2>

                <ol className="mt-8 space-y-6">
                  {[
                    {
                      step: '01. Ingest & Review',
                      text: 'Upload JSON, CSV, or TXT configuration exports. Sentinel AI safely parses and normalizes fields in memory, flags untrusted instruction-like strings, and lets you inspect every key before analysis.',
                    },
                    {
                      step: '02. Deterministic Evaluation',
                      text: `Select audit categories and run ${AUDIT_RULES.length} rule-based security checks. Every outcome cites exact field paths, values, and source filenames.`,
                    },
                    {
                      step: '03. Contextual AI Intelligence',
                      text: 'Google Gemini explains risk impact, identifies relationships across findings, and drafts prioritized remediation guidance without ever altering deterministic evidence or inventing facts.',
                    },
                    {
                      step: '04. Remediate & Report',
                      text: 'Track ownership and closure history in the Remediation Centre, verify regulatory control status, and export structured PDF and CSV audit reports.',
                    },
                  ].map((item) => (
                    <li key={item.step} className="border-b border-slate-800/80 pb-5 last:border-b-0 last:pb-0">
                      <h3 className="font-display text-base font-semibold text-slate-100">{item.step}</h3>
                      <p className="mt-1.5 text-sm leading-relaxed text-slate-400">{item.text}</p>
                    </li>
                  ))}
                </ol>
              </div>

              <div className="lg:col-span-6">
                <div className="overflow-hidden rounded-lg border border-slate-800 bg-[#0B1220]">
                  {!methodImgFailed ? (
                    <img
                      src={METHOD_IMG}
                      alt="Layered glass planes representing structured security configuration auditing pipeline"
                      referrerPolicy="no-referrer"
                      onError={() => setMethodImgFailed(true)}
                      className="h-full w-full object-cover aspect-[4/3]"
                    />
                  ) : (
                    <div className="aspect-[4/3] flex items-center justify-center bg-[#0B1220] text-slate-400 text-sm">
                      Deterministic + AI Audit Pipeline
                    </div>
                  )}
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* Regulatory Coverage */}
        <section id="frameworks" className="border-t border-slate-800/70 bg-[#080E1A]">
          <div className="mx-auto max-w-7xl px-6 py-20">
            <div className="flex flex-col md:flex-row md:items-end md:justify-between gap-6">
              <div className="max-w-2xl">
                <p className="text-xs font-mono text-cyan-400 mb-3">Regulatory Coverage</p>
                <h2 className="font-display text-3xl font-bold tracking-tight text-slate-50 text-balance">
                  Purpose-built for Indian data protection and cyber resilience mandates.
                </h2>
              </div>
              <button
                type="button"
                onClick={onStartAudit}
                className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold text-[#060B14] bg-cyan-400 hover:bg-cyan-300 rounded-md transition-colors whitespace-nowrap self-start md:self-auto cursor-pointer"
              >
                Run Your First Audit
                <ArrowRight className="h-4 w-4 shrink-0" />
              </button>
            </div>

            <div className="mt-10 grid grid-cols-1 md:grid-cols-3 gap-6">
              {[
                {
                  title: 'DPDP Act, 2023',
                  count: `${dpdpActCount} Core Provisions`,
                  detail:
                    'Maps technical safeguards to Section 8(2) processor contracts, Section 8(5) reasonable security safeguards, Section 8(6) breach readiness, Section 8(7) erasure, and Section 16 cross-border transfers.',
                },
                {
                  title: 'DPDP Rules & Notifications',
                  count: `${dpdpRulesCount} Operational Controls`,
                  detail:
                    'Evaluates encryption, masking, access control, backup continuity, visibility logs, retention schedules, and processor safeguard flow-down evidence.',
                },
                {
                  title: 'CERT-In Directions, 2022',
                  count: `${certInCount} Technical Directives`,
                  detail:
                    'Checks NTP synchronization with NPL/NIC sources, rolling 180-day ICT log retention in India, 6-hour incident alerting readiness, and perimeter exposure controls.',
                },
              ].map((fw) => (
                <div key={fw.title} className="rounded-lg border border-slate-800 bg-[#0B1220] p-6">
                  <p className="text-xs font-mono text-cyan-400">{fw.count}</p>
                  <h3 className="mt-2 font-display text-lg font-semibold text-slate-100">{fw.title}</h3>
                  <p className="mt-2.5 text-sm leading-relaxed text-slate-400">{fw.detail}</p>
                </div>
              ))}
            </div>
          </div>
        </section>
      </main>

      {/* Quiet Footer */}
      <footer className="border-t border-slate-800/80 bg-[#060B14]">
        <div className="mx-auto max-w-7xl px-6 py-8 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 text-xs text-slate-500">
          <div>
            <span className="font-display font-semibold text-slate-300">Sentinel AI</span>
            <span className="mx-2" aria-hidden="true">·</span>
            <span>Team NULL THEORY</span>
            <span className="mx-2" aria-hidden="true">·</span>
            <span>BrainWave Hackathon 2026</span>
          </div>
          <div>
            <span>Theme: DOOMSDAY</span>
            <span className="mx-2" aria-hidden="true">·</span>
            <span>Track: TRK-01</span>
            <span className="mx-2" aria-hidden="true">·</span>
            <span>Defensive configuration auditing only</span>
          </div>
        </div>
      </footer>
    </div>
  );
}
