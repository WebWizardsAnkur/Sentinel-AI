import { useCallback, useEffect, useState } from 'react';
import {
  Building2,
  ClipboardCheck,
  FileBarChart2,
  HelpCircle,
  LayoutDashboard,
  Loader2,
  Menu,
  RotateCcw,
  Scale,
  ShieldAlert,
  Upload,
  X,
} from 'lucide-react';
import type {
  AIExecutiveSummary,
  AIExplanation,
  AssetRecord,
  AuditReportSnapshot,
  AuditRun,
  DataMode,
  OrganizationProfile,
  RemediationRecord,
} from './shared/types';
import { fetchWorkspace, resetDemoWorkspace } from './lib/api';
import { LandingPage } from './components/LandingPage';
import { DashboardView } from './components/DashboardView';
import { AuditModuleView } from './components/AuditModuleView';
import { RiskIntelligenceView } from './components/RiskIntelligenceView';
import { ComplianceCentreView } from './components/ComplianceCentreView';
import { RemediationCentreView } from './components/RemediationCentreView';
import { AuditReportsView } from './components/AuditReportsView';
import { OrganizationAssetsView } from './components/OrganizationAssetsView';
import {
  OnboardingTutorial,
  TUTORIAL_STORAGE_KEY,
  type TutorialPage,
} from './components/OnboardingTutorial';

type AppPage =
  | 'landing'
  | 'dashboard'
  | 'audit'
  | 'intelligence'
  | 'compliance'
  | 'remediation'
  | 'reports'
  | 'organization';

const EMPTY_ORG: OrganizationProfile = {
  name: '',
  industry: '',
  country: 'India',
  dpoName: '',
  dpoEmail: '',
  scopeNotes: '',
  updatedAt: new Date().toISOString(),
};

const NAV_ITEMS: Array<{
  id: Exclude<AppPage, 'landing'>;
  label: string;
  icon: typeof LayoutDashboard;
}> = [
  { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { id: 'audit', label: 'Security Audit', icon: Upload },
  { id: 'intelligence', label: 'AI Risk Intelligence', icon: ShieldAlert },
  { id: 'compliance', label: 'DPDP & CERT-In', icon: Scale },
  { id: 'remediation', label: 'Remediation Centre', icon: ClipboardCheck },
  { id: 'reports', label: 'Audit Reports', icon: FileBarChart2 },
  { id: 'organization', label: 'Org & Assets', icon: Building2 },
];

export default function App() {
  const [page, setPage] = useState<AppPage>('landing');
  const [mode, setMode] = useState<DataMode>('demo');
  const [mobileNavOpen, setMobileNavOpen] = useState(false);

  const [loading, setLoading] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [aiConfigured, setAiConfigured] = useState(false);

  const [organization, setOrganization] = useState<OrganizationProfile>(EMPTY_ORG);
  const [assets, setAssets] = useState<AssetRecord[]>([]);
  const [audits, setAudits] = useState<AuditRun[]>([]);
  const [activeAuditId, setActiveAuditId] = useState<string | null>(null);
  const [remediations, setRemediations] = useState<Record<string, RemediationRecord>>({});
  const [reports, setReports] = useState<AuditReportSnapshot[]>([]);
  const [focusedFindingId, setFocusedFindingId] = useState<string | null>(null);
  const [tutorialOpen, setTutorialOpen] = useState(false);
  const [tutorialStep, setTutorialStep] = useState(0);
  const [hasCheckedTutorial, setHasCheckedTutorial] = useState(false);

  const loadWorkspace = useCallback(async (targetMode: DataMode, preferredAuditId?: string) => {
    setLoading(true);
    setLoadError(null);
    try {
      const data = await fetchWorkspace(targetMode);
      setAiConfigured(data.aiConfigured);
      setOrganization(data.organization);
      setAssets(data.assets);
      setAudits(data.audits);
      setRemediations(data.remediations);
      setReports(data.reports);
      const nextId =
        preferredAuditId && data.audits.some((a) => a.id === preferredAuditId)
          ? preferredAuditId
          : data.audits[0]?.id ?? null;
      setActiveAuditId(nextId);
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Unable to load workspace data.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (page !== 'landing') {
      void loadWorkspace(mode);
      if (!hasCheckedTutorial) {
        setHasCheckedTutorial(true);
        try {
          if (localStorage.getItem(TUTORIAL_STORAGE_KEY) !== 'true') {
            setTutorialStep(0);
            setTutorialOpen(true);
          }
        } catch {
          // Ignore storage access errors
        }
      }
    }
  }, [mode, page, loadWorkspace, hasCheckedTutorial]);

  const dismissTutorial = useCallback(() => {
    setTutorialOpen(false);
    try {
      localStorage.setItem(TUTORIAL_STORAGE_KEY, 'true');
    } catch {
      // Ignore storage access errors
    }
  }, []);

  const openTutorial = useCallback(() => {
    setTutorialStep(0);
    setMobileNavOpen(false);
    setTutorialOpen(true);
  }, []);

  const handleTutorialStepChange = useCallback((nextIndex: number, targetPage: TutorialPage) => {
    setTutorialStep(nextIndex);
    setPage(targetPage);
  }, []);

  const activeAudit =
    audits.find((a) => a.id === activeAuditId) ?? audits[0] ?? null;

  const navigate = (nextPage: AppPage) => {
    setPage(nextPage);
    setMobileNavOpen(false);
    window.scrollTo({ top: 0 });
  };

  const handleResetDemo = async () => {
    setLoading(true);
    try {
      const data = await resetDemoWorkspace();
      setOrganization(data.organization);
      setAssets(data.assets);
      setAudits(data.audits);
      setRemediations(data.remediations);
      setReports(data.reports);
      setActiveAuditId(data.audits[0]?.id ?? null);
    } catch (err) {
      setLoadError(err instanceof Error ? err.message : 'Failed to reset demonstration data.');
    } finally {
      setLoading(false);
    }
  };

  const handleFindingAiUpdated = (findingId: string, explanation: AIExplanation) => {
    setAudits((prev) =>
      prev.map((a) => {
        if (a.id !== activeAudit?.id) return a;
        return {
          ...a,
          findings: a.findings.map((f) => (f.id === findingId ? { ...f, aiExplanation: explanation } : f)),
          ruleResults: a.ruleResults.map((r) => (r.id === findingId ? { ...r, aiExplanation: explanation } : r)),
        };
      })
    );
  };

  const handleExecutiveSummaryUpdated = (summary: AIExecutiveSummary) => {
    setAudits((prev) =>
      prev.map((a) => (a.id === activeAudit?.id ? { ...a, aiExecutiveSummary: summary } : a))
    );
  };

  if (page === 'landing') {
    return (
      <LandingPage
        onStartAudit={() => {
          setMode('live');
          navigate('audit');
        }}
        onOpenDemo={() => {
          setMode('demo');
          navigate('dashboard');
        }}
        onOpenWorkspace={() => {
          navigate('dashboard');
        }}
        onStartTutorial={() => {
          setMode('demo');
          setHasCheckedTutorial(true);
          setTutorialStep(0);
          setPage('dashboard');
          setTutorialOpen(true);
        }}
      />
    );
  }

  const currentNavLabel = NAV_ITEMS.find((n) => n.id === page)?.label ?? 'Dashboard';

  return (
    <div className="min-h-screen bg-[#060B14] text-slate-100 flex">
      {/* Mobile Drawer Backdrop */}
      {mobileNavOpen && (
        <div
          className="fixed inset-0 z-40 bg-black/70 lg:hidden"
          onClick={() => setMobileNavOpen(false)}
        />
      )}

      {/* Persistent Left Sidebar */}
      <aside
        className={`fixed inset-y-0 left-0 z-50 w-64 border-r border-slate-800/80 bg-[#080E1A] flex flex-col transition-transform duration-200 lg:static lg:translate-x-0 ${
          mobileNavOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="flex items-center justify-between px-5 py-4 border-b border-slate-800/80">
          <button
            type="button"
            onClick={() => navigate('landing')}
            className="font-display text-lg font-bold tracking-tight text-slate-50 hover:text-cyan-300 transition-colors whitespace-nowrap cursor-pointer"
          >
            Sentinel AI
          </button>
          <button
            type="button"
            aria-label="Close menu"
            onClick={() => setMobileNavOpen(false)}
            className="lg:hidden p-1 text-slate-400 hover:text-slate-100"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        {/* Isolated Mode Switcher */}
        <div className="p-4 border-b border-slate-800/80 space-y-2">
          <p className="text-[11px] font-medium text-slate-500">Workspace Environment</p>
          <div className="grid grid-cols-2 gap-1 rounded-md bg-[#060B14] p-1 border border-slate-800">
            <button
              type="button"
              onClick={() => setMode('live')}
              className={`px-2 py-1.5 text-xs font-medium rounded transition-colors cursor-pointer whitespace-nowrap ${
                mode === 'live' ? 'bg-cyan-400 text-[#060B14] font-semibold' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Live Audit
            </button>
            <button
              type="button"
              onClick={() => setMode('demo')}
              className={`px-2 py-1.5 text-xs font-medium rounded transition-colors cursor-pointer whitespace-nowrap ${
                mode === 'demo' ? 'bg-amber-400 text-[#060B14] font-semibold' : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Demo Data
            </button>
          </div>
          {mode === 'demo' && (
            <button
              type="button"
              onClick={() => void handleResetDemo()}
              className="w-full inline-flex items-center justify-center gap-1.5 py-1.5 text-[11px] text-slate-400 hover:text-amber-300 transition-colors cursor-pointer"
            >
              <RotateCcw className="h-3 w-3" />
              Reset Sample Dataset
            </button>
          )}
        </div>

        {/* Navigation Links */}
        <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = page === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => navigate(item.id)}
                className={`w-full flex items-center gap-3 px-3 py-2.5 text-xs font-medium rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                  active
                    ? 'bg-slate-800/80 text-cyan-300'
                    : 'text-slate-400 hover:bg-slate-800/40 hover:text-slate-100'
                }`}
              >
                <Icon className="h-4 w-4 shrink-0" />
                <span className="truncate">{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="px-3 pb-3 pt-2 border-t border-slate-800/80 space-y-2">
          <button
            type="button"
            onClick={openTutorial}
            className="w-full flex items-center gap-3 px-3 py-2 text-xs font-medium text-slate-300 hover:bg-slate-800/50 hover:text-cyan-300 rounded-md transition-colors cursor-pointer whitespace-nowrap"
          >
            <HelpCircle className="h-4 w-4 shrink-0" />
            <span>Quick Guide</span>
          </button>
          <div className="px-3 text-[11px] text-slate-500">
            <p className="text-slate-400 font-medium">Team NULL THEORY</p>
            <p className="mt-0.5">BrainWave Hackathon 2026</p>
          </div>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Workspace Header */}
        <header className="sticky top-0 z-30 h-14 border-b border-slate-800/80 bg-[#060B14]/90 backdrop-blur-md px-4 sm:px-8 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              aria-label="Open navigation"
              onClick={() => setMobileNavOpen(true)}
              className="lg:hidden p-1.5 text-slate-300 hover:text-white"
            >
              <Menu className="h-5 w-5" />
            </button>
            <div className="flex items-center gap-2 text-xs text-slate-400 truncate">
              <button
                type="button"
                onClick={() => navigate('landing')}
                className="hover:text-slate-200 cursor-pointer whitespace-nowrap"
              >
                Sentinel AI
              </button>
              <span aria-hidden="true">/</span>
              <span className="text-slate-100 font-medium whitespace-nowrap">{currentNavLabel}</span>
            </div>
          </div>

          <div className="flex items-center gap-4 shrink-0 text-xs">
            <span
              className={`font-mono whitespace-nowrap ${
                mode === 'demo' ? 'text-amber-300' : 'text-cyan-300'
              }`}
            >
              {mode === 'demo' ? 'DEMONSTRATION DATA' : 'LIVE WORKSPACE'}
            </span>
          </div>
        </header>

        {/* Main Scroll Viewport */}
        <main className="flex-1 px-4 sm:px-8 py-8 max-w-[1380px] w-full mx-auto">
          {loadError && (
            <div className="mb-6 rounded-md border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-200">
              {loadError}
            </div>
          )}

          {loading ? (
            <div className="flex items-center gap-2.5 py-20 text-sm text-slate-400">
              <Loader2 className="h-4 w-4 animate-spin text-cyan-400" />
              Loading {mode === 'demo' ? 'demonstration' : 'live'} workspace...
            </div>
          ) : (
            <>
              {page === 'dashboard' && (
                <DashboardView
                  mode={mode}
                  organization={organization}
                  audits={audits}
                  activeAudit={activeAudit}
                  assetsCount={assets.length}
                  remediations={remediations}
                  onSelectAudit={(id) => setActiveAuditId(id)}
                  onGoToAuditModule={() => navigate('audit')}
                  onSwitchToDemo={() => setMode('demo')}
                  onOpenFindings={() => navigate('intelligence')}
                  onOpenCompliance={() => navigate('compliance')}
                />
              )}

              {page === 'audit' && (
                <AuditModuleView
                  mode={mode}
                  audits={audits}
                  activeAudit={activeAudit}
                  onAuditCompleted={async (newAudit) => {
                    setMode('live');
                    await loadWorkspace('live', newAudit.id);
                  }}
                  onSelectAudit={(id) => setActiveAuditId(id)}
                  onAuditDeleted={async () => {
                    await loadWorkspace('live');
                  }}
                  onOpenRiskIntelligence={() => navigate('intelligence')}
                />
              )}

              {page === 'intelligence' && (
                <RiskIntelligenceView
                  mode={mode}
                  activeAudit={activeAudit}
                  aiConfigured={aiConfigured}
                  initialFindingId={focusedFindingId}
                  onFindingAiUpdated={handleFindingAiUpdated}
                  onExecutiveSummaryUpdated={handleExecutiveSummaryUpdated}
                  onGoToAudit={() => navigate('audit')}
                  onJumpToRemediation={(findingId) => {
                    setFocusedFindingId(findingId);
                    navigate('remediation');
                  }}
                />
              )}

              {page === 'compliance' && (
                <ComplianceCentreView
                  mode={mode}
                  activeAudit={activeAudit}
                  onGoToAudit={() => navigate('audit')}
                  onOpenFinding={(findingId) => {
                    setFocusedFindingId(findingId);
                    navigate('intelligence');
                  }}
                />
              )}

              {page === 'remediation' && (
                <RemediationCentreView
                  mode={mode}
                  activeAudit={activeAudit}
                  remediations={remediations}
                  focusedFindingId={focusedFindingId}
                  onRemediationUpdated={(rec) => {
                    setRemediations((prev) => ({ ...prev, [rec.findingId]: rec }));
                  }}
                  onGoToAudit={() => navigate('audit')}
                />
              )}

              {page === 'reports' && (
                <AuditReportsView
                  mode={mode}
                  organization={organization}
                  activeAudit={activeAudit}
                  remediations={remediations}
                  reports={reports}
                  onReportLogged={(rpt) => {
                    setReports((prev) => [rpt, ...prev]);
                  }}
                  onGoToAudit={() => navigate('audit')}
                />
              )}

              {page === 'organization' && (
                <OrganizationAssetsView
                  mode={mode}
                  organization={organization}
                  assets={assets}
                  onOrgUpdated={(org) => setOrganization(org)}
                  onAssetCreated={(asset) => setAssets((prev) => [asset, ...prev])}
                  onAssetDeleted={(id) => setAssets((prev) => prev.filter((a) => a.id !== id))}
                />
              )}
            </>
          )}
        </main>
      </div>

      <OnboardingTutorial
        isOpen={tutorialOpen}
        stepIndex={tutorialStep}
        onStepChange={handleTutorialStepChange}
        onSkip={dismissTutorial}
        onFinish={() => {
          dismissTutorial();
          navigate('audit');
        }}
      />
    </div>
  );
}
