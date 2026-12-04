import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  Bot,
  Compass,
  FileSearch,
  FlaskConical,
  GitFork,
  HelpCircle,
  KeyRound,
  LayoutDashboard,
  LogOut,
  Menu,
  Scale,
  Settings,
  ShieldCheck,
  Wallet,
  X,
} from 'lucide-react';
import { api, setMfaRequiredHandler, setOwnerToken } from './api/client';
import { MfaStepUpModal } from './components/auth/AuthOtpMfaPages';
import { AuthPortal } from './components/auth/AuthPortal';
import { GlobalSentinelAssistant } from './components/assistant/GlobalSentinelAssistant';
import { GuidedTourOverlay } from './components/demo/GuidedTourOverlay';
import { OnboardingModal } from './components/demo/OnboardingModal';
import { AgentsView } from './components/views/AgentsView';
import { AuditView } from './components/views/AuditView';
import { DashboardView } from './components/views/DashboardView';
import { DelegationView } from './components/views/DelegationView';
import { DemoCenterView } from './components/views/DemoCenterView';
import { MonitorView } from './components/views/MonitorView';
import { PoliciesView } from './components/views/PoliciesView';
import { SecurityLabView } from './components/views/SecurityLabView';
import { SettingsView } from './components/views/SettingsView';
import { TransactionsView } from './components/views/TransactionsView';
import { GUIDED_TOUR_STEPS, ONBOARDING_DISMISSED_STORAGE_KEY } from './data/demoCenterData';
import type {
  AgentItem,
  AlertItem,
  ApprovalItem,
  AuditChainVerification,
  AuditEventItem,
  AuthPageId,
  CartSummaryItem,
  DashboardOverview,
  DelegationItem,
  DemoCenterSubTab,
  NavSection,
  OrchestratorTaskItem,
  OwnerProfile,
  PolicyItem,
  ProductItem,
  SpendLedgerItem,
  ToolMetaItem,
} from './types/agentvault';

const NAV_ITEMS: Array<{ id: NavSection; label: string; icon: typeof LayoutDashboard }> = [
  { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { id: 'demo', label: 'Demo Center', icon: Compass },
  { id: 'lab', label: 'Live Security Lab', icon: FlaskConical },
  { id: 'agents', label: 'Agent Management', icon: Bot },
  { id: 'policies', label: 'Permission Centre', icon: Scale },
  { id: 'delegation', label: 'Delegation', icon: GitFork },
  { id: 'transactions', label: 'Transaction Security', icon: Wallet },
  { id: 'monitor', label: 'Runtime Monitor', icon: Activity },
  { id: 'audit', label: 'Audit Centre', icon: FileSearch },
  { id: 'settings', label: 'Settings', icon: Settings },
];

const PATH_TO_SECTION: Record<string, NavSection> = {
  '/': 'dashboard',
  '/dashboard': 'dashboard',
  '/demo': 'demo',
  '/lab': 'lab',
  '/agents': 'agents',
  '/policies': 'policies',
  '/delegation': 'delegation',
  '/transactions': 'transactions',
  '/monitor': 'monitor',
  '/audit': 'audit',
  '/settings': 'settings',
};

function readInitialSectionFromPath(): NavSection {
  if (typeof window === 'undefined') return 'dashboard';
  const cleanPath = window.location.pathname.replace(/\/+$/, '') || '/';
  return PATH_TO_SECTION[cleanPath] ?? 'dashboard';
}

function shouldShowOnboardingOnLoad(startInPortal: boolean): boolean {
  if (typeof window === 'undefined' || startInPortal) return false;
  const qs = new URLSearchParams(window.location.search);
  if (qs.get('autostart') === '1' || qs.get('skip_onboarding') === '1') return false;
  return window.localStorage.getItem(ONBOARDING_DISMISSED_STORAGE_KEY) !== '1';
}

const VALID_AUTH_PAGES: AuthPageId[] = [
  'sign-in',
  'create-account',
  'email-otp',
  'forgot-password',
  'reset-password',
  'mfa-verify',
  'account-recovery',
  'auth-success',
];

function readInitialAuthParams(): {
  startInPortal: boolean;
  authPage: AuthPageId;
  recoveryToken: string;
  authError: string | null;
} {
  if (typeof window === 'undefined') {
    return { startInPortal: false, authPage: 'sign-in', recoveryToken: '', authError: null };
  }
  const qs = new URLSearchParams(window.location.search);
  const rawPage = qs.get('auth_page') as AuthPageId | null;
  const recoveryToken = qs.get('recovery_token') ?? '';
  const authError = qs.get('auth_error');
  if ((rawPage && VALID_AUTH_PAGES.includes(rawPage)) || authError) {
    return {
      startInPortal: true,
      authPage: rawPage && VALID_AUTH_PAGES.includes(rawPage) ? rawPage : 'sign-in',
      recoveryToken,
      authError,
    };
  }
  return { startInPortal: false, authPage: 'sign-in', recoveryToken: '', authError: null };
}

function isExplicitDemoEntry(): boolean {
  if (typeof window === 'undefined') return false;
  const cleanPath = window.location.pathname.replace(/\/+$/, '') || '/';
  const qs = new URLSearchParams(window.location.search);
  return cleanPath === '/demo' || qs.get('autostart') === '1';
}

export default function App() {
  const initialAuth = readInitialAuthParams();
  const [viewMode, setViewMode] = useState<'console' | 'portal'>('portal');
  const [authPortalPage, setAuthPortalPage] = useState<AuthPageId>(initialAuth.authPage);
  const [recoveryToken] = useState<string>(initialAuth.recoveryToken);
  const [portalError] = useState<string | null>(initialAuth.authError);
  const [mfaStepUpOpen, setMfaStepUpOpen] = useState(false);

  const [section, setSection] = useState<NavSection>(() => readInitialSectionFromPath());
  const [demoSubTab, setDemoSubTab] = useState<DemoCenterSubTab>('overview');
  const [onboardingOpen, setOnboardingOpen] = useState<boolean>(false);
  const [tourOpen, setTourOpen] = useState<boolean>(false);
  const [tourStepIndex, setTourStepIndex] = useState<number>(0);
  const [prefilledPrompt, setPrefilledPrompt] = useState<{
    prompt: string;
    targetAgentId: string;
    nonce: number;
  } | null>(null);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const navigateSection = useCallback((nextSection: NavSection, subTab?: DemoCenterSubTab) => {
    setSection(nextSection);
    if (subTab) {
      setDemoSubTab(subTab);
    }
    if (typeof window !== 'undefined') {
      const targetPath = nextSection === 'dashboard' ? '/' : `/${nextSection}`;
      if (window.location.pathname !== targetPath) {
        window.history.pushState({ section: nextSection }, '', targetPath);
      }
    }
  }, []);

  useEffect(() => {
    const onPopState = () => {
      setSection(readInitialSectionFromPath());
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  const dismissOnboarding = useCallback(() => {
    setOnboardingOpen(false);
    if (typeof window !== 'undefined') {
      window.localStorage.setItem(ONBOARDING_DISMISSED_STORAGE_KEY, '1');
    }
  }, []);

  const startGuidedTour = useCallback(() => {
    dismissOnboarding();
    setTourStepIndex(0);
    setTourOpen(true);
    setViewMode('console');
  }, [dismissOnboarding]);

  const [owner, setOwner] = useState<OwnerProfile | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [overview, setOverview] = useState<DashboardOverview | null>(null);
  const [agents, setAgents] = useState<AgentItem[]>([]);
  const [policies, setPolicies] = useState<PolicyItem[]>([]);
  const [delegations, setDelegations] = useState<DelegationItem[]>([]);
  const [approvals, setApprovals] = useState<ApprovalItem[]>([]);
  const [ledger, setLedger] = useState<SpendLedgerItem[]>([]);
  const [carts, setCarts] = useState<CartSummaryItem[]>([]);
  const [catalogue, setCatalogue] = useState<ProductItem[]>([]);
  const [tools, setTools] = useState<ToolMetaItem[]>([]);
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [tasks, setTasks] = useState<OrchestratorTaskItem[]>([]);
  const [auditEvents, setAuditEvents] = useState<AuditEventItem[]>([]);
  const [auditIntegrity, setAuditIntegrity] = useState<AuditChainVerification | null>(null);

  const loadAllState = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [
        ovRes,
        agRes,
        polRes,
        delRes,
        aprRes,
        txRes,
        toolRes,
        alertRes,
        taskRes,
        audRes,
      ] = await Promise.all([
        api.overview(),
        api.listAgents(),
        api.listPolicies(),
        api.listDelegations(),
        api.listApprovals(),
        api.getTransactionLedger(),
        api.listTools(),
        api.listAlerts(),
        api.listTasks(),
        api.listAuditEvents(),
      ]);

      setOverview(ovRes);
      setAgents(agRes.agents);
      setPolicies(polRes.policies);
      setDelegations(delRes.delegations);
      setApprovals(aprRes.approvals);
      setLedger(txRes.ledger);
      setCarts(txRes.carts);
      setCatalogue(txRes.catalogue);
      setTools(toolRes.tools);
      setAlerts(alertRes.alerts);
      setTasks(taskRes.tasks);
      setAuditEvents(audRes.events);
      setAuditIntegrity(audRes.integrity);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to synchronize AgentVault state');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    setMfaRequiredHandler(() => {
      setMfaStepUpOpen(true);
    });
    return () => setMfaRequiredHandler(null);
  }, []);

  useEffect(() => {
    let cancelled = false;
    async function init() {
      try {
        let sessionOwner: OwnerProfile | null = null;
        let sessionToken: string | null = null;
        let exchangedFromCallback = false;

        // Exchange same-tab sign-in link / Google callback hash tokens if redirected back
        if (typeof window !== 'undefined' && window.location.hash) {
          const hashParams = new URLSearchParams(window.location.hash.replace(/^#/, ''));
          const hashAccess = hashParams.get('auth_access_token');
          const hashCode = hashParams.get('auth_code');
          const hashState = hashParams.get('auth_state');
          const hashProvider = hashParams.get('auth_provider') || 'email_link';
          if (hashAccess || hashCode) {
            window.history.replaceState(null, '', window.location.pathname);
            const exchanged = await api.exchangeOAuthCallback({
              access_token: hashAccess,
              code: hashCode,
              state: hashState,
              provider: hashProvider,
            });
            sessionOwner = exchanged.owner;
            sessionToken = exchanged.access_token;
            exchangedFromCallback = true;
            if (!cancelled && exchanged.mfa_required) {
              setOwnerToken(sessionToken);
              setOwner(sessionOwner);
              setAuthPortalPage('mfa-verify');
              setViewMode('portal');
              setLoading(false);
              return;
            }
          }
        }

        // Restore remembered session cookie if present
        if (!sessionToken) {
          try {
            const refreshed = await api.refreshSession();
            if (refreshed.restored && refreshed.owner && refreshed.access_token) {
              sessionOwner = refreshed.owner;
              sessionToken = refreshed.access_token;
            }
          } catch {
            // No active session cookie; remain on Login Page unless /demo or ?autostart=1 was requested
          }
        }

        const explicitDemo = !initialAuth.startInPortal && isExplicitDemoEntry();
        if (!sessionToken && explicitDemo) {
          const demo = await api.demoSession('usr_alex');
          sessionOwner = demo.owner;
          sessionToken = demo.access_token;
        }

        if (cancelled) return;
        if (sessionToken && sessionOwner) {
          setOwnerToken(sessionToken);
          setOwner(sessionOwner);
          if (exchangedFromCallback || explicitDemo || !initialAuth.startInPortal) {
            setViewMode('console');
          }
          await loadAllState();
        } else {
          setViewMode('portal');
          setLoading(false);
        }
      } catch (err) {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : 'Failed to initialize session');
          setLoading(false);
        }
      }
    }
    void init();
    return () => {
      cancelled = true;
    };
  }, [initialAuth.startInPortal, loadAllState]);

  const handleSessionEstablished = useCallback(
    async (nextOwner: OwnerProfile, token: string, navigateToConsole: boolean) => {
      setOwnerToken(token);
      setOwner(nextOwner);
      await loadAllState();
      if (navigateToConsole) {
        setSection('dashboard');
        setViewMode('console');
      }
    },
    [loadAllState]
  );

  const handleLaunchDemo = useCallback(async () => {
    const demo = await api.demoSession('usr_alex');
    setOwnerToken(demo.access_token);
    setOwner(demo.owner);
    navigateSection('demo', 'overview');
    setViewMode('console');
    await loadAllState();
  }, [loadAllState, navigateSection]);

  const handleSignOut = useCallback(async () => {
    try {
      await api.logout();
    } catch {
      // Ignore logout error if token already expired
    }
    setOwnerToken(null);
    setOwner(null);
    setOverview(null);
    setAgents([]);
    setPolicies([]);
    setDelegations([]);
    setApprovals([]);
    setLedger([]);
    setCarts([]);
    setAlerts([]);
    setTasks([]);
    setAuditEvents([]);
    setAuthPortalPage('sign-in');
    setViewMode('portal');
  }, []);

  const handleAuditFilter = async (params: {
    actor?: string;
    tool?: string;
    decision?: string;
    search?: string;
  }) => {
    const res = await api.listAuditEvents(params);
    setAuditEvents(res.events);
    setAuditIntegrity(res.integrity);
  };

  const activeNav = NAV_ITEMS.find((n) => n.id === section)!;
  const pendingApprovalCount = overview?.counts.pending_approvals ?? 0;

  return (
    <>
      {viewMode === 'portal' ? (
        <AuthPortal
          initialPage={authPortalPage}
          initialRecoveryToken={recoveryToken}
          initialError={portalError}
          activeOwner={owner}
          onSessionEstablished={handleSessionEstablished}
          onLaunchDemo={handleLaunchDemo}
          onSignOut={handleSignOut}
          onReturnToConsole={
            owner
              ? () => {
                  setViewMode('console');
                }
              : undefined
          }
        />
      ) : (
        <div className="min-h-screen flex bg-[#060A13] text-slate-100">
      {/* Desktop Sidebar */}
      <aside className="hidden lg:flex lg:flex-col lg:w-64 lg:shrink-0 bg-[#0A101F] border-r border-slate-800/90">
        <div className="h-16 px-5 border-b border-slate-800/90 flex items-center gap-3">
          <div className="w-8 h-8 rounded-md bg-blue-600/20 border border-cyan-400/40 text-cyan-300 flex items-center justify-center font-mono font-semibold text-xs ops-focus-glow">
            AV
          </div>
          <div className="min-w-0">
            <div className="text-sm font-bold tracking-tight text-slate-100 whitespace-nowrap">
              AgentVault
            </div>
            <div className="text-[11px] font-mono text-cyan-400/90 whitespace-nowrap">
              Trust &amp; Control Plane
            </div>
          </div>
        </div>

        <nav aria-label="Primary Navigation" className="flex-1 p-3 space-y-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = section === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => navigateSection(item.id)}
                className={`w-full flex items-center justify-between gap-3 px-3 py-2.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-blue-600/15 text-cyan-300 border border-cyan-500/40 ops-focus-glow'
                    : 'text-slate-400 hover:bg-slate-800/60 hover:text-slate-100 border border-transparent'
                }`}
              >
                <span className="flex items-center gap-2.5">
                  <Icon className="w-4 h-4 shrink-0" aria-hidden="true" />
                  <span>{item.label}</span>
                </span>
                {item.id === 'transactions' && pendingApprovalCount > 0 && (
                  <span className="font-mono text-[11px] font-semibold text-amber-400 tabular-nums">
                    {pendingApprovalCount}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="px-3 pb-2">
          <button
            type="button"
            onClick={() => navigateSection('demo', 'help')}
            className="w-full inline-flex items-center gap-2 px-3 py-2 text-xs font-medium text-cyan-200 bg-[#070C18] border border-slate-800 rounded-md hover:border-cyan-500/40 transition-colors"
          >
            <HelpCircle className="w-3.5 h-3.5 text-cyan-400 shrink-0" aria-hidden="true" />
            <span>How to Use AgentVault</span>
          </button>
        </div>

        <div className="p-4 border-t border-slate-800/90 text-xs space-y-1.5 bg-[#070C18]">
          <div className="font-medium text-slate-100 truncate">
            {owner ? owner.display_name : 'Connecting...'}
          </div>
          <div className="font-mono text-[11px] text-slate-400 truncate">
            {owner ? `${owner.email}` : 'No session'}
          </div>
          {owner && (
            <div className="font-mono text-[10px] text-cyan-300/90 uppercase truncate">
              role:{owner.role} · {owner.aal ?? 'aal1'} · {owner.is_demo ? 'demo' : 'org'}
            </div>
          )}
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-black/70 backdrop-blur-xs"
            onClick={() => setMobileMenuOpen(false)}
            aria-hidden="true"
          />
          <aside className="relative w-64 bg-[#0A101F] h-full border-r border-slate-800 flex flex-col">
            <div className="h-14 px-4 border-b border-slate-800 flex items-center justify-between">
              <span className="font-bold text-slate-100">AgentVault</span>
              <button
                type="button"
                onClick={() => setMobileMenuOpen(false)}
                aria-label="Close navigation menu"
                className="p-1.5 text-slate-400 hover:text-slate-100"
              >
                <X className="w-5 h-5" />
              </button>
            </div>
            <nav aria-label="Mobile Navigation" className="p-3 space-y-1 flex-1 overflow-y-auto">
              {NAV_ITEMS.map((item) => {
                const Icon = item.icon;
                const active = section === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      navigateSection(item.id);
                      setMobileMenuOpen(false);
                    }}
                    className={`w-full flex items-center gap-2.5 px-3 py-2.5 rounded-md text-xs font-medium ${
                      active
                        ? 'bg-blue-600/15 text-cyan-300 border border-cyan-500/40'
                        : 'text-slate-400 hover:bg-slate-800/60 hover:text-slate-100 border border-transparent'
                    }`}
                  >
                    <Icon className="w-4 h-4 shrink-0" aria-hidden="true" />
                    <span>{item.label}</span>
                  </button>
                );
              })}
            </nav>
            <div className="p-3 border-t border-slate-800 space-y-2 bg-[#070C18]">
              <button
                type="button"
                onClick={() => {
                  setMobileMenuOpen(false);
                  navigateSection('demo', 'help');
                }}
                className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-200 bg-[#0D1424] border border-slate-700 rounded-md"
              >
                <HelpCircle className="w-3.5 h-3.5 text-cyan-400" aria-hidden="true" />
                <span>How to Use AgentVault</span>
              </button>
              <button
                type="button"
                onClick={() => {
                  setMobileMenuOpen(false);
                  setAuthPortalPage('sign-in');
                  setViewMode('portal');
                }}
                className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-medium text-cyan-300 bg-[#0D1424] border border-cyan-500/40 rounded-md"
              >
                <KeyRound className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Auth Portal</span>
              </button>
              <button
                type="button"
                onClick={() => {
                  setMobileMenuOpen(false);
                  void handleSignOut();
                }}
                className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-medium text-rose-300 bg-[#0D1424] border border-slate-700 rounded-md"
              >
                <LogOut className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Sign Out</span>
              </button>
            </div>
          </aside>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0 overflow-x-hidden">
        {/* Top Bar: Breadcrumb on left + Auth Portal, Sign Out, Launch Demo */}
        <header className="h-16 bg-[#0A101F]/95 border-b border-slate-800/90 px-4 sm:px-8 flex items-center justify-between gap-3 shrink-0">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open navigation menu"
              className="lg:hidden p-1.5 text-slate-300 hover:text-white rounded-md border border-slate-700 bg-[#0D1424]"
            >
              <Menu className="w-4 h-4" />
            </button>
            <div className="flex items-center gap-2 text-xs text-slate-400 truncate">
              <span className="font-semibold text-slate-100 whitespace-nowrap">AgentVault</span>
              <span aria-hidden="true">/</span>
              <span className="text-cyan-400 font-medium truncate">{activeNav.label}</span>
            </div>
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
            <span className="hidden xl:inline text-xs text-slate-400 font-mono whitespace-nowrap">
              {owner ? `${owner.auth_user_id} · ${owner.role} · ${owner.aal ?? 'aal1'}` : 'guest'}
            </span>
            <button
              type="button"
              onClick={() => {
                setAuthPortalPage('sign-in');
                setViewMode('portal');
              }}
              className="hidden sm:inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-cyan-300 bg-[#0D1424] border border-slate-700 rounded-md hover:border-cyan-500/50 transition-colors whitespace-nowrap shrink-0"
            >
              <KeyRound className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Auth Portal</span>
            </button>
            {owner && (
              <button
                type="button"
                onClick={() => void handleSignOut()}
                aria-label="Sign out of current session"
                className="hidden sm:inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-300 bg-[#0D1424] border border-slate-700 rounded-md hover:border-rose-500/50 hover:text-rose-200 transition-colors whitespace-nowrap shrink-0"
              >
                <LogOut className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Sign Out</span>
              </button>
            )}
            <button
              type="button"
              onClick={() => navigateSection('demo', 'hands-on')}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-white bg-blue-600 rounded-md hover:bg-blue-500 transition-colors whitespace-nowrap shrink-0 ops-focus-glow"
            >
              <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Launch Demo</span>
            </button>
          </div>
        </header>

        <main className="flex-1 px-4 pt-4 pb-24 sm:px-8 sm:pt-8 sm:pb-24 max-w-[1360px] w-full mx-auto">
          {error && (
            <div className="mb-6 px-4 py-3 bg-rose-950/60 border border-rose-500/40 rounded-md text-xs text-rose-200 flex items-center justify-between">
              <span>{error}</span>
              <button
                type="button"
                onClick={() => void loadAllState()}
                className="font-medium underline ml-4 text-rose-100"
              >
                Retry
              </button>
            </div>
          )}

          {loading && !overview ? (
            <div className="space-y-4">
              <div className="h-24 ops-surface rounded-lg animate-pulse" />
              <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
                <div className="h-24 ops-surface rounded-lg animate-pulse" />
                <div className="h-24 ops-surface rounded-lg animate-pulse" />
                <div className="h-24 ops-surface rounded-lg animate-pulse" />
                <div className="h-24 ops-surface rounded-lg animate-pulse" />
              </div>
            </div>
          ) : (
            <>
              {section === 'dashboard' && (
                <DashboardView
                  overview={overview}
                  agents={agents}
                  recentAudit={auditEvents}
                  loading={loading}
                  onRefresh={loadAllState}
                  onNavigate={(tab) => navigateSection(tab)}
                  onTakeTour={startGuidedTour}
                />
              )}
              {section === 'demo' && (
                <DemoCenterView
                  activeSubTab={demoSubTab}
                  onChangeSubTab={setDemoSubTab}
                  onStartGuidedTour={startGuidedTour}
                  onRefreshWorkspace={loadAllState}
                  externalPrompt={prefilledPrompt}
                  onSelectPromptForMonitor={(prompt, targetAgentId) => {
                    setPrefilledPrompt({ prompt, targetAgentId, nonce: Date.now() });
                    navigateSection('monitor');
                  }}
                />
              )}
              {section === 'lab' && (
                <SecurityLabView
                  onRefresh={loadAllState}
                  onTryScenarioDemo={() => navigateSection('demo', 'hands-on')}
                />
              )}
              {section === 'agents' && <AgentsView agents={agents} onRefresh={loadAllState} />}
              {section === 'policies' && (
                <PoliciesView agents={agents} policies={policies} onRefresh={loadAllState} />
              )}
              {section === 'delegation' && (
                <DelegationView
                  agents={agents}
                  delegations={delegations}
                  onRefresh={loadAllState}
                />
              )}
              {section === 'transactions' && (
                <TransactionsView
                  agents={agents}
                  approvals={approvals}
                  ledger={ledger}
                  carts={carts}
                  catalogue={catalogue}
                  onRefresh={loadAllState}
                />
              )}
              {section === 'monitor' && (
                <MonitorView
                  agents={agents}
                  tools={tools}
                  alerts={alerts}
                  tasks={tasks}
                  carts={carts}
                  onRefresh={loadAllState}
                  prefilledPrompt={prefilledPrompt}
                />
              )}
              {section === 'audit' && (
                <AuditView
                  events={auditEvents}
                  integrity={auditIntegrity}
                  onFilter={handleAuditFilter}
                />
              )}
              {section === 'settings' && (
                <SettingsView
                  owner={owner}
                  overview={overview}
                  onOwnerChanged={async (nextOwner) => {
                    setOwner(nextOwner);
                    await loadAllState();
                  }}
                  onResetComplete={loadAllState}
                  onOpenAuthPortal={() => {
                    setAuthPortalPage('sign-in');
                    setViewMode('portal');
                  }}
                  onSignOut={handleSignOut}
                />
              )}
            </>
          )}
        </main>
      </div>

      <OnboardingModal
        open={onboardingOpen && !tourOpen}
        onDismiss={dismissOnboarding}
        onStartTour={startGuidedTour}
        onLaunchDemo={() => {
          dismissOnboarding();
          navigateSection('demo', 'hands-on');
        }}
        onWatchOverview={() => {
          dismissOnboarding();
          navigateSection('demo', 'video');
        }}
        onOpenDashboard={() => {
          dismissOnboarding();
          navigateSection('dashboard');
        }}
      />

      <GuidedTourOverlay
        open={tourOpen}
        steps={GUIDED_TOUR_STEPS}
        currentStepIndex={tourStepIndex}
        onStepChange={setTourStepIndex}
        onClose={() => setTourOpen(false)}
        onNavigate={navigateSection}
      />

      {owner && (
        <MfaStepUpModal
          open={mfaStepUpOpen}
          ownerEmail={owner.email}
          onClose={() => setMfaStepUpOpen(false)}
          onVerified={(verifiedOwner, token) => {
            setOwnerToken(token);
            setOwner(verifiedOwner);
            setMfaStepUpOpen(false);
            void loadAllState();
          }}
        />
      )}
        </div>
      )}

      <GlobalSentinelAssistant
        viewMode={viewMode}
        owner={owner}
        currentSection={section}
        agents={agents}
        onNavigateSection={navigateSection}
        onStartGuidedTour={startGuidedTour}
        onWorkspaceMutated={loadAllState}
        onNavigateAuthPage={(page) => {
          setAuthPortalPage(page);
          setViewMode('portal');
        }}
        onLaunchDemo={handleLaunchDemo}
      />
    </>
  );
}
