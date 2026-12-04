import { useEffect, useRef, useState, type FormEvent } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Compass,
  Copy,
  Download,
  FileText,
  Lock,
  MessageSquare,
  RotateCcw,
  Send,
  ShieldAlert,
  ShieldCheck,
  X,
} from 'lucide-react';
import { api } from '../../api/client';
import type {
  AgentItem,
  AssistantInvestigationSummary,
  AssistantNavigationDirective,
  AssistantPdfReportLink,
  AssistantPendingConfirmation,
  AuthPageId,
  DemoCenterSubTab,
  NavSection,
  OwnerProfile,
} from '../../types/agentvault';

interface GlobalSentinelAssistantProps {
  viewMode: 'portal' | 'console';
  owner: OwnerProfile | null;
  currentSection: NavSection;
  agents: AgentItem[];
  onNavigateSection: (section: NavSection, subTab?: DemoCenterSubTab) => void;
  onStartGuidedTour: () => void;
  onWorkspaceMutated: () => Promise<void>;
  onNavigateAuthPage: (page: AuthPageId) => void;
  onLaunchDemo: () => Promise<void>;
}

interface ChatMessageItem {
  id: string;
  sender: 'user' | 'assistant';
  text: string;
  timestamp: string;
  navigation?: AssistantNavigationDirective | null;
  pdf_reports?: AssistantPdfReportLink[];
  investigation?: AssistantInvestigationSummary | null;
  pending_confirmation?: AssistantPendingConfirmation | null;
  one_time_secret?: { agent_name: string; key_prefix: string; raw_api_key: string; copied?: boolean } | null;
  metrics_highlights?: Array<{ label: string; value: string; tone?: 'neutral' | 'good' | 'warn' | 'bad' }>;
  auth_action?: {
    type: 'navigate_auth_page' | 'launch_demo';
    auth_page?: 'sign-in' | 'create-account' | 'forgot-password';
    label: string;
  } | null;
  suggested_prompts?: string[];
  audit_event_id?: string | null;
}

const CONSOLE_QUICK_PROMPTS = [
  'Summarize security posture',
  'Download PDF report for ShoppingOrchestrator',
  'Investigate prompt injection attempt',
  'Verify audit hash chain',
];

const PORTAL_QUICK_PROMPTS = [
  'How do I sign in with Email OTP?',
  'What does Sentinel vs Security Gateway do?',
  'Open Create Account',
  'Launch Demo Workspace',
];

export function GlobalSentinelAssistant({
  viewMode,
  owner,
  currentSection,
  agents,
  onNavigateSection,
  onStartGuidedTour,
  onWorkspaceMutated,
  onNavigateAuthPage,
  onLaunchDemo,
}: GlobalSentinelAssistantProps) {
  const isAuthenticatedConsole = viewMode === 'console' && owner !== null;
  const [open, setOpen] = useState(false);
  const [input, setInput] = useState('');
  const [sending, setSending] = useState(false);
  const [downloadingId, setDownloadingId] = useState<string | null>(null);
  const [downloadedId, setDownloadedId] = useState<string | null>(null);
  const [confirmBusyId, setConfirmBusyId] = useState<string | null>(null);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);
  const [messages, setMessages] = useState<ChatMessageItem[]>([]);
  const scrollRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  }, [messages, open, sending]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open]);

  // Reset error banner when auth state flips cleanly
  useEffect(() => {
    setErrorBanner(null);
  }, [isAuthenticatedConsole]);

  const appendMessage = (msg: ChatMessageItem) => {
    setMessages((prev) => [...prev, msg]);
  };

  const handleNavigationDirective = (nav: AssistantNavigationDirective) => {
    if (nav.start_tour) {
      onStartGuidedTour();
      return;
    }
    onNavigateSection(nav.section, nav.sub_tab);
  };

  const submitPrompt = async (rawText: string) => {
    const trimmed = rawText.trim();
    if (!trimmed || sending) return;

    setErrorBanner(null);
    setInput('');
    appendMessage({
      id: `u_${Date.now()}`,
      sender: 'user',
      text: trimmed,
      timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
    });

    setSending(true);
    try {
      if (!isAuthenticatedConsole) {
        const pubRes = await api.assistantPublicHelp(trimmed);
        appendMessage({
          id: `a_${Date.now()}`,
          sender: 'assistant',
          text: pubRes.reply,
          timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
          auth_action: pubRes.auth_action ?? null,
          suggested_prompts: pubRes.suggested_prompts,
        });
        return;
      }

      const res = await api.assistantChat({
        message: trimmed,
        current_section: currentSection,
      });

      appendMessage({
        id: `a_${Date.now()}`,
        sender: 'assistant',
        text: res.reply,
        timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
        navigation: res.navigation ?? null,
        pdf_reports: res.pdf_reports,
        investigation: res.investigation ?? null,
        pending_confirmation: res.pending_confirmation ?? null,
        metrics_highlights: res.metrics_highlights,
        suggested_prompts: res.suggested_prompts,
        audit_event_id: res.audit_event_id ?? null,
      });

      if (res.navigation) {
        handleNavigationDirective(res.navigation);
      }
      if (res.investigation) {
        await onWorkspaceMutated();
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Assistant request failed';
      setErrorBanner(msg);
      appendMessage({
        id: `a_err_${Date.now()}`,
        sender: 'assistant',
        text: msg,
        timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
      });
    } finally {
      setSending(false);
    }
  };

  const handleFormSubmit = (e: FormEvent) => {
    e.preventDefault();
    void submitPrompt(input);
  };

  const handlePdfDownload = async (report: AssistantPdfReportLink) => {
    setErrorBanner(null);
    setDownloadingId(report.agent_id);
    try {
      await api.downloadAgentPdfReport(report.agent_id, report.filename);
      setDownloadedId(report.agent_id);
      window.setTimeout(() => {
        setDownloadedId((cur) => (cur === report.agent_id ? null : cur));
      }, 2500);
      await onWorkspaceMutated();
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : 'PDF download failed');
    } finally {
      setDownloadingId(null);
    }
  };

  const handleConfirmationDecision = async (
    messageId: string,
    confirmationId: string,
    decision: 'CONFIRM' | 'CANCEL'
  ) => {
    setErrorBanner(null);
    setConfirmBusyId(confirmationId);
    try {
      const res = await api.assistantConfirm({ confirmation_id: confirmationId, decision });
      setMessages((prev) =>
        prev.map((m) =>
          m.id === messageId && m.pending_confirmation
            ? {
                ...m,
                pending_confirmation: {
                  ...m.pending_confirmation,
                  status: res.confirmation_status as AssistantPendingConfirmation['status'],
                },
              }
            : m
        )
      );
      appendMessage({
        id: `a_conf_${Date.now()}`,
        sender: 'assistant',
        text: res.reply,
        timestamp: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
        one_time_secret: res.one_time_secret ?? null,
        audit_event_id: res.audit_event_id ?? null,
      });
      if (decision === 'CONFIRM') {
        await onWorkspaceMutated();
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Action confirmation failed';
      setErrorBanner(msg);
    } finally {
      setConfirmBusyId(null);
    }
  };

  const riskBadgeClass = (level: string) => {
    if (level === 'CRITICAL' || level === 'HIGH') return 'text-rose-300 border-rose-500/40 bg-rose-950/50';
    if (level === 'MEDIUM') return 'text-amber-300 border-amber-500/40 bg-amber-950/50';
    return 'text-emerald-300 border-emerald-500/40 bg-emerald-950/50';
  };

  return (
    <div className="fixed bottom-4 right-4 z-40 flex flex-col items-end">
      {open && (
        <section
          role="dialog"
          aria-label="Global Sentinel Assistant"
          className="mb-3 w-[calc(100vw-2rem)] sm:w-[420px] h-[min(590px,calc(100vh-5.5rem))] bg-[#0A101F] border border-slate-700/90 rounded-lg shadow-2xl flex flex-col overflow-hidden ops-focus-glow"
        >
          {/* Header */}
          <div className="px-4 py-3 bg-[#070C18] border-b border-slate-800 flex items-center justify-between gap-2 shrink-0">
            <div className="flex items-center gap-2.5 min-w-0">
              <div className="w-7 h-7 rounded-md bg-blue-600/20 border border-cyan-400/40 text-cyan-300 flex items-center justify-center shrink-0">
                <ShieldCheck className="w-4 h-4" aria-hidden="true" />
              </div>
              <div className="min-w-0">
                <div className="text-xs font-semibold text-slate-100 truncate">
                  Global Sentinel Assistant
                </div>
                <div className="text-[11px] font-mono text-slate-400 truncate">
                  {isAuthenticatedConsole
                    ? `${owner.role} · ${agents.length} agents · audited`
                    : 'Sign-In Help & Navigation'}
                </div>
              </div>
            </div>

            <div className="flex items-center gap-1 shrink-0">
              {messages.length > 0 && (
                <button
                  type="button"
                  onClick={() => {
                    setMessages([]);
                    setErrorBanner(null);
                  }}
                  aria-label="Clear assistant conversation"
                  title="New conversation"
                  className="p-1.5 rounded text-slate-400 hover:text-slate-100 hover:bg-slate-800/70 transition-colors"
                >
                  <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
                </button>
              )}
              <button
                type="button"
                onClick={() => setOpen(false)}
                aria-label="Close Global Sentinel Assistant"
                className="p-1.5 rounded text-slate-400 hover:text-slate-100 hover:bg-slate-800/70 transition-colors"
              >
                <X className="w-4 h-4" aria-hidden="true" />
              </button>
            </div>
          </div>

          {/* Error Banner */}
          {errorBanner && (
            <div
              role="alert"
              className="px-3 py-2 bg-rose-950/70 border-b border-rose-500/40 text-[11px] text-rose-200 flex items-center gap-2 shrink-0"
            >
              <AlertTriangle className="w-3.5 h-3.5 shrink-0 text-rose-400" aria-hidden="true" />
              <span className="flex-1">{errorBanner}</span>
            </div>
          )}

          {/* Conversation Scroll Area */}
          <div ref={scrollRef} className="flex-1 overflow-y-auto p-3.5 space-y-3 bg-[#060A13]">
            {messages.length === 0 ? (
              <div className="space-y-3.5">
                <div className="p-3.5 rounded-md bg-[#0A101F] border border-slate-800 space-y-1.5">
                  <div className="text-xs font-semibold text-slate-100">
                    {isAuthenticatedConsole
                      ? 'Autonomous Security Copilot Ready'
                      : 'Welcome to AgentVault Assistant'}
                  </div>
                  <p className="text-xs text-slate-400 leading-relaxed">
                    {isAuthenticatedConsole
                      ? 'Ask me to navigate pages, analyze agents, verify audit logs, launch Sentinel investigations, download agent PDF reports, or execute confirmed security controls.'
                      : 'Ask how to sign in with Email OTP, create a workspace, understand Sentinel vs Security Gateway, or launch the live Demo.'}
                  </p>
                </div>

                {isAuthenticatedConsole && agents.length > 0 && (
                  <div className="p-3 rounded-md bg-[#0A101F] border border-slate-800 space-y-2">
                    <div className="text-[11px] font-medium text-slate-300 flex items-center gap-1.5">
                      <FileText className="w-3.5 h-3.5 text-cyan-400" aria-hidden="true" />
                      <span>Quick Agent PDF Reports</span>
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {agents.slice(0, 3).map((ag) => (
                        <button
                          key={ag.id}
                          type="button"
                          disabled={downloadingId === ag.id}
                          onClick={() =>
                            void handlePdfDownload({
                              agent_id: ag.id,
                              agent_name: ag.name,
                              status: ag.status,
                              filename: `agentvault-report-${ag.name.replace(/[^a-zA-Z0-9_-]+/g, '_')}.pdf`,
                              download_url: `/v1/assistant/agents/${ag.id}/report.pdf`,
                            })
                          }
                          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-[11px] font-medium text-cyan-200 bg-[#0D1424] border border-slate-700 rounded hover:border-cyan-500/50 transition-colors disabled:opacity-50 whitespace-nowrap shrink-0"
                        >
                          <Download className="w-3 h-3 shrink-0" aria-hidden="true" />
                          <span>
                            {downloadingId === ag.id
                              ? 'Generating...'
                              : downloadedId === ag.id
                                ? `${ag.name} Saved`
                                : `${ag.name} PDF`}
                          </span>
                        </button>
                      ))}
                    </div>
                  </div>
                )}

                <div className="space-y-1.5">
                  <div className="text-[11px] font-medium text-slate-400 px-0.5">Suggested commands</div>
                  {(isAuthenticatedConsole ? CONSOLE_QUICK_PROMPTS : PORTAL_QUICK_PROMPTS).map((prompt) => (
                    <button
                      key={prompt}
                      type="button"
                      onClick={() => void submitPrompt(prompt)}
                      className="w-full text-left px-3 py-2 text-xs text-slate-200 bg-[#0A101F] border border-slate-800 rounded-md hover:border-cyan-500/50 hover:text-cyan-200 transition-colors flex items-center justify-between gap-2"
                    >
                      <span>{prompt}</span>
                      <ArrowRight className="w-3.5 h-3.5 text-slate-500 shrink-0" aria-hidden="true" />
                    </button>
                  ))}
                </div>
              </div>
            ) : (
              messages.map((msg) => (
                <div
                  key={msg.id}
                  className={`flex flex-col ${msg.sender === 'user' ? 'items-end' : 'items-start'} space-y-2`}
                >
                  <div
                    className={`max-w-[92%] min-w-0 rounded-md px-3 py-2.5 text-xs leading-relaxed ${
                      msg.sender === 'user'
                        ? 'bg-blue-600 text-white'
                        : 'bg-[#0A101F] border border-slate-800 text-slate-200'
                    }`}
                  >
                    <p className="whitespace-pre-wrap break-words [overflow-wrap:anywhere]">{msg.text}</p>

                    {/* Metrics Highlights */}
                    {msg.metrics_highlights && msg.metrics_highlights.length > 0 && (
                      <div className="mt-2.5 grid grid-cols-2 sm:grid-cols-3 gap-1.5 pt-2 border-t border-slate-800">
                        {msg.metrics_highlights.map((m) => (
                          <div key={m.label} className="bg-[#060A13] border border-slate-800 rounded px-2 py-1.5 min-w-0">
                            <div className="text-[10px] text-slate-400 truncate">{m.label}</div>
                            <div
                              className={`text-[11px] font-mono font-semibold tabular-nums truncate ${
                                m.tone === 'bad'
                                  ? 'text-rose-400'
                                  : m.tone === 'warn'
                                    ? 'text-amber-400'
                                    : m.tone === 'good'
                                      ? 'text-emerald-400'
                                      : 'text-slate-100'
                              }`}
                            >
                              {m.value}
                            </div>
                          </div>
                        ))}
                      </div>
                    )}

                    {/* Navigation Action */}
                    {msg.navigation && (
                      <div className="mt-2.5 pt-2 border-t border-slate-800">
                        <button
                          type="button"
                          onClick={() => handleNavigationDirective(msg.navigation!)}
                          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-[11px] font-medium text-cyan-200 bg-[#0D1424] border border-cyan-500/40 rounded hover:bg-blue-600/20"
                        >
                          <Compass className="w-3.5 h-3.5" aria-hidden="true" />
                          <span>Open {msg.navigation.label}</span>
                        </button>
                      </div>
                    )}

                    {/* Auth Portal Action */}
                    {msg.auth_action && (
                      <div className="mt-2.5 pt-2 border-t border-slate-800">
                        <button
                          type="button"
                          onClick={() => {
                            if (msg.auth_action?.type === 'launch_demo') {
                              void onLaunchDemo();
                              return;
                            }
                            if (msg.auth_action?.auth_page) {
                              onNavigateAuthPage(msg.auth_action.auth_page);
                            }
                          }}
                          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-[11px] font-medium text-white bg-blue-600 rounded hover:bg-blue-500"
                        >
                          <Compass className="w-3.5 h-3.5" aria-hidden="true" />
                          <span>{msg.auth_action.label}</span>
                        </button>
                      </div>
                    )}

                    {/* PDF Report Download Cards */}
                    {msg.pdf_reports && msg.pdf_reports.length > 0 && (
                      <div className="mt-2.5 pt-2 border-t border-slate-800 space-y-1.5">
                        {msg.pdf_reports.map((rep) => (
                          <div
                            key={rep.agent_id}
                            className="flex items-center justify-between gap-2 bg-[#060A13] border border-slate-800 rounded px-2.5 py-2"
                          >
                            <div className="min-w-0">
                              <div className="text-[11px] font-semibold text-slate-100 truncate">
                                {rep.agent_name}
                              </div>
                              <div className="text-[10px] font-mono text-slate-400 truncate">
                                {rep.filename} · {rep.status}
                              </div>
                            </div>
                            <button
                              type="button"
                              disabled={downloadingId === rep.agent_id}
                              onClick={() => void handlePdfDownload(rep)}
                              aria-label={`Download PDF report for ${rep.agent_name}`}
                              className="inline-flex items-center gap-1 px-2.5 py-1.5 text-[11px] font-medium text-white bg-blue-600 rounded hover:bg-blue-500 disabled:opacity-50 shrink-0 whitespace-nowrap"
                            >
                              <Download className="w-3 h-3" aria-hidden="true" />
                              <span>
                                {downloadingId === rep.agent_id
                                  ? 'Downloading...'
                                  : downloadedId === rep.agent_id
                                    ? 'Downloaded'
                                    : 'Download PDF'}
                              </span>
                            </button>
                          </div>
                        ))}
                      </div>
                    )}

                    {/* Sentinel Investigation Result Card */}
                    {msg.investigation && (
                      <div className="mt-2.5 pt-2 border-t border-slate-800 space-y-1.5 bg-[#060A13] rounded p-2.5 border">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono text-[10px] text-cyan-400">
                            {msg.investigation.investigation_id}
                          </span>
                          <span
                            className={`text-[10px] font-mono px-1.5 py-0.5 border rounded ${riskBadgeClass(
                              msg.investigation.risk_level
                            )}`}
                          >
                            {msg.investigation.risk_level}
                          </span>
                        </div>
                        <div className="text-[11px] font-semibold text-slate-100">
                          {msg.investigation.scenario_title}
                        </div>
                        <div className="text-[11px] font-mono text-slate-400 tabular-nums">
                          Gateway: {msg.investigation.security_gateway_decision} ({msg.investigation.reason_code}) ·{' '}
                          {msg.investigation.confidence_score}%
                        </div>
                        {msg.investigation.findings.slice(0, 2).map((f, idx) => (
                          <div key={idx} className="text-[11px] text-slate-300">
                            • {f}
                          </div>
                        ))}
                        <button
                          type="button"
                          onClick={() => onNavigateSection('demo', 'hands-on')}
                          className="mt-1 inline-flex items-center gap-1 text-[11px] text-cyan-300 hover:underline"
                        >
                          <span>Inspect full trace in Demo Center</span>
                          <ArrowRight className="w-3 h-3" aria-hidden="true" />
                        </button>
                      </div>
                    )}

                    {/* Action Confirmation Card */}
                    {msg.pending_confirmation && (
                      <div className="mt-2.5 p-2.5 rounded bg-[#060A13] border border-amber-500/40 space-y-2">
                        <div className="flex items-center justify-between gap-2">
                          <span className="inline-flex items-center gap-1 text-[11px] font-semibold text-amber-300">
                            <ShieldAlert className="w-3.5 h-3.5" aria-hidden="true" />
                            <span>{msg.pending_confirmation.action_type}</span>
                          </span>
                          <span
                            className={`text-[10px] font-mono px-1.5 py-0.5 border rounded ${riskBadgeClass(
                              msg.pending_confirmation.risk_level
                            )}`}
                          >
                            {msg.pending_confirmation.risk_level}
                          </span>
                        </div>
                        <p className="text-[11px] text-slate-300 leading-relaxed">
                          {msg.pending_confirmation.summary}
                        </p>
                        {msg.pending_confirmation.requires_mfa_aal2 && (
                          <div className="inline-flex items-center gap-1 text-[10px] font-mono text-cyan-300">
                            <Lock className="w-3 h-3" aria-hidden="true" />
                            <span>Backend RBAC + AAL2 MFA check enforced</span>
                          </div>
                        )}
                        {msg.pending_confirmation.status === 'PENDING' ? (
                          <div className="flex items-center gap-2 pt-1">
                            <button
                              type="button"
                              disabled={confirmBusyId === msg.pending_confirmation.confirmation_id}
                              onClick={() =>
                                void handleConfirmationDecision(
                                  msg.id,
                                  msg.pending_confirmation!.confirmation_id,
                                  'CONFIRM'
                                )
                              }
                              className="flex-1 px-2.5 py-1.5 text-[11px] font-medium text-white bg-blue-600 rounded hover:bg-blue-500 disabled:opacity-50"
                            >
                              {confirmBusyId === msg.pending_confirmation.confirmation_id
                                ? 'Executing...'
                                : 'Confirm & Execute'}
                            </button>
                            <button
                              type="button"
                              disabled={confirmBusyId === msg.pending_confirmation.confirmation_id}
                              onClick={() =>
                                void handleConfirmationDecision(
                                  msg.id,
                                  msg.pending_confirmation!.confirmation_id,
                                  'CANCEL'
                                )
                              }
                              className="px-2.5 py-1.5 text-[11px] font-medium text-slate-300 bg-[#0D1424] border border-slate-700 rounded hover:border-slate-500 disabled:opacity-50"
                            >
                              Cancel
                            </button>
                          </div>
                        ) : (
                          <div className="inline-flex items-center gap-1 text-[11px] font-mono text-slate-400">
                            <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" aria-hidden="true" />
                            <span>Status: {msg.pending_confirmation.status}</span>
                          </div>
                        )}
                      </div>
                    )}

                    {/* One-Time Credential Secret Reveal (only after explicit confirmation) */}
                    {msg.one_time_secret && (
                      <div className="mt-2.5 p-2.5 rounded bg-[#050811] border border-cyan-500/40 space-y-1.5">
                        <div className="text-[11px] font-semibold text-cyan-300">
                          One-Time API Key for {msg.one_time_secret.agent_name}
                        </div>
                        <div className="flex items-center justify-between gap-2 bg-[#090F1E] border border-slate-800 rounded px-2 py-1.5">
                          <code className="text-[10px] font-mono text-emerald-300 break-all">
                            {msg.one_time_secret.raw_api_key}
                          </code>
                          <button
                            type="button"
                            aria-label="Copy one-time API key"
                            onClick={() => {
                              void navigator.clipboard.writeText(msg.one_time_secret!.raw_api_key);
                              setMessages((prev) =>
                                prev.map((item) =>
                                  item.id === msg.id && item.one_time_secret
                                    ? {
                                        ...item,
                                        one_time_secret: { ...item.one_time_secret, copied: true },
                                      }
                                    : item
                                )
                              );
                            }}
                            className="p-1 text-slate-300 hover:text-white shrink-0"
                          >
                            <Copy className="w-3.5 h-3.5" aria-hidden="true" />
                          </button>
                        </div>
                      </div>
                    )}

                    {/* Follow-up Prompts */}
                    {msg.suggested_prompts && msg.suggested_prompts.length > 0 && (
                      <div className="mt-2.5 flex flex-wrap gap-1.5">
                        {msg.suggested_prompts.map((sp) => (
                          <button
                            key={sp}
                            type="button"
                            onClick={() => void submitPrompt(sp)}
                            className="px-2 py-1 text-[10px] text-slate-300 bg-[#060A13] border border-slate-700 rounded hover:border-cyan-500/50 hover:text-cyan-200"
                          >
                            {sp}
                          </button>
                        ))}
                      </div>
                    )}

                    {msg.audit_event_id && (
                      <div className="mt-2 text-[10px] font-mono text-slate-500">
                        audit:{msg.audit_event_id}
                      </div>
                    )}
                  </div>
                </div>
              ))
            )}

            {sending && (
              <div className="flex items-start">
                <div className="px-3 py-2 rounded-md bg-[#0A101F] border border-slate-800 text-xs text-cyan-300 font-mono">
                  Sentinel analyzing...
                </div>
              </div>
            )}
          </div>

          {/* Input Composer */}
          <form
            onSubmit={handleFormSubmit}
            className="p-3 bg-[#070C18] border-t border-slate-800 flex items-center gap-2 shrink-0"
          >
            <label htmlFor="global-sentinel-input" className="sr-only">
              Ask Global Sentinel Assistant
            </label>
            <input
              id="global-sentinel-input"
              type="text"
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder={
                isAuthenticatedConsole
                  ? 'Ask, navigate, investigate, or get PDF report...'
                  : 'Ask about login, OTP, or Launch Demo...'
              }
              className="flex-1 px-3 py-2 text-xs bg-[#060A13] border border-slate-700 rounded-md text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-400"
            />
            <button
              type="submit"
              disabled={sending || !input.trim()}
              aria-label="Send message to Sentinel Assistant"
              className="inline-flex items-center justify-center p-2 bg-blue-600 text-white rounded-md hover:bg-blue-500 disabled:opacity-40 transition-colors shrink-0"
            >
              <Send className="w-4 h-4" aria-hidden="true" />
            </button>
          </form>
        </section>
      )}

      {/* Persistent Floating Launcher Button */}
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        aria-expanded={open}
        aria-label={open ? 'Minimize Sentinel Assistant' : 'Open Global Sentinel Assistant'}
        className="min-h-[40px] inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-blue-600 border border-cyan-400/40 rounded-lg shadow-xl hover:bg-blue-500 transition-colors ops-focus-glow whitespace-nowrap shrink-0 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-cyan-300"
      >
        {open ? (
          <X className="w-4 h-4" aria-hidden="true" />
        ) : (
          <MessageSquare className="w-4 h-4 text-cyan-200" aria-hidden="true" />
        )}
        <span>{open ? 'Close Sentinel' : 'Sentinel Assistant'}</span>
      </button>
    </div>
  );
}
