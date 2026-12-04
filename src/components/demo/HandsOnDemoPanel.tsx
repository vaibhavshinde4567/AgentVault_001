import { useCallback, useEffect, useState, type FormEvent } from 'react';
import { FlaskConical, History, Play, RotateCcw, Sparkles, Terminal } from 'lucide-react';
import { api } from '../../api/client';
import { EXAMPLE_INVESTIGATION_PROMPTS } from '../../data/demoCenterData';
import type {
  DemoScenarioId,
  DemoScenarioSpec,
  SentinelInvestigationReport,
  SentinelSpecialistResult,
  SentinelTimelineStep,
  SentinelToolExecution,
  SentinelWorkflowState,
} from '../../types/agentvault';
import { SentinelReportPanel } from '../sentinel/SentinelReportPanel';
import { StatusLabel } from '../StatusBadge';

interface HandsOnDemoPanelProps {
  onRefreshWorkspace: () => Promise<void>;
  externalPrompt?: { prompt: string; targetAgentId: string; nonce: number } | null;
}

function triggerTextDownload(filename: string, content: string, mimeType: string) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export function HandsOnDemoPanel({ onRefreshWorkspace, externalPrompt }: HandsOnDemoPanelProps) {
  const [scenarios, setScenarios] = useState<DemoScenarioSpec[]>([]);
  const [history, setHistory] = useState<SentinelInvestigationReport[]>([]);
  const [loadingCatalog, setLoadingCatalog] = useState(true);

  const [promptInput, setPromptInput] = useState(
    'Investigate whether this agent has excessive permissions.'
  );
  const [targetAgentId, setTargetAgentId] = useState('agt_shopping_parent');

  const [runningKey, setRunningKey] = useState<string | null>(null);
  const [resetting, setResetting] = useState(false);
  const [cancelling, setCancelling] = useState(false);
  const [replaying, setReplaying] = useState(false);
  const [statusNotice, setStatusNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  // Live streaming state + final report
  const [liveInvestigationId, setLiveInvestigationId] = useState<string | null>(null);
  const [liveTitle, setLiveTitle] = useState<string | null>(null);
  const [liveWorkflowState, setLiveWorkflowState] = useState<SentinelWorkflowState | null>(null);
  const [liveReasoningMode, setLiveReasoningMode] = useState<string | null>(null);
  const [liveGeminiStatus, setLiveGeminiStatus] = useState<string | null>(null);
  const [liveInitialPlan, setLiveInitialPlan] = useState<string[]>([]);
  const [liveRevisedPlan, setLiveRevisedPlan] = useState<string[] | null>(null);
  const [liveReplanReason, setLiveReplanReason] = useState<string | null>(null);
  const [liveTimeline, setLiveTimeline] = useState<SentinelTimelineStep[]>([]);
  const [liveExecutions, setLiveExecutions] = useState<SentinelToolExecution[]>([]);
  const [liveSpecialists, setLiveSpecialists] = useState<SentinelSpecialistResult[]>([]);
  const [activeReport, setActiveReport] = useState<SentinelInvestigationReport | null>(null);

  const loadCatalogAndHistory = useCallback(async () => {
    try {
      const [scRes, histRes] = await Promise.all([
        api.listDemoScenarios(),
        api.listDemoInvestigations(),
      ]);
      setScenarios(scRes.scenarios);
      setHistory(histRes.investigations);
      if (histRes.investigations.length > 0 && !activeReport) {
        setActiveReport(histRes.investigations[0]);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to load Launch Demo scenarios.');
    } finally {
      setLoadingCatalog(false);
    }
  }, [activeReport]);

  useEffect(() => {
    void loadCatalogAndHistory();
  }, [loadCatalogAndHistory]);

  const executeInvestigation = useCallback(
    async (opts: { scenarioId?: DemoScenarioId; prompt?: string; agentId?: string; runLabel: string }) => {
      setRunningKey(opts.runLabel);
      setError(null);
      setStatusNotice(null);
      setActiveReport(null);
      setLiveInvestigationId(null);
      setLiveTitle(opts.scenarioId ? 'Initializing Sentinel Investigation...' : 'Running Sentinel Prompt Investigation...');
      setLiveWorkflowState('Queued');
      setLiveReasoningMode(null);
      setLiveGeminiStatus(null);
      setLiveInitialPlan([]);
      setLiveRevisedPlan(null);
      setLiveReplanReason(null);
      setLiveTimeline([]);
      setLiveExecutions([]);
      setLiveSpecialists([]);

      let completedReport: SentinelInvestigationReport | null = null;
      try {
        await api.runDemoSentinelStream(
          {
            scenario_id: opts.scenarioId,
            prompt: opts.prompt,
            target_agent_id: opts.agentId,
          },
          (evt) => {
            if (evt.type === 'status') {
              setLiveInvestigationId(evt.investigation_id);
              setLiveWorkflowState(evt.workflow_state);
            } else if (evt.type === 'started') {
              setLiveInvestigationId(evt.investigation_id);
              setLiveTitle(evt.scenario_title);
              setLiveInitialPlan(evt.initial_plan);
              setLiveWorkflowState('Investigating');
              if (evt.reasoning_mode) setLiveReasoningMode(evt.reasoning_mode);
              if (evt.gemini_status) setLiveGeminiStatus(evt.gemini_status);
            } else if (evt.type === 'step') {
              setLiveTimeline((prev) => [...prev, evt.step]);
              if (evt.execution) {
                setLiveExecutions((prev) => [...prev, evt.execution!]);
              }
            } else if (evt.type === 'replanned') {
              setLiveWorkflowState('Replanning');
              setLiveRevisedPlan(evt.revised_plan);
              setLiveReplanReason(evt.reason);
            } else if (evt.type === 'specialist') {
              setLiveSpecialists((prev) => [...prev, evt.specialist]);
            } else if (evt.type === 'cancelled' || evt.type === 'completed') {
              completedReport = evt.report;
              setActiveReport(evt.report);
              setLiveWorkflowState(evt.report.workflow_state ?? 'Completed');
            } else if (evt.type === 'error') {
              setError(evt.message);
            }
          }
        );

        if (!completedReport) {
          const fallback = await api.runDemoSentinelScenario({
            scenario_id: opts.scenarioId,
            prompt: opts.prompt,
            target_agent_id: opts.agentId,
          });
          completedReport = fallback.report;
          setActiveReport(fallback.report);
        }

        const histRes = await api.listDemoInvestigations();
        setHistory(histRes.investigations);
        await onRefreshWorkspace();
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Investigation execution failed.');
      } finally {
        setRunningKey(null);
      }
    },
    [onRefreshWorkspace]
  );

  useEffect(() => {
    if (externalPrompt) {
      setPromptInput(externalPrompt.prompt);
      setTargetAgentId(externalPrompt.targetAgentId);
      setStatusNotice(`Loaded example prompt for ${externalPrompt.targetAgentId}. Click "Investigate" or inspect results below.`);
    }
  }, [externalPrompt]);

  const handleResetDemo = async () => {
    setResetting(true);
    setError(null);
    try {
      const res = await api.resetDemo();
      setActiveReport(null);
      setLiveInvestigationId(null);
      setLiveTitle(null);
      setLiveWorkflowState(null);
      setLiveReasoningMode(null);
      setLiveGeminiStatus(null);
      setLiveInitialPlan([]);
      setLiveRevisedPlan(null);
      setLiveReplanReason(null);
      setLiveTimeline([]);
      setLiveExecutions([]);
      setLiveSpecialists([]);
      setStatusNotice(res.message);
      const histRes = await api.listDemoInvestigations();
      setHistory(histRes.investigations);
      await onRefreshWorkspace();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to reset synthetic Launch Demo state.');
    } finally {
      setResetting(false);
    }
  };

  const handleCancelDemoRun = async (investigationId: string) => {
    setCancelling(true);
    try {
      const res = await api.cancelDemoSentinelInvestigation(investigationId);
      setStatusNotice(`Cancellation status for ${investigationId}: ${res.workflow_state}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to cancel demo investigation.');
    } finally {
      setCancelling(false);
    }
  };

  const handleReplayDemoRun = async (investigationId: string) => {
    setReplaying(true);
    setError(null);
    try {
      const res = await api.replayDemoSentinelInvestigation(investigationId);
      setActiveReport(res.report);
      setStatusNotice(`Replayed ${investigationId} as ${res.report.investigation_id}.`);
      const histRes = await api.listDemoInvestigations();
      setHistory(histRes.investigations);
      await onRefreshWorkspace();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to replay demo investigation.');
    } finally {
      setReplaying(false);
    }
  };

  const handleExportDemoMarkdown = async (report: SentinelInvestigationReport) => {
    try {
      const md = await api.exportDemoSentinelInvestigation(report.investigation_id, 'markdown');
      triggerTextDownload(`${report.investigation_id}.md`, String(md), 'text/markdown;charset=utf-8');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to export Markdown report.');
    }
  };

  const handleExportDemoJson = (report: SentinelInvestigationReport) => {
    triggerTextDownload(
      `${report.investigation_id}.json`,
      JSON.stringify(report, null, 2),
      'application/json;charset=utf-8'
    );
  };

  const handleCustomPromptSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!promptInput.trim()) return;
    await executeInvestigation({
      prompt: promptInput.trim(),
      agentId: targetAgentId,
      runLabel: 'CUSTOM_PROMPT',
    });
  };

  return (
    <div className="space-y-8">
      {/* Mandatory LAUNCH DEMO — SYNTHETIC DATA Header + Reset Demo */}
      <div className="ops-surface rounded-lg p-5 sm:p-6 border border-cyan-500/35 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-2">
          <div className="flex flex-wrap items-center gap-2.5">
            <span className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded bg-amber-950/70 border border-amber-500/50 text-[11px] font-mono font-semibold text-amber-200 tracking-wide">
              <FlaskConical className="w-3.5 h-3.5 text-amber-300" aria-hidden="true" />
              <span>LAUNCH DEMO — SYNTHETIC DATA</span>
            </span>
            <span className="text-xs font-mono text-cyan-400">
              Live Sentinel 2.0 + Deterministic Gateway
            </span>
          </div>
          <h2 className="text-lg sm:text-xl font-semibold text-slate-100">
            Hands-On Interactive Security Demo (10 Real-Backend Scenarios)
          </h2>
          <p className="text-xs sm:text-sm text-slate-400 max-w-3xl">
            Every scenario runs against isolated synthetic demo agents and carts using the real AgentVault Security Gateway, Delegation Firewall, Spend Ledger, and SHA-256 Audit Ledger. Real user accounts are never altered.
          </p>
        </div>

        <button
          type="button"
          disabled={resetting || runningKey !== null}
          onClick={() => void handleResetDemo()}
          className="inline-flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-semibold text-slate-100 bg-[#0D1424] border border-slate-600 rounded-md hover:border-cyan-400 hover:bg-slate-800/80 transition-colors whitespace-nowrap shrink-0 disabled:opacity-50"
        >
          <RotateCcw className={`w-3.5 h-3.5 ${resetting ? 'animate-spin' : ''}`} aria-hidden="true" />
          <span>{resetting ? 'Resetting Demo...' : 'Reset Demo'}</span>
        </button>
      </div>

      {error && (
        <div role="alert" className="px-4 py-3 rounded-md bg-rose-950/60 border border-rose-500/40 text-xs text-rose-200">
          {error}
        </div>
      )}

      {statusNotice && (
        <div className="px-4 py-3 rounded-md bg-cyan-950/45 border border-cyan-500/35 text-xs text-cyan-200">
          {statusNotice}
        </div>
      )}

      {/* Custom Sentinel Investigation Prompt Bar + 8 Example Investigation Prompts */}
      <section className="ops-surface rounded-lg p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Terminal className="w-4 h-4 text-cyan-400" aria-hidden="true" />
            <h3 className="text-base font-semibold text-slate-100">
              Ask Sentinel to Investigate a Security Question
            </h3>
          </div>
          <span className="text-xs font-mono text-slate-400">
            Sentinel proposes &amp; investigates · Gateway enforces
          </span>
        </div>

        <form onSubmit={handleCustomPromptSubmit} className="grid grid-cols-1 lg:grid-cols-12 gap-3 items-end">
          <div className="lg:col-span-3">
            <label htmlFor="demo-sentinel-agent" className="block text-xs font-medium text-slate-300 mb-1">
              Target Synthetic Agent
            </label>
            <select
              id="demo-sentinel-agent"
              value={targetAgentId}
              onChange={(e) => setTargetAgentId(e.target.value)}
              className="w-full px-3 py-2 text-xs font-mono border border-slate-700 rounded-md bg-[#070B14] text-slate-100"
            >
              <option value="agt_shopping_parent">ShoppingOrchestrator (agt_shopping_parent)</option>
              <option value="agt_product_research">ProductResearch (agt_product_research)</option>
              <option value="agt_price_compare">PriceCompare (agt_price_compare)</option>
              <option value="agt_demo_cred_probe">CredProbe (agt_demo_cred_probe)</option>
            </select>
          </div>
          <div className="lg:col-span-7">
            <label htmlFor="demo-sentinel-prompt" className="block text-xs font-medium text-slate-300 mb-1">
              Investigation Prompt
            </label>
            <input
              id="demo-sentinel-prompt"
              type="text"
              value={promptInput}
              onChange={(e) => setPromptInput(e.target.value)}
              placeholder="Ask Sentinel to inspect permissions, spending limits, prompt injections, or alerts..."
              className="w-full px-3 py-2 text-xs border border-slate-700 rounded-md bg-[#070B14] text-slate-100"
            />
          </div>
          <div className="lg:col-span-2">
            <button
              type="submit"
              disabled={runningKey !== null || !promptInput.trim()}
              className="w-full inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-blue-600 rounded-md hover:bg-blue-500 disabled:opacity-50 whitespace-nowrap"
            >
              <Play className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{runningKey === 'CUSTOM_PROMPT' ? 'Investigating...' : 'Investigate'}</span>
            </button>
          </div>
        </form>

        <div className="space-y-2 pt-2 border-t border-slate-800/80">
          <div className="flex items-center gap-1.5 text-xs text-slate-400">
            <Sparkles className="w-3.5 h-3.5 text-cyan-400" aria-hidden="true" />
            <span>Example Investigation Prompts (click to run immediately):</span>
          </div>
          <div className="flex flex-wrap gap-2">
            {EXAMPLE_INVESTIGATION_PROMPTS.map((ex) => (
              <button
                key={ex.id}
                type="button"
                disabled={runningKey !== null}
                onClick={() => {
                  setPromptInput(ex.prompt);
                  setTargetAgentId(ex.targetAgentId);
                  void executeInvestigation({
                    prompt: ex.prompt,
                    agentId: ex.targetAgentId,
                    runLabel: 'CUSTOM_PROMPT',
                  });
                }}
                className="px-2.5 py-1.5 text-[11px] text-left text-slate-200 bg-[#070B14] border border-slate-700/90 rounded-md hover:border-cyan-500/60 hover:text-cyan-200 transition-colors disabled:opacity-50"
              >
                {ex.prompt}
              </button>
            ))}
          </div>
        </div>
      </section>

      {/* 10 Launch Demo Scenarios Grid */}
      <section className="space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <h3 className="text-base font-semibold text-slate-100">
            10 Interactive Security Scenarios ({scenarios.length})
          </h3>
          <span className="text-xs text-slate-400">
            Click &ldquo;Start Investigation&rdquo; on any scenario to stream live backend verification
          </span>
        </div>

        {loadingCatalog ? (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="h-36 ops-surface rounded-lg animate-pulse" />
            <div className="h-36 ops-surface rounded-lg animate-pulse" />
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {scenarios.map((sc) => {
              const isRunning = runningKey === sc.id;
              return (
                <article
                  key={sc.id}
                  className="ops-surface rounded-lg p-5 flex flex-col justify-between gap-4 hover:border-cyan-500/40 transition-colors"
                >
                  <div className="space-y-2.5">
                    <div className="flex items-center justify-between gap-2 text-xs">
                      <span className="font-mono text-cyan-400 font-semibold tabular-nums">
                        Scenario {sc.number.toString().padStart(2, '0')} · {sc.category}
                      </span>
                      <StatusLabel value={sc.expected_decision} />
                    </div>
                    <h4 className="text-sm font-semibold text-slate-100">{sc.title}</h4>
                    <p className="text-xs text-slate-300 leading-relaxed">{sc.short_explanation}</p>
                    <div className="text-[11px] text-slate-400 space-y-1 pt-1 border-t border-slate-800/70">
                      <div>
                        <span className="text-slate-300 font-medium">Security objective:</span> {sc.security_objective}
                      </div>
                      <div>
                        <span className="text-slate-300 font-medium">Expected behaviour:</span> {sc.expected_behaviour}
                      </div>
                    </div>
                  </div>

                  <div className="flex items-center justify-between gap-3 pt-2 border-t border-slate-800/80">
                    <span className="font-mono text-[11px] text-slate-400 truncate">
                      Target: {sc.target_agent_id}
                    </span>
                    <button
                      type="button"
                      disabled={runningKey !== null}
                      onClick={() =>
                        void executeInvestigation({
                          scenarioId: sc.id,
                          agentId: sc.target_agent_id,
                          runLabel: sc.id,
                        })
                      }
                      className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium text-white bg-blue-600 rounded-md hover:bg-blue-500 whitespace-nowrap disabled:opacity-50"
                    >
                      <Play className="w-3 h-3" aria-hidden="true" />
                      <span>{isRunning ? 'Running...' : 'Start Investigation'}</span>
                    </button>
                  </div>
                </article>
              );
            })}
          </div>
        )}
      </section>

      {/* Live Investigation Timeline + Specialists + Risk Breakdown + Report */}
      <div data-tour-id="demo-hands-on-results" className="space-y-6">
        <SentinelReportPanel
          report={activeReport}
          liveState={{
            investigationId: liveInvestigationId,
            title: liveTitle,
            workflowState: liveWorkflowState,
            reasoningMode: liveReasoningMode,
            geminiStatus: liveGeminiStatus,
            initialPlan: liveInitialPlan,
            revisedPlan: liveRevisedPlan,
            replanReason: liveReplanReason,
            timeline: liveTimeline,
            executions: liveExecutions,
            specialists: liveSpecialists,
          }}
          isRunning={runningKey !== null}
          cancelling={cancelling}
          replaying={replaying}
          onCancel={(id) => void handleCancelDemoRun(id)}
          onReplay={(id) => void handleReplayDemoRun(id)}
          onExportMarkdown={(rep) => void handleExportDemoMarkdown(rep)}
          onExportJson={handleExportDemoJson}
          emptyPromptHint="Select any of the 10 scenarios above or click an Example Investigation Prompt to watch Sentinel 2.0 investigate in real time."
        />
      </div>

      {/* Synthetic Demo Investigation History */}
      {history.length > 0 && (
        <section className="ops-surface rounded-lg overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-800 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <History className="w-4 h-4 text-cyan-400" aria-hidden="true" />
              <h3 className="text-sm font-semibold text-slate-100">
                Recent Launch Demo Investigations ({history.length})
              </h3>
            </div>
            <span className="text-xs text-slate-400">Click any run to inspect its full report</span>
          </div>
          <div className="divide-y divide-slate-800/80 max-h-64 overflow-y-auto">
            {history.slice(0, 8).map((item) => (
              <button
                key={item.investigation_id}
                type="button"
                onClick={() => setActiveReport(item)}
                className={`w-full text-left px-6 py-3 flex items-center justify-between gap-4 hover:bg-slate-800/35 transition-colors ${
                  activeReport?.investigation_id === item.investigation_id ? 'bg-blue-600/10' : ''
                }`}
              >
                <div className="min-w-0 space-y-0.5">
                  <div className="text-xs font-medium text-slate-100 truncate">{item.scenario_title}</div>
                  <div className="font-mono text-[11px] text-slate-400 truncate">
                    {item.investigation_id} · {item.target_agent_id} · {item.reason_code}
                  </div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <StatusLabel value={item.risk_level} />
                  <span className="font-mono text-[11px] text-slate-400 tabular-nums">
                    {item.execution_duration_ms} ms
                  </span>
                </div>
              </button>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}
