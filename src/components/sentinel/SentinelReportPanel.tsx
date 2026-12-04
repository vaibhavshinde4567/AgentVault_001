import { useState } from 'react';
import {
  Activity,
  AlertOctagon,
  AlertTriangle,
  Bot,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock,
  Cpu,
  Download,
  GitBranch,
  RotateCw,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import type {
  SentinelInvestigationReport,
  SentinelSpecialistResult,
  SentinelStepStatus,
  SentinelTimelineStep,
  SentinelToolExecution,
  SentinelWorkflowState,
} from '../../types/agentvault';
import { StatusLabel } from '../StatusBadge';

interface SentinelReportPanelProps {
  report: SentinelInvestigationReport | null;
  liveState?: {
    investigationId: string | null;
    title: string | null;
    workflowState: SentinelWorkflowState | null;
    reasoningMode: string | null;
    geminiStatus: string | null;
    initialPlan: string[];
    revisedPlan: string[] | null;
    replanReason: string | null;
    timeline: SentinelTimelineStep[];
    executions: SentinelToolExecution[];
    specialists: SentinelSpecialistResult[];
  };
  isRunning?: boolean;
  replaying?: boolean;
  cancelling?: boolean;
  onCancel?: (investigationId: string) => void;
  onReplay?: (investigationId: string) => void;
  onExportMarkdown?: (report: SentinelInvestigationReport) => void;
  onExportJson?: (report: SentinelInvestigationReport) => void;
  emptyPromptHint?: string;
}

function StepStatusBadge({ status }: { status: SentinelStepStatus }) {
  const styles: Record<SentinelStepStatus, string> = {
    Completed: 'text-emerald-300 bg-emerald-950/60 border-emerald-500/40',
    Running: 'text-cyan-300 bg-cyan-950/60 border-cyan-500/40 animate-pulse',
    Failed: 'text-rose-300 bg-rose-950/60 border-rose-500/40',
    Skipped: 'text-slate-400 bg-slate-900 border-slate-700',
    'Awaiting Approval': 'text-amber-300 bg-amber-950/60 border-amber-500/40',
  };
  return (
    <span className={`inline-flex items-center px-2 py-0.5 text-[11px] font-mono rounded border ${styles[status]}`}>
      {status}
    </span>
  );
}

function WorkflowStateBadge({ state }: { state: SentinelWorkflowState }) {
  const styles: Record<SentinelWorkflowState, string> = {
    Queued: 'text-slate-300 bg-slate-900 border-slate-700',
    Planning: 'text-cyan-300 bg-cyan-950/60 border-cyan-500/40',
    Investigating: 'text-blue-300 bg-blue-950/60 border-blue-500/40 animate-pulse',
    'Awaiting approval': 'text-amber-300 bg-amber-950/60 border-amber-500/40',
    Replanning: 'text-cyan-200 bg-cyan-900/50 border-cyan-400/50 animate-pulse',
    Completed: 'text-emerald-300 bg-emerald-950/60 border-emerald-500/40',
    Failed: 'text-rose-300 bg-rose-950/60 border-rose-500/40',
    Cancelled: 'text-amber-300 bg-amber-950/60 border-amber-500/40',
  };
  return (
    <span className={`inline-flex items-center px-2.5 py-0.5 text-[11px] font-mono rounded border ${styles[state]}`}>
      {state}
    </span>
  );
}

function ReasoningModeBadge({ mode, geminiStatus }: { mode?: string | null; geminiStatus?: string | null }) {
  const isGemini = mode === 'gemini_autonomous' && geminiStatus === 'active';
  return (
    <span
      className={`inline-flex items-center gap-1 px-2 py-0.5 text-[11px] font-mono rounded border ${
        isGemini
          ? 'text-cyan-200 bg-cyan-950/60 border-cyan-500/40'
          : 'text-slate-300 bg-[#070B14] border-slate-700'
      }`}
    >
      <Cpu className="w-3 h-3 text-cyan-400" aria-hidden="true" />
      <span>
        {isGemini
          ? 'Gemini Autonomous (gemini-4-hydrogen)'
          : mode === 'deterministic_autonomous_fallback'
            ? `Deterministic Fallback (Gemini: ${geminiStatus ?? 'error'})`
            : `Deterministic Autonomous (Gemini: ${geminiStatus ?? 'unconfigured'})`}
      </span>
    </span>
  );
}

export function SentinelReportPanel({
  report,
  liveState,
  isRunning = false,
  replaying = false,
  cancelling = false,
  onCancel,
  onReplay,
  onExportMarkdown,
  onExportJson,
  emptyPromptHint,
}: SentinelReportPanelProps) {
  const [expandedSteps, setExpandedSteps] = useState<Record<number, boolean>>({ 1: true, 2: true });

  const displayTitle = report?.scenario_title ?? liveState?.title ?? null;
  const displayId = report?.investigation_id ?? liveState?.investigationId ?? null;
  const displayWorkflowState: SentinelWorkflowState | null =
    report?.workflow_state ??
    liveState?.workflowState ??
    (report?.status === 'AWAITING_APPROVAL'
      ? 'Awaiting approval'
      : report?.status === 'FAILED'
        ? 'Failed'
        : report?.status === 'COMPLETED'
          ? 'Completed'
          : null);
  const displayReasoningMode = report?.reasoning_mode ?? liveState?.reasoningMode ?? null;
  const displayGeminiStatus = report?.gemini_status ?? liveState?.geminiStatus ?? null;
  const displayInitialPlan = report?.initial_plan ?? liveState?.initialPlan ?? [];
  const displayRevisedPlan = report?.revised_plan ?? liveState?.revisedPlan ?? null;
  const displayReplanReason = report?.replanning_reason ?? liveState?.replanReason ?? null;
  const displayTimeline = report?.timeline ?? liveState?.timeline ?? [];
  const displayExecutions = report?.tools_executed ?? liveState?.executions ?? [];
  const displaySpecialists = report?.specialist_findings ?? liveState?.specialists ?? [];

  const toggleExpandStep = (stepNumber: number) => {
    setExpandedSteps((prev) => ({ ...prev, [stepNumber]: !prev[stepNumber] }));
  };

  if (!displayTitle) {
    return (
      <div className="ops-surface rounded-lg p-8 text-center space-y-2">
        <p className="text-sm font-medium text-slate-200">
          {emptyPromptHint ?? 'Submit an investigation objective or select an example prompt to run Sentinel 2.0.'}
        </p>
        <p className="text-xs text-slate-400">
          Live workflow states, dynamic plan revisions, redacted tool evidence, specialist findings, multi-dimensional risk scores, and SHA-256 audit references appear here.
        </p>
      </div>
    );
  }

  return (
    <section
      data-testid="sentinel-report-panel"
      className="ops-surface rounded-lg overflow-hidden border border-cyan-500/35"
    >
      {/* Header */}
      <div className="px-5 sm:px-6 py-4 border-b border-slate-800 bg-[#080E1B] flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="space-y-1 min-w-0">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-cyan-400">
            <Activity className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
            <span>{report ? `Investigation Report · ${report.investigation_id}` : `Live Streaming · ${displayId ?? 'initializing'}`}</span>
            {displayWorkflowState && <WorkflowStateBadge state={displayWorkflowState} />}
            {(displayReasoningMode || displayGeminiStatus) && (
              <ReasoningModeBadge mode={displayReasoningMode} geminiStatus={displayGeminiStatus} />
            )}
          </div>
          <h3 className="text-base sm:text-lg font-semibold text-slate-100 truncate">{displayTitle}</h3>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {isRunning && displayId && onCancel && (
            <button
              type="button"
              disabled={cancelling}
              onClick={() => onCancel(displayId)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-rose-200 bg-rose-950/70 border border-rose-500/50 rounded-md hover:bg-rose-900/70 disabled:opacity-50"
            >
              <XCircle className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{cancelling ? 'Cancelling...' : 'Cancel Run'}</span>
            </button>
          )}

          {report && (
            <>
              <StatusLabel value={report.risk_level} />
              <StatusLabel value={report.security_gateway_decision.split(' ')[0]} />
              <span className="font-mono text-xs text-slate-400 tabular-nums">
                {report.execution_duration_ms} ms
              </span>
              {onReplay && (
                <button
                  type="button"
                  disabled={replaying || isRunning}
                  onClick={() => onReplay(report.investigation_id)}
                  className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-slate-200 bg-[#0D1424] border border-slate-700 rounded-md hover:border-cyan-500/50 disabled:opacity-50"
                >
                  <RotateCw className={`w-3.5 h-3.5 ${replaying ? 'animate-spin' : ''}`} aria-hidden="true" />
                  <span>{replaying ? 'Replaying...' : 'Replay'}</span>
                </button>
              )}
              {onExportMarkdown && (
                <button
                  type="button"
                  onClick={() => onExportMarkdown(report)}
                  className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-cyan-200 bg-[#0D1424] border border-slate-700 rounded-md hover:border-cyan-500/50"
                >
                  <Download className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Export MD</span>
                </button>
              )}
              {onExportJson && (
                <button
                  type="button"
                  onClick={() => onExportJson(report)}
                  className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-slate-200 bg-[#0D1424] border border-slate-700 rounded-md hover:border-slate-500"
                >
                  <Download className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>JSON</span>
                </button>
              )}
            </>
          )}
        </div>
      </div>

      <div className="p-5 sm:p-6 space-y-6">
        {/* Plan & Dynamic Plan Revision */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div className="p-4 rounded-lg bg-[#070B14] border border-slate-800 space-y-2">
            <div className="text-xs font-mono text-cyan-300 font-semibold">
              Sentinel Initial Investigation Plan
            </div>
            <ol className="space-y-1.5 text-xs text-slate-300">
              {displayInitialPlan.map((item) => (
                <li key={item} className="leading-relaxed">
                  {item}
                </li>
              ))}
            </ol>
          </div>

          {displayRevisedPlan && (
            <div className="p-4 rounded-lg bg-cyan-950/25 border border-cyan-500/40 space-y-2">
              <div className="flex items-center gap-2 text-xs font-mono text-cyan-300 font-semibold">
                <GitBranch className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Dynamic Plan Revision (Evidence-Driven Replanning)</span>
              </div>
              {displayReplanReason && (
                <p className="text-xs text-cyan-100/90 leading-relaxed">{displayReplanReason}</p>
              )}
              <ol className="space-y-1 text-xs text-slate-200 pt-1 border-t border-cyan-500/20">
                {displayRevisedPlan.map((item) => (
                  <li key={item}>{item}</li>
                ))}
              </ol>
            </div>
          )}
        </div>

        {/* Execution Budget Strip */}
        {report?.execution_budget && (
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
            <div className="p-3 rounded-md bg-[#070B14] border border-slate-800">
              <div className="text-slate-400">Loop Iterations</div>
              <div className="font-mono text-slate-100 mt-0.5 tabular-nums">
                {report.execution_budget.iterations_used} / {report.execution_budget.max_iterations}
              </div>
            </div>
            <div className="p-3 rounded-md bg-[#070B14] border border-slate-800">
              <div className="text-slate-400">Tool Calls Executed</div>
              <div className="font-mono text-cyan-300 mt-0.5 tabular-nums">
                {report.execution_budget.tool_calls_used} / {report.execution_budget.max_tool_calls}
              </div>
            </div>
            <div className="p-3 rounded-md bg-[#070B14] border border-slate-800">
              <div className="text-slate-400">Circuit Breaker Trips</div>
              <div className="font-mono text-slate-100 mt-0.5 tabular-nums">
                {report.execution_budget.circuit_breaker_trips}
              </div>
            </div>
            <div className="p-3 rounded-md bg-[#070B14] border border-slate-800">
              <div className="text-slate-400">Time Budget</div>
              <div className="font-mono text-emerald-300 mt-0.5 tabular-nums">
                {report.execution_duration_ms} / {report.execution_budget.max_duration_ms} ms
              </div>
            </div>
          </div>
        )}

        {/* Live Timeline & Expandable Evidence Steps */}
        <div className="space-y-3">
          <div className="flex items-center justify-between">
            <h4 className="text-sm font-semibold text-slate-100">
              Execution Timeline &amp; Redacted Tool Evidence ({displayTimeline.length} steps)
            </h4>
            <span className="text-xs font-mono text-slate-400">Click any step to inspect inputs, rationale &amp; JSON</span>
          </div>

          <div className="space-y-2.5">
            {displayTimeline.map((step) => {
              const exec = displayExecutions.find((e) => e.step_number === step.step_number);
              const isExpanded = Boolean(expandedSteps[step.step_number]);
              return (
                <div
                  key={step.step_number}
                  className="rounded-lg bg-[#070B14] border border-slate-800 overflow-hidden"
                >
                  <button
                    type="button"
                    onClick={() => toggleExpandStep(step.step_number)}
                    className="w-full px-4 py-3 text-left flex flex-col sm:flex-row sm:items-center justify-between gap-2 hover:bg-slate-800/35 transition-colors"
                  >
                    <div className="flex items-start sm:items-center gap-2.5 min-w-0">
                      {isExpanded ? (
                        <ChevronDown className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5 sm:mt-0" />
                      ) : (
                        <ChevronRight className="w-4 h-4 text-slate-400 shrink-0 mt-0.5 sm:mt-0" />
                      )}
                      <span className="font-mono text-xs text-cyan-300 shrink-0">#{step.step_number}</span>
                      <div className="min-w-0">
                        <div className="text-xs font-semibold text-slate-100 truncate">{step.title}</div>
                        <div className="font-mono text-[11px] text-slate-400 truncate">
                          {step.tool_name} · {step.detail}
                        </div>
                      </div>
                    </div>

                    <div className="flex items-center gap-2.5 shrink-0 pl-6 sm:pl-0">
                      <span className="font-mono text-[11px] text-slate-400 tabular-nums flex items-center gap-1">
                        <Clock className="w-3 h-3" aria-hidden="true" />
                        {step.duration_ms} ms
                      </span>
                      <StepStatusBadge status={step.status} />
                    </div>
                  </button>

                  {isExpanded && exec && (
                    <div className="px-4 pb-4 pt-2 border-t border-slate-800/80 grid grid-cols-1 md:grid-cols-2 gap-3 text-xs bg-[#050811]">
                      <div className="space-y-1.5">
                        {exec.rationale && (
                          <div>
                            <span className="text-slate-400 font-medium">Selection Rationale:</span>{' '}
                            <span className="text-slate-200">{exec.rationale}</span>
                          </div>
                        )}
                        {exec.expected_result && (
                          <div>
                            <span className="text-slate-400 font-medium">Expected Result:</span>{' '}
                            <span className="text-slate-300">{exec.expected_result}</span>
                          </div>
                        )}
                        <div>
                          <span className="text-slate-400 font-medium">Agent Identity:</span>{' '}
                          <span className="font-mono text-slate-200">{exec.agent_identity}</span>
                        </div>
                        <div>
                          <span className="text-slate-400 font-medium">Input (Redacted):</span>{' '}
                          <span className="font-mono text-slate-200 break-all">{exec.input_summary}</span>
                        </div>
                        <div>
                          <span className="text-slate-400 font-medium">Output Summary:</span>{' '}
                          <span className="font-mono text-cyan-300">{exec.output_summary}</span>
                        </div>
                        <div>
                          <span className="text-slate-400 font-medium">Gateway Decision:</span>{' '}
                          <span className="font-mono text-emerald-300">{exec.gateway_decision}</span>
                          {' · '}
                          <span className="font-mono text-slate-300">{exec.permission_evaluation}</span>
                        </div>
                        {exec.risk_findings.length > 0 && (
                          <div>
                            <span className="text-slate-400 font-medium">Risk Flags:</span>{' '}
                            <span className="font-mono text-amber-300">[{exec.risk_findings.join(', ')}]</span>
                          </div>
                        )}
                        {exec.audit_reference && (
                          <div>
                            <span className="text-slate-400 font-medium">Audit Ref:</span>{' '}
                            <span className="font-mono text-slate-300">{exec.audit_reference}</span>
                          </div>
                        )}
                      </div>

                      <div>
                        <div className="text-[11px] font-medium text-slate-400 mb-1">
                          Collected Evidence JSON (Secrets Redacted)
                        </div>
                        <pre className="p-2.5 rounded bg-[#080E1B] border border-slate-800 font-mono text-[11px] text-slate-200 overflow-x-auto max-h-48">
                          {JSON.stringify(exec.evidence_collected, null, 2)}
                        </pre>
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>

        {/* Specialist Coordination Results */}
        {displaySpecialists.length > 0 && (
          <div className="space-y-3 pt-2 border-t border-slate-800">
            <div className="flex items-center justify-between">
              <h4 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
                <Bot className="w-4 h-4 text-cyan-400" aria-hidden="true" />
                <span>Bounded Specialist Verification ({displaySpecialists.length} specialists)</span>
              </h4>
              <span className="text-xs font-mono text-slate-400">Max 2 concurrent · isolated context</span>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              {displaySpecialists.map((sp) => (
                <div
                  key={sp.specialist_id}
                  className="p-3.5 rounded-lg bg-[#070B14] border border-slate-800 space-y-2 text-xs"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono font-semibold text-cyan-300">{sp.specialist_id}</span>
                    <div className="flex items-center gap-2">
                      <StatusLabel value={sp.status} />
                      <span className="font-mono text-[11px] text-slate-400 tabular-nums">
                        {sp.confidence}% · {sp.duration_ms} ms
                      </span>
                    </div>
                  </div>
                  {sp.findings.length > 0 && (
                    <ul className="list-disc pl-4 space-y-1 text-slate-300">
                      {sp.findings.map((f, idx) => (
                        <li key={idx}>{f}</li>
                      ))}
                    </ul>
                  )}
                  {sp.contradictions.length > 0 && (
                    <div className="p-2 rounded bg-amber-950/40 border border-amber-500/30 text-amber-200">
                      {sp.contradictions.join(' ')}
                    </div>
                  )}
                  {sp.missing_info.length > 0 && (
                    <div className="text-[11px] text-slate-400">
                      Missing info: {sp.missing_info.join('; ')}
                    </div>
                  )}
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Final Structured Investigation Report */}
        {report && (
          <div className="pt-4 border-t border-slate-800 space-y-5">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <h4 className="text-base font-semibold text-slate-100 flex items-center gap-2">
                <ShieldCheck className="w-4 h-4 text-cyan-400" aria-hidden="true" />
                <span>Final Structured Investigation Report</span>
              </h4>
              <span className="font-mono text-xs text-emerald-300">
                SHA-256 Audit Chain: {report.audit_chain_valid ? 'VERIFIED' : 'BROKEN'}
              </span>
            </div>

            <div className="grid grid-cols-2 md:grid-cols-4 gap-3 text-xs">
              <div className="p-3 rounded-md bg-[#070B14] border border-slate-800">
                <div className="text-slate-400">Target Agent</div>
                <div className="font-mono text-slate-100 mt-0.5 truncate">{report.target_agent_id}</div>
              </div>
              <div className="p-3 rounded-md bg-[#070B14] border border-slate-800">
                <div className="text-slate-400">Gateway Decision (Authoritative)</div>
                <div className="font-mono text-cyan-300 mt-0.5 truncate">{report.security_gateway_decision}</div>
              </div>
              <div className="p-3 rounded-md bg-[#070B14] border border-slate-800">
                <div className="text-slate-400">Reason Code</div>
                <div className="font-mono text-amber-300 mt-0.5 truncate">{report.reason_code}</div>
              </div>
              <div className="p-3 rounded-md bg-[#070B14] border border-slate-800">
                <div className="text-slate-400">Confidence Score</div>
                <div className="font-mono text-emerald-300 mt-0.5 tabular-nums">
                  {report.confidence.score}% ({report.confidence.level})
                </div>
              </div>
            </div>

            <div className="p-3.5 rounded-md bg-[#070B14] border border-slate-800 text-xs space-y-1">
              <div>
                <span className="text-slate-400 font-medium">Investigation Objective:</span>{' '}
                <span className="text-slate-200">{report.investigation_objective}</span>
              </div>
              <div>
                <span className="text-slate-400 font-medium">Confidence Basis:</span>{' '}
                <span className="text-slate-300">{report.confidence.basis}</span>
              </div>
            </div>

            {/* Transparent 8-Dimension Risk Breakdown */}
            {report.risk_breakdown && (
              <div className="p-4 rounded-lg bg-[#070B14] border border-slate-800 space-y-3">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                  <div className="flex items-center gap-2 text-xs font-semibold text-slate-100">
                    <ShieldAlert className="w-4 h-4 text-cyan-400" aria-hidden="true" />
                    <span>
                      Transparent Deterministic Risk Assessment (Overall:{' '}
                      <span className="font-mono text-cyan-300 tabular-nums">
                        {report.risk_breakdown.overall_deterministic_score}/100
                      </span>
                      )
                    </span>
                  </div>
                  <span className="text-[11px] font-mono text-slate-400">
                    Informational only — does not override gateway
                  </span>
                </div>
                <p className="text-[11px] text-slate-400">{report.risk_breakdown.separation_note}</p>

                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5 text-xs">
                  {report.risk_breakdown.dimensions.map((dim) => (
                    <div
                      key={dim.category}
                      className="p-3 rounded-md bg-[#050811] border border-slate-800/90 space-y-1.5"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-medium text-slate-200 truncate">{dim.label}</span>
                        <StatusLabel value={dim.severity} />
                      </div>
                      <div className="flex items-center justify-between text-[11px] font-mono text-slate-400 tabular-nums">
                        <span>Score</span>
                        <span className="text-slate-200">{dim.score}/100</span>
                      </div>
                      <div className="h-1.5 w-full rounded-full bg-slate-800 overflow-hidden">
                        <div
                          className={`h-full rounded-full ${
                            dim.severity === 'CRITICAL'
                              ? 'bg-rose-500'
                              : dim.severity === 'HIGH'
                                ? 'bg-amber-500'
                                : dim.severity === 'MEDIUM'
                                  ? 'bg-cyan-400'
                                  : 'bg-emerald-400'
                          }`}
                          style={{ width: `${Math.max(dim.score, 5)}%` }}
                        />
                      </div>
                      <p className="text-[11px] text-slate-400 leading-snug">{dim.explanation}</p>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Contradictions & Missing Information */}
            {((report.contradictions && report.contradictions.length > 0) ||
              (report.missing_information && report.missing_information.length > 0)) && (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
                {report.contradictions && report.contradictions.length > 0 && (
                  <div className="p-4 rounded-lg bg-amber-950/20 border border-amber-500/40 space-y-2">
                    <div className="flex items-center gap-2 font-semibold text-amber-300">
                      <AlertTriangle className="w-4 h-4" aria-hidden="true" />
                      <span>Detected Contradictions</span>
                    </div>
                    <ul className="list-disc pl-4 space-y-1 text-slate-200">
                      {report.contradictions.map((c, idx) => (
                        <li key={idx}>{c}</li>
                      ))}
                    </ul>
                  </div>
                )}
                {report.missing_information && report.missing_information.length > 0 && (
                  <div className="p-4 rounded-lg bg-slate-900/70 border border-slate-700 space-y-2">
                    <div className="font-semibold text-slate-200">Missing or Unverified Information</div>
                    <ul className="list-disc pl-4 space-y-1 text-slate-300">
                      {report.missing_information.map((m, idx) => (
                        <li key={idx}>{m}</li>
                      ))}
                    </ul>
                  </div>
                )}
              </div>
            )}

            {/* Confirmed Facts vs Model Interpretations */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
              <div className="p-4 rounded-lg bg-[#070B14] border border-slate-800 space-y-2">
                <div className="flex items-center gap-2 font-semibold text-slate-100">
                  <ShieldAlert className="w-4 h-4 text-cyan-400" aria-hidden="true" />
                  <span>Confirmed Facts (Backend Evidence)</span>
                </div>
                <ul className="space-y-1.5 text-slate-200 list-disc pl-5">
                  {(report.confirmed_facts && report.confirmed_facts.length > 0
                    ? report.confirmed_facts
                    : report.findings
                  ).map((f, i) => (
                    <li key={i}>{f}</li>
                  ))}
                </ul>
              </div>

              <div className="p-4 rounded-lg bg-[#070B14] border border-slate-800 space-y-2">
                <div className="flex items-center gap-2 font-semibold text-cyan-300">
                  <Cpu className="w-4 h-4" aria-hidden="true" />
                  <span>Model Interpretations (Non-Authoritative)</span>
                </div>
                {report.model_interpretations && report.model_interpretations.length > 0 ? (
                  <ul className="space-y-1.5 text-slate-300 list-disc pl-5">
                    {report.model_interpretations.map((m, i) => (
                      <li key={i}>{m}</li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-slate-400">
                    No LLM interpretations recorded ({report.reasoning_mode ?? 'deterministic_autonomous'}). Findings derive directly from backend tools.
                  </p>
                )}
              </div>
            </div>

            {/* Actual Executed Actions vs Recommended Remediation */}
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
              <div className="p-4 rounded-lg bg-emerald-950/15 border border-emerald-500/35 space-y-2">
                <div className="flex items-center gap-2 font-semibold text-emerald-300">
                  <CheckCircle2 className="w-4 h-4" aria-hidden="true" />
                  <span>Actual Executed Actions (Verified on Backend)</span>
                </div>
                <ul className="space-y-1.5 text-slate-200 list-disc pl-5">
                  {report.executed_actions.map((act, i) => (
                    <li key={i}>{act}</li>
                  ))}
                </ul>
              </div>

              <div className="p-4 rounded-lg bg-amber-950/15 border border-amber-500/35 space-y-2">
                <div className="flex items-center gap-2 font-semibold text-amber-300">
                  <AlertOctagon className="w-4 h-4" aria-hidden="true" />
                  <span>Recommended Remediation (Advisory — Not Auto-Applied)</span>
                </div>
                <ul className="space-y-1.5 text-slate-200 list-disc pl-5">
                  {report.recommended_remediation.length > 0 ? (
                    report.recommended_remediation.map((rec, i) => <li key={i}>{rec}</li>)
                  ) : (
                    <li>No remediation action required; deterministic guardrails held as designed.</li>
                  )}
                </ul>
              </div>
            </div>

            {/* Cryptographic Audit References */}
            {report.audit_references.length > 0 && (
              <div className="space-y-2">
                <div className="text-xs font-semibold text-slate-200">Cryptographic Audit Ledger References</div>
                <div className="overflow-x-auto rounded-lg border border-slate-800">
                  <table className="w-full text-left border-collapse text-xs">
                    <thead>
                      <tr className="bg-[#070B14] border-b border-slate-800 text-slate-400">
                        <th className="py-2 px-3 font-medium">Seq</th>
                        <th className="py-2 px-3 font-medium">Event ID</th>
                        <th className="py-2 px-3 font-medium">Request ID</th>
                        <th className="py-2 px-3 font-medium">Decision</th>
                        <th className="py-2 px-3 font-medium">Reason Code</th>
                        <th className="py-2 px-3 font-medium">SHA-256 Prefix</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      {report.audit_references.map((ref) => (
                        <tr key={ref.event_id}>
                          <td className="py-2 px-3 font-mono text-slate-300 tabular-nums">#{ref.seq}</td>
                          <td className="py-2 px-3 font-mono text-cyan-300">{ref.event_id}</td>
                          <td className="py-2 px-3 font-mono text-slate-300">{ref.request_id}</td>
                          <td className="py-2 px-3">
                            <StatusLabel value={ref.decision} />
                          </td>
                          <td className="py-2 px-3 font-mono text-slate-200">{ref.reason_code}</td>
                          <td className="py-2 px-3 font-mono text-emerald-300">{ref.event_hash_prefix}...</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </section>
  );
}
