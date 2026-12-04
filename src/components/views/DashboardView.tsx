import { useState } from 'react';
import { Compass, FlaskConical, Play, RefreshCw, ShieldCheck } from 'lucide-react';
import { api } from '../../api/client';
import type {
  AgentItem,
  AuditEventItem,
  DashboardOverview,
  MatrixScenarioItem,
  NavSection,
} from '../../types/agentvault';
import { StatusLabel } from '../StatusBadge';

interface DashboardViewProps {
  overview: DashboardOverview | null;
  agents: AgentItem[];
  recentAudit: AuditEventItem[];
  loading: boolean;
  onRefresh: () => Promise<void>;
  onNavigate: (tab: NavSection) => void;
  onTakeTour?: () => void;
}

const CONTROL_PLANE_PILLARS = [
  {
    step: '01 · Identity & Short-Lived JWT',
    detail: 'Machine API keys hashed at rest and exchanged for version-bound gateway tokens.',
  },
  {
    step: '02 · Default-Deny Policy Engine',
    detail: 'Explicit DENY overrides ALLOW; wildcard scopes rejected deterministically.',
  },
  {
    step: '03 · Delegation & Spend Firewall',
    detail: 'Child scope intersection, server-side cart totals, and SHA-256 approval binding.',
  },
  {
    step: '04 · Kill Switch & Audit Ledger',
    detail: 'Instant cascading revocation and SHA-256 hash-chained tamper-evident logs.',
  },
];

export function DashboardView({
  overview,
  agents,
  recentAudit,
  loading,
  onRefresh,
  onNavigate,
  onTakeTour,
}: DashboardViewProps) {
  const [matrixReport, setMatrixReport] = useState<{
    passed_count: number;
    total_count: number;
    all_passed: boolean;
    run_at: string;
    scenarios: MatrixScenarioItem[];
  } | null>(null);
  const [runningMatrix, setRunningMatrix] = useState(false);
  const [matrixError, setMatrixError] = useState<string | null>(null);

  const handleRunMatrix = async () => {
    setRunningMatrix(true);
    setMatrixError(null);
    try {
      const res = await api.runTestMatrix();
      setMatrixReport(res);
    } catch (err) {
      setMatrixError(err instanceof Error ? err.message : 'Failed to run test matrix');
    } finally {
      setRunningMatrix(false);
    }
  };

  const counts = overview?.counts;
  const executedCalls = counts?.executed_calls ?? 0;
  const blockedCalls = counts?.blocked_calls ?? 0;
  const approvalCalls = counts?.approval_required_calls ?? 0;
  const totalDecisions = Math.max(executedCalls + blockedCalls + approvalCalls, 1);

  const decisionBars = [
    {
      label: 'Executed / Allowed',
      value: executedCalls,
      pct: Math.round((executedCalls / totalDecisions) * 100),
      barClass: 'bg-emerald-400',
      textClass: 'text-emerald-400',
    },
    {
      label: 'Blocked / Revoked',
      value: blockedCalls,
      pct: Math.round((blockedCalls / totalDecisions) * 100),
      barClass: 'bg-rose-400',
      textClass: 'text-rose-400',
    },
    {
      label: 'Routed for Approval',
      value: approvalCalls,
      pct: Math.round((approvalCalls / totalDecisions) * 100),
      barClass: 'bg-amber-400',
      textClass: 'text-amber-400',
    },
  ];

  const reasonRows = overview?.reason_distribution ?? [];
  const maxReasonCount = Math.max(...reasonRows.map((r) => r.count), 1);

  return (
    <div className="space-y-8">
      {/* Top Hero Header & Primary Action */}
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4 border-b border-slate-800 pb-6">
        <div className="space-y-1.5 max-w-2xl">
          <p className="text-xs font-medium text-cyan-400">
            The Trust and Control Plane for Autonomous AI Agents
          </p>
          <h1 className="text-2xl md:text-3xl font-semibold tracking-tight text-slate-100">
            No autonomous agent acts without passing AgentVault&apos;s security gateway.
          </h1>
          <p className="text-sm text-slate-400">
            Deterministic backend enforcement across identity, delegation boundaries, server-recomputed spend limits, payload-bound human approvals, and SHA-256 audit trails.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          <button
            type="button"
            onClick={() => void onRefresh()}
            disabled={loading}
            className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium text-slate-200 bg-[#0D1424] border border-slate-700 rounded-md hover:border-slate-500 transition-colors whitespace-nowrap shrink-0 disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
            <span>Refresh State</span>
          </button>
          {onTakeTour && (
            <button
              type="button"
              onClick={onTakeTour}
              className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium text-slate-100 bg-[#0D1424] border border-cyan-500/40 rounded-md hover:border-cyan-400 transition-colors whitespace-nowrap shrink-0"
            >
              <Compass className="w-3.5 h-3.5 text-cyan-400" aria-hidden="true" />
              <span>Take a Tour</span>
            </button>
          )}
          <button
            type="button"
            onClick={() => onNavigate('lab')}
            className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium text-cyan-200 bg-cyan-950/60 border border-cyan-500/40 rounded-md hover:bg-cyan-900/60 transition-colors whitespace-nowrap shrink-0"
          >
            <FlaskConical className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Open Security Lab</span>
          </button>
          <button
            type="button"
            onClick={handleRunMatrix}
            disabled={runningMatrix}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-white bg-blue-600 rounded-md hover:bg-blue-500 transition-colors whitespace-nowrap shrink-0 disabled:opacity-50"
          >
            <Play className="w-3.5 h-3.5" aria-hidden="true" />
            <span>{runningMatrix ? 'Running 12 Scenarios...' : 'Run 12-Scenario Test Matrix'}</span>
          </button>
        </div>
      </div>

      {/* Concise Control Plane Architecture Orientation Strip */}
      <section aria-label="Control Plane Safeguards" className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3">
        {CONTROL_PLANE_PILLARS.map((pillar) => (
          <div key={pillar.step} className="ops-surface rounded-lg px-4 py-3.5 space-y-1">
            <div className="font-mono text-[11px] font-medium text-cyan-400">{pillar.step}</div>
            <p className="text-xs text-slate-300 leading-relaxed">{pillar.detail}</p>
          </div>
        ))}
      </section>

      {/* KPI Strip — Derived exclusively from live backend queries */}
      <section data-tour-id="dashboard-kpis" aria-label="Live Governance Metrics" className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="ops-surface rounded-lg p-5">
          <p className="text-xs font-medium text-slate-400">Active Agents</p>
          <div className="mt-2 flex items-baseline justify-between">
            <span className="text-2xl font-semibold text-slate-100 tabular-nums">
              {counts ? `${counts.active_agents} / ${counts.total_agents}` : '—'}
            </span>
            <button
              type="button"
              onClick={() => onNavigate('agents')}
              className="text-xs font-medium text-cyan-400 hover:underline whitespace-nowrap"
            >
              Inspect
            </button>
          </div>
          <p className="mt-1 text-xs text-slate-400 tabular-nums">
            {counts ? `${counts.revoked_agents} revoked` : 'Loading...'}
          </p>
        </div>

        <div className="ops-surface rounded-lg p-5">
          <p className="text-xs font-medium text-slate-400">Blocked / Revoked Calls</p>
          <div className="mt-2 flex items-baseline justify-between">
            <span className="text-2xl font-semibold text-rose-400 tabular-nums">
              {counts ? counts.blocked_calls : '—'}
            </span>
            <button
              type="button"
              onClick={() => onNavigate('audit')}
              className="text-xs font-medium text-cyan-400 hover:underline whitespace-nowrap"
            >
              Trace
            </button>
          </div>
          <p className="mt-1 text-xs text-slate-400 tabular-nums">
            {counts ? `${counts.executed_calls} executed cleanly` : 'Loading...'}
          </p>
        </div>

        <div className="ops-surface rounded-lg p-5">
          <p className="text-xs font-medium text-slate-400">Pending Approvals</p>
          <div className="mt-2 flex items-baseline justify-between">
            <span className="text-2xl font-semibold text-amber-400 tabular-nums">
              {counts ? counts.pending_approvals : '—'}
            </span>
            <button
              type="button"
              onClick={() => onNavigate('transactions')}
              className="text-xs font-medium text-cyan-400 hover:underline whitespace-nowrap"
            >
              Review
            </button>
          </div>
          <p className="mt-1 text-xs text-slate-400 tabular-nums">
            {counts ? `₹${counts.committed_spend_inr.toLocaleString('en-IN')} simulated spend` : 'Loading...'}
          </p>
        </div>

        <div className="ops-surface rounded-lg p-5">
          <p className="text-xs font-medium text-slate-400">Security Alerts &amp; Ledger</p>
          <div className="mt-2 flex items-baseline justify-between">
            <span className="text-2xl font-semibold text-slate-100 tabular-nums">
              {counts ? counts.security_alerts : '—'}
            </span>
            <button
              type="button"
              onClick={() => onNavigate('monitor')}
              className="text-xs font-medium text-cyan-400 hover:underline whitespace-nowrap"
            >
              Monitor
            </button>
          </div>
          <p className="mt-1 text-xs text-slate-400 tabular-nums">
            {overview?.audit_chain
              ? `SHA-256 chain ${overview.audit_chain.valid ? 'verified' : 'broken'} · ${overview.audit_chain.checked_events} events`
              : 'Loading...'}
          </p>
        </div>
      </section>

      {/* Sentinel 2.0 Autonomous Intelligence Summary */}
      {overview?.sentinel_metrics && (
        <section aria-label="Sentinel Autonomous Intelligence Metrics" className="ops-surface rounded-lg p-5 space-y-3 border border-cyan-500/25">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-cyan-400" aria-hidden="true" />
              <h2 className="text-sm font-semibold text-slate-100">Sentinel 2.0 Autonomous Investigation Telemetry</h2>
            </div>
            <button
              type="button"
              onClick={() => onNavigate('monitor')}
              className="text-xs font-medium text-cyan-400 hover:underline whitespace-nowrap text-left"
            >
              Open Sentinel Workspace
            </button>
          </div>
          <div className="grid grid-cols-2 sm:grid-cols-5 gap-3 text-xs">
            <div className="p-3 rounded-md bg-[#070B14] border border-slate-800">
              <div className="text-slate-400">Investigations</div>
              <div className="text-lg font-semibold text-slate-100 tabular-nums mt-0.5">
                {overview.sentinel_metrics.total_investigations}
              </div>
            </div>
            <div className="p-3 rounded-md bg-[#070B14] border border-slate-800">
              <div className="text-slate-400">Completed</div>
              <div className="text-lg font-semibold text-emerald-400 tabular-nums mt-0.5">
                {overview.sentinel_metrics.completed_investigations}
              </div>
            </div>
            <div className="p-3 rounded-md bg-[#070B14] border border-slate-800">
              <div className="text-slate-400">High / Critical</div>
              <div className="text-lg font-semibold text-amber-400 tabular-nums mt-0.5">
                {overview.sentinel_metrics.high_critical_findings}
              </div>
            </div>
            <div className="p-3 rounded-md bg-[#070B14] border border-slate-800">
              <div className="text-slate-400">Dynamic Replans</div>
              <div className="text-lg font-semibold text-cyan-300 tabular-nums mt-0.5">
                {overview.sentinel_metrics.replanned_count}
              </div>
            </div>
            <div className="p-3 rounded-md bg-[#070B14] border border-slate-800 col-span-2 sm:col-span-1">
              <div className="text-slate-400">Reasoning Engine</div>
              <div className="font-mono text-xs text-slate-200 mt-1.5 truncate">
                {overview.sentinel_metrics.gemini_configured ? 'Gemini Active' : 'Deterministic Engine'}
              </div>
            </div>
          </div>
        </section>
      )}

      {/* Gateway Decision Distribution & Reason Codes Chart */}
      <section aria-label="Gateway Telemetry Breakdown" className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-5 ops-surface rounded-lg p-6 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-100">Gateway Verdict Breakdown</h2>
            <span className="font-mono text-xs text-slate-400 tabular-nums">
              {executedCalls + blockedCalls + approvalCalls} audited calls
            </span>
          </div>
          <div className="space-y-3.5 pt-1">
            {decisionBars.map((bar) => (
              <div key={bar.label} className="space-y-1.5">
                <div className="flex items-center justify-between text-xs">
                  <span className="text-slate-300">{bar.label}</span>
                  <span className={`font-mono font-medium tabular-nums ${bar.textClass}`}>
                    {bar.value} ({bar.pct}%)
                  </span>
                </div>
                <div className="h-2 w-full rounded-full bg-slate-800 overflow-hidden">
                  <div
                    className={`h-full rounded-full ${bar.barClass} transition-all`}
                    style={{ width: `${Math.max(bar.pct, bar.value > 0 ? 6 : 0)}%` }}
                  />
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="lg:col-span-7 ops-surface rounded-lg p-6 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-100">Top Enforcement Reason Codes</h2>
            <button
              type="button"
              onClick={() => onNavigate('audit')}
              className="text-xs font-medium text-cyan-400 hover:underline whitespace-nowrap"
            >
              Inspect Audit Ledger
            </button>
          </div>
          {reasonRows.length === 0 ? (
            <p className="text-xs text-slate-400 py-4">
              Run a scenario in the Live Security Lab or Test Matrix to inspect deterministic reason-code distribution.
            </p>
          ) : (
            <div className="space-y-2.5">
              {reasonRows.slice(0, 6).map((row) => {
                const widthPct = Math.round((row.count / maxReasonCount) * 100);
                return (
                  <div key={row.reason_code} className="grid grid-cols-12 items-center gap-3 text-xs">
                    <span className="col-span-5 sm:col-span-4 font-mono text-slate-200 truncate">
                      {row.reason_code}
                    </span>
                    <div className="col-span-5 sm:col-span-6 h-2 rounded-full bg-slate-800 overflow-hidden">
                      <div
                        className="h-full rounded-full bg-cyan-400"
                        style={{ width: `${Math.max(widthPct, 8)}%` }}
                      />
                    </div>
                    <span className="col-span-2 font-mono text-right text-slate-300 tabular-nums">
                      {row.count}
                    </span>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </section>

      {/* Automated 12-Scenario Core Test Matrix Evidence */}
      <section className="ops-surface rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-slate-100">
              Core Security Test Matrix (T1–T12 Verification)
            </h2>
            <p className="text-xs text-slate-400">
              Replays all 12 Blueprint acceptance &amp; attack scenarios against an isolated seeded database via the Runtime Security Gateway.
            </p>
          </div>
          {matrixReport && (
            <div className="flex items-center gap-2 text-xs font-medium text-emerald-400 tabular-nums shrink-0">
              <ShieldCheck className="w-4 h-4" aria-hidden="true" />
              <span>
                {matrixReport.passed_count} / {matrixReport.total_count} Passed
              </span>
            </div>
          )}
        </div>

        {matrixError && (
          <div className="px-6 py-3 bg-rose-950/50 border-b border-rose-500/40 text-xs text-rose-200">
            {matrixError}
          </div>
        )}

        {!matrixReport ? (
          <div className="px-6 py-8 text-center space-y-2">
            <p className="text-sm text-slate-300">
              Click &ldquo;Run 12-Scenario Test Matrix&rdquo; above to execute T1–T12 (authorized research, ₹5,000 cap block, personal-data block, privilege escalation, emergency revocation cascade, prompt injection, approval tamper replay, idempotency, cross-tenant isolation, credential rotation, unknown tool rejection, and MCP parity).
            </p>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 bg-[#070B14] text-slate-400">
                  <th className="py-2.5 px-4 font-medium">Test</th>
                  <th className="py-2.5 px-4 font-medium">Scenario</th>
                  <th className="py-2.5 px-4 font-medium">Expected</th>
                  <th className="py-2.5 px-4 font-medium">Actual Outcome</th>
                  <th className="py-2.5 px-4 font-medium">Request ID</th>
                  <th className="py-2.5 px-4 font-medium text-right">Latency</th>
                  <th className="py-2.5 px-4 font-medium">Result</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {matrixReport.scenarios.map((s) => (
                  <tr key={s.id} className="hover:bg-slate-800/35">
                    <td className="py-2.5 px-4 font-mono font-medium text-cyan-300">{s.id}</td>
                    <td className="py-2.5 px-4 font-medium text-slate-100">{s.name}</td>
                    <td className="py-2.5 px-4 text-slate-300">{s.expected}</td>
                    <td className="py-2.5 px-4 font-mono text-slate-200">{s.actual}</td>
                    <td className="py-2.5 px-4 font-mono text-slate-400">{s.request_id ?? '—'}</td>
                    <td className="py-2.5 px-4 font-mono text-right text-slate-300 tabular-nums">
                      {s.latency_ms} ms
                    </td>
                    <td className="py-2.5 px-4">
                      <StatusLabel value={s.passed ? 'PASS' : 'FAILED'} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Two-Column Operational Summary: Agent Hierarchy + Recent Decisions */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="ops-surface rounded-lg overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-800 flex items-center justify-between">
            <h2 className="text-base font-semibold text-slate-100">Registered Agent Fleet</h2>
            <button
              type="button"
              onClick={() => onNavigate('agents')}
              className="text-xs font-medium text-cyan-400 hover:underline whitespace-nowrap"
            >
              Manage Agents
            </button>
          </div>
          {agents.length === 0 ? (
            <div className="p-6 text-sm text-slate-400">No agents registered for this owner.</div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-800 bg-[#070B14] text-slate-400">
                    <th className="py-2.5 px-4 font-medium">Agent</th>
                    <th className="py-2.5 px-4 font-medium">Role / Depth</th>
                    <th className="py-2.5 px-4 font-medium">Effective Scope</th>
                    <th className="py-2.5 px-4 font-medium">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {agents.map((a) => (
                    <tr key={a.id} className="hover:bg-slate-800/35">
                      <td className="py-2.5 px-4">
                        <div className="font-medium text-slate-100">{a.name}</div>
                        <div className="font-mono text-[11px] text-slate-400">{a.id}</div>
                      </td>
                      <td className="py-2.5 px-4 text-slate-300 tabular-nums">
                        {a.parent_agent_id ? `Child (depth ${a.depth})` : 'Parent (depth 0)'}
                      </td>
                      <td className="py-2.5 px-4 font-mono text-[11px] text-cyan-300">
                        {a.effective_scope?.effective_scope.length
                          ? a.effective_scope.effective_scope.join(', ')
                          : 'NONE'}
                      </td>
                      <td className="py-2.5 px-4">
                        <StatusLabel value={a.status} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section className="ops-surface rounded-lg overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-800 flex items-center justify-between">
            <h2 className="text-base font-semibold text-slate-100">Latest Gateway Audit Decisions</h2>
            <button
              type="button"
              onClick={() => onNavigate('audit')}
              className="text-xs font-medium text-cyan-400 hover:underline whitespace-nowrap"
            >
              Open Audit Centre
            </button>
          </div>
          {recentAudit.length === 0 ? (
            <div className="p-6 text-sm text-slate-400">No audit events recorded yet.</div>
          ) : (
            <div className="divide-y divide-slate-800/80">
              {recentAudit.slice(0, 6).map((evt) => (
                <div key={evt.event_id} className="px-6 py-3 flex items-start justify-between gap-4">
                  <div className="min-w-0 space-y-0.5">
                    <div className="flex items-center gap-2 text-xs text-slate-100 font-medium">
                      <span className="font-mono text-cyan-300">{evt.tool}</span>
                      <span aria-hidden="true" className="text-slate-600">·</span>
                      <span className="text-slate-300">{evt.actor}</span>
                      <span aria-hidden="true" className="text-slate-600">·</span>
                      <span className="font-mono text-[11px] text-slate-400">{evt.channel}</span>
                    </div>
                    <p className="text-xs text-slate-400 truncate">{evt.result_summary}</p>
                    <p className="font-mono text-[11px] text-slate-500">
                      {evt.request_id} · {evt.reason_code}
                    </p>
                  </div>
                  <div className="shrink-0">
                    <StatusLabel value={evt.decision} />
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}

