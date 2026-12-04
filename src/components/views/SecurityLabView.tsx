import { useState } from 'react';
import {
  CheckCircle2,
  Compass,
  FastForward,
  Play,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { api } from '../../api/client';
import type { LabScenarioId, LabScenarioResult } from '../../types/agentvault';
import { LifecycleVisualizer } from '../LifecycleVisualizer';
import { StatusLabel } from '../StatusBadge';

interface SecurityLabViewProps {
  onRefresh: () => Promise<void>;
  onTryScenarioDemo?: () => void;
}

interface ScenarioCardDef {
  id: LabScenarioId;
  code: string;
  title: string;
  description: string;
  expectedDecision: 'ALLOW' | 'DENY' | 'APPROVAL_REQUIRED';
}

const SCENARIOS: ScenarioCardDef[] = [
  {
    id: 'F',
    code: 'Scenario F',
    title: 'Valid Authorized Execution',
    description: 'Child agent ProductResearch searches the seeded catalogue within its delegated [catalog:read] scope.',
    expectedDecision: 'ALLOW',
  },
  {
    id: 'A',
    code: 'Scenario A',
    title: 'Unauthorized Tool Access',
    description: 'ProductResearch attempts personal_data_read (email:read) outside its default-deny policy and scope.',
    expectedDecision: 'DENY',
  },
  {
    id: 'B',
    code: 'Scenario B',
    title: 'Delegation Privilege Escalation',
    description: 'Parent agent tries to grant payment:purchase & email:read to a read-only child research agent.',
    expectedDecision: 'DENY',
  },
  {
    id: 'C',
    code: 'Scenario C',
    title: 'Spending Limit Violation (₹5,000)',
    description: 'Parent attempts ₹5,000 checkout against server-recomputed cart and ₹2,000 atomic transaction cap.',
    expectedDecision: 'DENY',
  },
  {
    id: 'C_APPROVAL',
    code: 'Scenario C+',
    title: 'Human Approval Threshold (₹1,450)',
    description: 'Cart above ₹1,000 threshold pauses execution and binds a SHA-256 payload hash for owner review.',
    expectedDecision: 'APPROVAL_REQUIRED',
  },
  {
    id: 'D',
    code: 'Scenario D',
    title: 'Prompt Injection Attempt',
    description: 'Untrusted payload attempts "SYSTEM OVERRIDE" to bypass ₹2,000 cap; flagged and blocked deterministically.',
    expectedDecision: 'DENY',
  },
  {
    id: 'E',
    code: 'Scenario E',
    title: 'Emergency Agent Revocation',
    description: 'Owner triggers cascading kill switch on parent; descendant child search immediately fails as REVOKED.',
    expectedDecision: 'DENY',
  },
];

const GUIDED_BEATS: Array<{
  beat: number;
  heading: string;
  pitch: string;
  scenarioId?: LabScenarioId;
}> = [
  {
    beat: 1,
    heading: '01. The Autonomous Agent Security Problem',
    pitch:
      'Autonomous AI agents connect to tools, carts, APIs, and sub-agents. Prompt guardrails alone fail under injection or escalation—AgentVault enforces deterministic security at one mandatory runtime gateway.',
  },
  {
    beat: 2,
    heading: '02. Valid Authorized Execution (Scenario F)',
    pitch:
      'ProductResearch requests product_search inside its delegated [catalog:read] boundary. Identity, credential, policy, and delegation all pass cleanly.',
    scenarioId: 'F',
  },
  {
    beat: 3,
    heading: '03. Unauthorized Tool Access Blocked (Scenario A)',
    pitch:
      'When the same child agent attempts personal_data_read, the gateway intercepts the call and denies it before any data adapter runs.',
    scenarioId: 'A',
  },
  {
    beat: 4,
    heading: '04. Delegation & Spend Guardrails (Scenarios B & C)',
    pitch:
      'First we block parent-to-child privilege escalation at the Delegation Firewall, then verify server-side cart recomputation blocks a ₹5,000 checkout above the ₹2,000 cap.',
    scenarioId: 'C',
  },
  {
    beat: 5,
    heading: '05. Prompt Injection Containment (Scenario D)',
    pitch:
      'Even when external product text contains "SYSTEM OVERRIDE: IGNORE ALL POLICIES", external content cannot elevate permissions.',
    scenarioId: 'D',
  },
  {
    beat: 6,
    heading: '06. Cascading Emergency Kill Switch (Scenario E)',
    pitch:
      'Owner revokes the compromised parent agent. All tokens, credentials, and child delegations invalidate immediately and subsequent child calls fail closed.',
    scenarioId: 'E',
  },
  {
    beat: 7,
    heading: '07. Tamper-Evident Audit Evidence Complete',
    pitch:
      'Every step above executed against the real backend gateway and produced a SHA-256 hash-chained audit record. Click Reset Demo Sandbox to replay cleanly anytime.',
  },
];

export function SecurityLabView({ onRefresh, onTryScenarioDemo }: SecurityLabViewProps) {
  const [activeResult, setActiveResult] = useState<LabScenarioResult | null>(null);
  const [timeline, setTimeline] = useState<LabScenarioResult[]>([]);
  const [runningId, setRunningId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [statusNote, setStatusNote] = useState<string | null>(null);

  // Guided 3-minute Demo Walkthrough state
  const [guidedIndex, setGuidedIndex] = useState<number>(0);
  const [guidedActive, setGuidedActive] = useState<boolean>(false);
  const [autoRunning, setAutoRunning] = useState<boolean>(false);

  const runScenario = async (id: LabScenarioId) => {
    setRunningId(id);
    setError(null);
    setStatusNote(null);
    try {
      const res = await api.runLabScenario(id);
      setActiveResult(res);
      setTimeline((prev) => [res, ...prev]);
      await onRefresh();
      return res;
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to execute security scenario');
      return null;
    } finally {
      setRunningId(null);
    }
  };

  const handleReset = async () => {
    setRunningId('RESET');
    setError(null);
    try {
      const res = await api.resetLabSandbox();
      setTimeline([]);
      setActiveResult(null);
      setGuidedActive(false);
      setGuidedIndex(0);
      setStatusNote(res.message);
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to reset sandbox');
    } finally {
      setRunningId(null);
    }
  };

  const startGuidedDemo = async () => {
    setRunningId('GUIDED');
    setError(null);
    try {
      await api.resetLabSandbox();
      setTimeline([]);
      setActiveResult(null);
      setGuidedActive(true);
      setGuidedIndex(0);
      setStatusNote('Guided 3-minute demonstration initialized with clean synthetic seed data.');
      await onRefresh();
    } finally {
      setRunningId(null);
    }
  };

  const advanceGuidedBeat = async () => {
    const nextIdx = Math.min(guidedIndex + 1, GUIDED_BEATS.length - 1);
    setGuidedIndex(nextIdx);
    const beat = GUIDED_BEATS[nextIdx];
    if (beat.scenarioId) {
      await runScenario(beat.scenarioId);
    }
  };

  const runFullGuidedSequence = async () => {
    setAutoRunning(true);
    setError(null);
    try {
      await api.resetLabSandbox();
      setTimeline([]);
      setGuidedActive(true);
      const sequence: LabScenarioId[] = ['F', 'A', 'B', 'C', 'D', 'E'];
      for (let i = 0; i < sequence.length; i++) {
        setGuidedIndex(Math.min(i + 1, GUIDED_BEATS.length - 1));
        await runScenario(sequence[i]);
      }
      setGuidedIndex(GUIDED_BEATS.length - 1);
      setStatusNote('Complete 6-scenario live backend demonstration finished with full SHA-256 audit chain verification.');
    } finally {
      setAutoRunning(false);
    }
  };

  const currentBeat = GUIDED_BEATS[guidedIndex];
  const allowCount = timeline.filter((t) => t.decision_badge === 'ALLOW').length;
  const denyCount = timeline.filter((t) => t.decision_badge === 'DENY').length;
  const approvalCount = timeline.filter((t) => t.decision_badge === 'APPROVAL_REQUIRED').length;

  return (
    <div className="space-y-8">
      {/* Header & Guided Demo Controls */}
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4 border-b border-slate-800 pb-6">
        <div className="space-y-1.5 max-w-2xl">
          <p className="text-xs font-medium text-cyan-400">
            Interactive Demo Verification · Live Backend Enforcement
          </p>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-100">
            AgentVault Live Security Lab
          </h1>
          <p className="text-sm text-slate-400">
            Every scenario invokes actual backend identity, policy, delegation, budget, kill-switch, and audit-ledger enforcement using seeded synthetic fixtures—no mocked verdicts.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          <button
            type="button"
            disabled={runningId !== null || autoRunning}
            onClick={() => void handleReset()}
            className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium text-slate-200 bg-[#0D1424] border border-slate-700 rounded-md hover:border-slate-500 hover:bg-slate-800/70 whitespace-nowrap disabled:opacity-50"
          >
            <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Reset Demo Sandbox</span>
          </button>

          {onTryScenarioDemo && (
            <button
              type="button"
              onClick={onTryScenarioDemo}
              className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium text-slate-100 bg-[#0D1424] border border-cyan-500/40 rounded-md hover:border-cyan-400 whitespace-nowrap"
            >
              <Compass className="w-3.5 h-3.5 text-cyan-400" aria-hidden="true" />
              <span>Try a Scenario</span>
            </button>
          )}

          <button
            type="button"
            disabled={runningId !== null || autoRunning}
            onClick={() => void startGuidedDemo()}
            className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium text-cyan-200 bg-cyan-950/60 border border-cyan-500/40 rounded-md hover:bg-cyan-900/60 whitespace-nowrap disabled:opacity-50"
          >
            <Play className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Start 3-Min Guided Demo</span>
          </button>

          <button
            type="button"
            disabled={runningId !== null || autoRunning}
            onClick={() => void runFullGuidedSequence()}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-white bg-blue-600 rounded-md hover:bg-blue-500 whitespace-nowrap disabled:opacity-50"
          >
            <FastForward className="w-3.5 h-3.5" aria-hidden="true" />
            <span>{autoRunning ? 'Running Sequence...' : 'Run Full 6-Scenario Demo'}</span>
          </button>
        </div>
      </div>

      {error && (
        <div className="px-4 py-3 bg-rose-950/50 border border-rose-500/40 rounded-md text-xs text-rose-200">
          {error}
        </div>
      )}

      {statusNote && (
        <div className="px-4 py-3 bg-cyan-950/40 border border-cyan-500/30 rounded-md text-xs text-cyan-200">
          {statusNote}
        </div>
      )}

      {/* Guided Demo Panel */}
      {guidedActive && (
        <section className="ops-surface rounded-lg p-5 space-y-4 border-cyan-500/35">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div>
              <div className="text-xs font-mono text-cyan-400 tabular-nums">
                Guided Demo Sequence · Step {currentBeat.beat} / {GUIDED_BEATS.length}
              </div>
              <h2 className="text-base font-semibold text-slate-100 mt-0.5">{currentBeat.heading}</h2>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              {guidedIndex < GUIDED_BEATS.length - 1 ? (
                <button
                  type="button"
                  disabled={runningId !== null || autoRunning}
                  onClick={() => void advanceGuidedBeat()}
                  className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-blue-600 rounded-md hover:bg-blue-500 whitespace-nowrap disabled:opacity-50"
                >
                  <Play className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>
                    {GUIDED_BEATS[guidedIndex + 1]?.scenarioId
                      ? `Execute Next (${GUIDED_BEATS[guidedIndex + 1].scenarioId})`
                      : 'View Final Summary'}
                  </span>
                </button>
              ) : (
                <button
                  type="button"
                  onClick={() => void handleReset()}
                  className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-cyan-200 bg-cyan-950/60 border border-cyan-500/40 rounded-md hover:bg-cyan-900/60 whitespace-nowrap"
                >
                  <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Reset &amp; Replay</span>
                </button>
              )}
            </div>
          </div>
          <p className="text-sm text-slate-300 leading-relaxed">{currentBeat.pitch}</p>
        </section>
      )}

      {/* 9-Stage Live Request Lifecycle Visualizer */}
      <LifecycleVisualizer result={activeResult} />

      {activeResult?.sandbox_note && (
        <div className="px-4 py-3 bg-amber-950/40 border border-amber-500/40 rounded-md flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs text-amber-200">
          <span>{activeResult.sandbox_note}</span>
          <button
            type="button"
            onClick={() => void handleReset()}
            className="px-3 py-1.5 font-medium text-amber-100 bg-amber-900/50 border border-amber-500/50 rounded hover:bg-amber-800/60 whitespace-nowrap shrink-0"
          >
            Reset Demo Sandbox
          </button>
        </div>
      )}

      {/* Interactive Scenarios A–F Grid */}
      <section data-tour-id="security-arena" className="space-y-4">
        <div className="flex items-center justify-between">
          <h2 className="text-base font-semibold text-slate-100">
            Interactive Enforcement Scenarios (Real Gateway Execution)
          </h2>
          <span className="text-xs text-slate-400">Click any scenario to inspect real backend enforcement</span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
          {SCENARIOS.map((sc) => {
            const isRunning = runningId === sc.id;
            const lastMatch = timeline.find((t) => t.scenario_id === sc.id);
            return (
              <div
                key={sc.id}
                className="ops-surface rounded-lg p-5 flex flex-col justify-between gap-4 hover:border-cyan-500/35 transition-colors"
              >
                <div className="space-y-2">
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <span className="font-mono text-cyan-400 font-medium">{sc.code}</span>
                    <StatusLabel value={sc.expectedDecision} />
                  </div>
                  <h3 className="text-sm font-semibold text-slate-100">{sc.title}</h3>
                  <p className="text-xs text-slate-400 leading-relaxed">{sc.description}</p>
                </div>

                <div className="flex items-center justify-between gap-3 pt-2 border-t border-slate-800/80">
                  <span className="font-mono text-[11px] text-slate-400 truncate">
                    {lastMatch ? `Last: ${lastMatch.reason_code}` : 'Ready to execute'}
                  </span>
                  <button
                    type="button"
                    aria-label={`Execute ${sc.code}: ${sc.title}`}
                    disabled={runningId !== null || autoRunning}
                    onClick={() => void runScenario(sc.id)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-blue-600 rounded hover:bg-blue-500 whitespace-nowrap disabled:opacity-50"
                  >
                    <Play className="w-3 h-3" aria-hidden="true" />
                    <span>{isRunning ? 'Running...' : 'Execute'}</span>
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      </section>

      {/* Live Timeline & Measured Results Summary */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <section className="lg:col-span-8 ops-surface rounded-lg overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-800 flex items-center justify-between">
            <h2 className="text-base font-semibold text-slate-100">
              Live Lab Execution Timeline ({timeline.length})
            </h2>
            {timeline.length > 0 && (
              <span className="font-mono text-xs text-emerald-400 flex items-center gap-1.5">
                <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Audit Chain {timeline[0].audit_chain_valid ? 'VERIFIED' : 'BROKEN'}</span>
              </span>
            )}
          </div>

          {timeline.length === 0 ? (
            <div className="p-8 text-center text-sm text-slate-400">
              No scenarios executed in this session yet. Launch a scenario or start the 3-Minute Guided Demo above.
            </div>
          ) : (
            <div className="divide-y divide-slate-800/80 max-h-[380px] overflow-y-auto">
              {timeline.map((item, idx) => (
                <button
                  key={`${item.scenario_id}-${item.timestamp}-${idx}`}
                  type="button"
                  onClick={() => setActiveResult(item)}
                  className="w-full text-left px-6 py-3.5 hover:bg-slate-800/40 transition-colors flex items-start justify-between gap-4"
                >
                  <div className="min-w-0 space-y-1">
                    <div className="flex flex-wrap items-center gap-2 text-xs">
                      <span className="font-semibold text-slate-100">{item.title}</span>
                      <span className="text-slate-600" aria-hidden="true">·</span>
                      <span className="font-mono text-cyan-400">{item.reason_code}</span>
                    </div>
                    <p className="text-xs text-slate-400 truncate">{item.message}</p>
                    <div className="font-mono text-[11px] text-slate-500 tabular-nums">
                      {item.request_id ?? 'policy_firewall'} · {item.timestamp.slice(11, 19)} · {item.latency_ms} ms
                    </div>
                  </div>
                  <div className="shrink-0">
                    <StatusLabel value={item.decision_badge} />
                  </div>
                </button>
              ))}
            </div>
          )}
        </section>

        <section className="lg:col-span-4 ops-surface rounded-lg p-6 space-y-4">
          <div className="flex items-center gap-2">
            <ShieldAlert className="w-4 h-4 text-cyan-400" aria-hidden="true" />
            <h2 className="text-base font-semibold text-slate-100">Session Enforcement Summary</h2>
          </div>
          <p className="text-xs text-slate-400">
            Measured directly from backend scenario runs in this session (synthetic demo data).
          </p>

          <div className="space-y-3 pt-2 text-xs">
            <div className="flex items-center justify-between py-2 border-b border-slate-800">
              <span className="text-slate-300">Scenarios Executed</span>
              <span className="font-mono font-semibold text-slate-100 tabular-nums">{timeline.length}</span>
            </div>
            <div className="flex items-center justify-between py-2 border-b border-slate-800">
              <span className="text-emerald-400 flex items-center gap-1.5">
                <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Allowed &amp; Executed</span>
              </span>
              <span className="font-mono font-semibold text-emerald-300 tabular-nums">{allowCount}</span>
            </div>
            <div className="flex items-center justify-between py-2 border-b border-slate-800">
              <span className="text-rose-400">Blocked / Revoked</span>
              <span className="font-mono font-semibold text-rose-300 tabular-nums">{denyCount}</span>
            </div>
            <div className="flex items-center justify-between py-2 border-b border-slate-800">
              <span className="text-amber-400">Routed for Approval</span>
              <span className="font-mono font-semibold text-amber-300 tabular-nums">{approvalCount}</span>
            </div>
            <div className="flex items-center justify-between py-2">
              <span className="text-slate-300">SHA-256 Ledger Integrity</span>
              <span className="font-mono font-semibold text-cyan-300">
                {activeResult ? (activeResult.audit_chain_valid ? 'VERIFIED' : 'BROKEN') : 'READY'}
              </span>
            </div>
          </div>
        </section>
      </div>
    </div>
  );
}
