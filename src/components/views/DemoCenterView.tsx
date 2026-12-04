import {
  BookOpen,
  Compass,
  FlaskConical,
  Play,
  PlayCircle,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import type { DemoCenterSubTab } from '../../types/agentvault';
import { HandsOnDemoPanel } from '../demo/HandsOnDemoPanel';
import { HelpCenterPanel } from '../demo/HelpCenterPanel';
import { VideoCenterPanel } from '../demo/VideoCenterPanel';

interface DemoCenterViewProps {
  activeSubTab: DemoCenterSubTab;
  onChangeSubTab: (tab: DemoCenterSubTab) => void;
  onStartGuidedTour: () => void;
  onRefreshWorkspace: () => Promise<void>;
  onSelectPromptForMonitor: (prompt: string, targetAgentId: string) => void;
  externalPrompt?: { prompt: string; targetAgentId: string; nonce: number } | null;
}

export function DemoCenterView({
  activeSubTab,
  onChangeSubTab,
  onStartGuidedTour,
  onRefreshWorkspace,
  onSelectPromptForMonitor,
  externalPrompt,
}: DemoCenterViewProps) {
  return (
    <div className="space-y-8">
      {/* Demo Center Hero & Sentinel vs Security Gateway Clarification */}
      <section
        data-tour-id="demo-center-hero"
        className="ops-surface rounded-xl p-6 sm:p-8 border border-cyan-500/35 space-y-6"
      >
        <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-5">
          <div className="space-y-2 max-w-3xl">
            <div className="inline-flex items-center gap-2 text-xs font-mono text-cyan-400">
              <Compass className="w-4 h-4" aria-hidden="true" />
              <span>AgentVault Interactive Demo &amp; Onboarding Center</span>
            </div>
            <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight text-slate-100">
              Understand and verify AgentVault without anyone having to explain it.
            </h1>
            <p className="text-sm text-slate-300 leading-relaxed">
              Experience how AgentVault protects autonomous AI agents with deterministic backend enforcement, bounded delegation, transaction safety, and tamper-evident auditing.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={onStartGuidedTour}
              className="inline-flex items-center gap-2 px-4 py-2.5 text-xs font-semibold text-white bg-blue-600 rounded-md hover:bg-blue-500 transition-colors ops-focus-glow whitespace-nowrap"
            >
              <Play className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Start Guided Tour</span>
            </button>
            <button
              type="button"
              onClick={() => onChangeSubTab('hands-on')}
              className="inline-flex items-center gap-2 px-4 py-2.5 text-xs font-semibold text-cyan-200 bg-cyan-950/60 border border-cyan-500/40 rounded-md hover:bg-cyan-900/60 transition-colors whitespace-nowrap"
            >
              <FlaskConical className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Launch Demo</span>
            </button>
          </div>
        </div>

        {/* Sentinel vs Deterministic Security Gateway Separation Callout */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-2 border-t border-slate-800/80">
          <div className="p-4 rounded-lg bg-[#070B14] border border-slate-800 space-y-1.5">
            <div className="flex items-center gap-2 text-xs font-semibold text-cyan-300">
              <Terminal className="w-4 h-4" aria-hidden="true" />
              <span>Sentinel — Autonomous Security Investigator</span>
            </div>
            <p className="text-xs text-slate-400 leading-relaxed">
              Reasons about threats, builds investigation plans, adapts its plan dynamically when new evidence surfaces, inspects tool traces, and summarizes findings. Sentinel <strong className="text-slate-200">cannot</strong> bypass rules or grant permissions.
            </p>
          </div>

          <div className="p-4 rounded-lg bg-[#070B14] border border-slate-800 space-y-1.5">
            <div className="flex items-center gap-2 text-xs font-semibold text-emerald-300">
              <ShieldCheck className="w-4 h-4" aria-hidden="true" />
              <span>Security Gateway — Deterministic Enforcement Authority</span>
            </div>
            <p className="text-xs text-slate-400 leading-relaxed">
              The single mandatory backend control plane enforcing identity verification, default-deny policies, Delegation Firewall intersections, server-recomputed spend caps, payload-bound approvals, and SHA-256 audit chains.
            </p>
          </div>
        </div>

        {/* Sub-Navigation Pills / Tabs */}
        <div className="flex flex-wrap gap-2 pt-2 border-t border-slate-800/80" role="tablist" aria-label="Demo Center Sections">
          {(
            [
              { id: 'overview', label: 'Overview & Tour' },
              { id: 'hands-on', label: 'Hands-On Security Demo (10 Scenarios)' },
              { id: 'video', label: 'Watch AgentVault in Action' },
              { id: 'help', label: 'Documentation, Prompts & FAQ' },
            ] as const
          ).map((tab) => {
            const active = activeSubTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={active}
                onClick={() => onChangeSubTab(tab.id)}
                className={`px-3.5 py-2 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-blue-600/20 text-cyan-300 border border-cyan-500/50'
                    : 'bg-[#070B14] text-slate-300 border border-slate-800 hover:border-slate-600 hover:text-white'
                }`}
              >
                {tab.label}
              </button>
            );
          })}
        </div>
      </section>

      {/* Overview Tab: 4 Core Entry Cards */}
      {activeSubTab === 'overview' && (
        <section className="space-y-6">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-5">
            <article className="ops-surface rounded-lg p-6 flex flex-col justify-between gap-4 hover:border-cyan-500/40 transition-colors">
              <div className="space-y-2">
                <div className="inline-flex items-center gap-2 text-xs font-mono text-cyan-400">
                  <Compass className="w-4 h-4" aria-hidden="true" />
                  <span>01 · 11-Step Spotlight Walkthrough</span>
                </div>
                <h2 className="text-lg font-semibold text-slate-100">Interactive Product Tour</h2>
                <p className="text-xs sm:text-sm text-slate-400 leading-relaxed">
                  Step through the live AgentVault workspace—from Agent Identity and Default-Deny Permissions to Delegation Firewall, Transaction Security, Security Arena, and Audit Ledger.
                </p>
              </div>
              <button
                type="button"
                onClick={onStartGuidedTour}
                className="inline-flex items-center justify-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-blue-600 rounded-md hover:bg-blue-500 w-fit"
              >
                <Play className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Start Guided Tour</span>
              </button>
            </article>

            <article className="ops-surface rounded-lg p-6 flex flex-col justify-between gap-4 hover:border-cyan-500/40 transition-colors">
              <div className="space-y-2">
                <div className="inline-flex items-center gap-2 text-xs font-mono text-cyan-400">
                  <PlayCircle className="w-4 h-4" aria-hidden="true" />
                  <span>02 · Walkthrough Video &amp; Storyboard</span>
                </div>
                <h2 className="text-lg font-semibold text-slate-100">Watch AgentVault in Action</h2>
                <p className="text-xs sm:text-sm text-slate-400 leading-relaxed">
                  See how autonomous AI security investigation and deterministic enforcement work together, complete with 9 chapter timestamps and the full recording narration script.
                </p>
              </div>
              <button
                type="button"
                onClick={() => onChangeSubTab('video')}
                className="inline-flex items-center justify-center gap-2 px-4 py-2 text-xs font-semibold text-cyan-200 bg-cyan-950/60 border border-cyan-500/40 rounded-md hover:bg-cyan-900/60 w-fit"
              >
                <PlayCircle className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Open Video Center</span>
              </button>
            </article>

            <article className="ops-surface rounded-lg p-6 flex flex-col justify-between gap-4 hover:border-cyan-500/40 transition-colors">
              <div className="space-y-2">
                <div className="inline-flex items-center gap-2 text-xs font-mono text-amber-300">
                  <FlaskConical className="w-4 h-4" aria-hidden="true" />
                  <span>03 · Interactive Demo — Synthetic Data</span>
                </div>
                <h2 className="text-lg font-semibold text-slate-100">Hands-On Security Demo</h2>
                <p className="text-xs sm:text-sm text-slate-400 leading-relaxed">
                  Run all 10 live security investigations—Unauthorized Tool Access, Delegation Escalation, Prompt Injection, Duplicate Transaction, Expired Approval, and more—with real backend evidence.
                </p>
              </div>
              <button
                type="button"
                onClick={() => onChangeSubTab('hands-on')}
                className="inline-flex items-center justify-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-blue-600 rounded-md hover:bg-blue-500 w-fit"
              >
                <FlaskConical className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Launch Demo</span>
              </button>
            </article>

            <article className="ops-surface rounded-lg p-6 flex flex-col justify-between gap-4 hover:border-cyan-500/40 transition-colors">
              <div className="space-y-2">
                <div className="inline-flex items-center gap-2 text-xs font-mono text-cyan-400">
                  <BookOpen className="w-4 h-4" aria-hidden="true" />
                  <span>04 · Prompts, Glossary &amp; FAQ</span>
                </div>
                <h2 className="text-lg font-semibold text-slate-100">Documentation and Quick Start</h2>
                <p className="text-xs sm:text-sm text-slate-400 leading-relaxed">
                  Search answers across 11 architecture FAQs, inspect the technical glossary and troubleshooting guide, or launch any of 8 pre-built Sentinel investigation prompts.
                </p>
              </div>
              <button
                type="button"
                onClick={() => onChangeSubTab('help')}
                className="inline-flex items-center justify-center gap-2 px-4 py-2 text-xs font-semibold text-slate-200 bg-[#0D1424] border border-slate-700 rounded-md hover:border-cyan-500/50 w-fit"
              >
                <BookOpen className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Open Quick Start &amp; FAQ</span>
              </button>
            </article>
          </div>
        </section>
      )}

      {activeSubTab === 'hands-on' && (
        <HandsOnDemoPanel
          onRefreshWorkspace={onRefreshWorkspace}
          externalPrompt={externalPrompt}
        />
      )}

      {activeSubTab === 'video' && <VideoCenterPanel />}

      {activeSubTab === 'help' && (
        <HelpCenterPanel
          onSelectExamplePrompt={(prompt, agentId) => {
            onSelectPromptForMonitor(prompt, agentId);
          }}
        />
      )}
    </div>
  );
}
