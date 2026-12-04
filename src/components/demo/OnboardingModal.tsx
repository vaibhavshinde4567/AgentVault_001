import { Compass, FlaskConical, LayoutDashboard, PlayCircle, ShieldCheck, X } from 'lucide-react';

interface OnboardingModalProps {
  open: boolean;
  onDismiss: () => void;
  onStartTour: () => void;
  onLaunchDemo: () => void;
  onWatchOverview: () => void;
  onOpenDashboard: () => void;
}

export function OnboardingModal({
  open,
  onDismiss,
  onStartTour,
  onLaunchDemo,
  onWatchOverview,
  onOpenDashboard,
}: OnboardingModalProps) {
  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-slate-950/80 backdrop-blur-xs"
      role="dialog"
      aria-modal="true"
      aria-labelledby="onboarding-modal-title"
    >
      <div className="ops-surface rounded-xl border border-cyan-500/40 max-w-xl w-full p-6 sm:p-7 space-y-5 shadow-2xl">
        <div className="flex items-start justify-between gap-4">
          <div className="space-y-1.5">
            <div className="inline-flex items-center gap-2 text-xs font-mono text-cyan-400">
              <ShieldCheck className="w-4 h-4" aria-hidden="true" />
              <span>Welcome to AgentVault</span>
            </div>
            <h2 id="onboarding-modal-title" className="text-xl font-semibold text-slate-100">
              The Trust and Control Plane for Autonomous AI Agents
            </h2>
            <p className="text-xs sm:text-sm text-slate-300 leading-relaxed">
              Every autonomous agent action passes through AgentVault&apos;s deterministic Security Gateway—enforcing identity, default-deny policies, delegation boundaries, spending caps, and SHA-256 audit trails.
            </p>
          </div>
          <button
            type="button"
            onClick={onDismiss}
            aria-label="Dismiss welcome onboarding"
            className="p-1.5 text-slate-400 hover:text-slate-100 rounded-md hover:bg-slate-800/70"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <button
            type="button"
            onClick={onStartTour}
            className="text-left p-4 rounded-lg bg-[#0D1424] border border-cyan-500/40 hover:border-cyan-400 transition-colors space-y-1.5"
          >
            <div className="flex items-center gap-2 text-xs font-semibold text-cyan-300">
              <Compass className="w-4 h-4" aria-hidden="true" />
              <span>Explore AgentVault</span>
            </div>
            <p className="text-xs text-slate-400">
              Take the 11-step interactive tour across every security control.
            </p>
          </button>

          <button
            type="button"
            onClick={onLaunchDemo}
            className="text-left p-4 rounded-lg bg-blue-600/15 border border-blue-500/50 hover:bg-blue-600/25 transition-colors space-y-1.5"
          >
            <div className="flex items-center gap-2 text-xs font-semibold text-blue-200">
              <FlaskConical className="w-4 h-4 text-blue-400" aria-hidden="true" />
              <span>Try Demo</span>
            </div>
            <p className="text-xs text-slate-300">
              Run 10 live synthetic security investigations with Sentinel.
            </p>
          </button>

          <button
            type="button"
            onClick={onWatchOverview}
            className="text-left p-4 rounded-lg bg-[#0D1424] border border-slate-700 hover:border-slate-500 transition-colors space-y-1.5"
          >
            <div className="flex items-center gap-2 text-xs font-semibold text-slate-100">
              <PlayCircle className="w-4 h-4 text-cyan-400" aria-hidden="true" />
              <span>Watch Overview</span>
            </div>
            <p className="text-xs text-slate-400">
              Open the walkthrough video center, chapters, and storyboard.
            </p>
          </button>

          <button
            type="button"
            onClick={onOpenDashboard}
            className="text-left p-4 rounded-lg bg-[#0D1424] border border-slate-700 hover:border-slate-500 transition-colors space-y-1.5"
          >
            <div className="flex items-center gap-2 text-xs font-semibold text-slate-100">
              <LayoutDashboard className="w-4 h-4 text-slate-300" aria-hidden="true" />
              <span>Open Dashboard</span>
            </div>
            <p className="text-xs text-slate-400">
              Go straight to live telemetry, test matrix, and registered agents.
            </p>
          </button>
        </div>

        <div className="flex items-center justify-between pt-2 border-t border-slate-800 text-xs text-slate-400">
          <span>Demo sandbox uses synthetic data only.</span>
          <button
            type="button"
            onClick={onDismiss}
            className="font-medium text-slate-300 hover:text-white underline"
          >
            Don&apos;t show again
          </button>
        </div>
      </div>
    </div>
  );
}
