import { useCallback, useEffect, useState } from 'react';
import {
  ArrowLeft,
  ArrowRight,
  CheckCircle2,
  Compass,
  FlaskConical,
  LayoutDashboard,
  RotateCcw,
  ShieldCheck,
  X,
} from 'lucide-react';
import type { DemoCenterSubTab, GuidedTourStep, NavSection } from '../../types/agentvault';

interface GuidedTourOverlayProps {
  open: boolean;
  steps: GuidedTourStep[];
  currentStepIndex: number;
  onStepChange: (nextIndex: number) => void;
  onClose: () => void;
  onNavigate: (section: NavSection, demoSubTab?: DemoCenterSubTab) => void;
}

interface HighlightRect {
  top: number;
  left: number;
  width: number;
  height: number;
}

export function GuidedTourOverlay({
  open,
  steps,
  currentStepIndex,
  onStepChange,
  onClose,
  onNavigate,
}: GuidedTourOverlayProps) {
  const [rect, setRect] = useState<HighlightRect | null>(null);
  const step = steps[currentStepIndex];

  const syncTargetSpotlight = useCallback(() => {
    if (!open || !step) {
      setRect(null);
      return;
    }
    const el = document.querySelector(`[data-tour-id="${step.targetTourId}"]`) as HTMLElement | null;
    if (!el) {
      setRect(null);
      return;
    }
    const box = el.getBoundingClientRect();
    if (box.width === 0 || box.height === 0) {
      setRect(null);
      return;
    }
    setRect({
      top: box.top - 6,
      left: box.left - 6,
      width: box.width + 12,
      height: box.height + 12,
    });
  }, [open, step]);

  useEffect(() => {
    if (!open || !step) return;
    onNavigate(step.section, step.id === 'results' ? 'hands-on' : 'overview');

    let attempts = 0;
    const timer = window.setInterval(() => {
      attempts += 1;
      const el = document.querySelector(`[data-tour-id="${step.targetTourId}"]`) as HTMLElement | null;
      if (el) {
        el.scrollIntoView({ behavior: 'smooth', block: 'center' });
        window.setTimeout(syncTargetSpotlight, 180);
        window.clearInterval(timer);
      } else if (attempts > 12) {
        setRect(null);
        window.clearInterval(timer);
      }
    }, 60);

    window.addEventListener('resize', syncTargetSpotlight);
    window.addEventListener('scroll', syncTargetSpotlight, true);
    return () => {
      window.clearInterval(timer);
      window.removeEventListener('resize', syncTargetSpotlight);
      window.removeEventListener('scroll', syncTargetSpotlight, true);
    };
  }, [open, step, onNavigate, syncTargetSpotlight]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose();
      } else if (e.key === 'ArrowRight' && currentStepIndex < steps.length - 1) {
        onStepChange(currentStepIndex + 1);
      } else if (e.key === 'ArrowLeft' && currentStepIndex > 0) {
        onStepChange(currentStepIndex - 1);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [open, currentStepIndex, steps.length, onClose, onStepChange]);

  if (!open || !step) return null;

  const isFirst = currentStepIndex === 0;
  const isLast = currentStepIndex === steps.length - 1;
  const progressPct = Math.round(((currentStepIndex + 1) / steps.length) * 100);

  return (
    <div
      className="fixed inset-0 z-50 pointer-events-auto"
      role="dialog"
      aria-modal="true"
      aria-label={`Guided Product Tour: Step ${currentStepIndex + 1} of ${steps.length}`}
    >
      {/* Backdrop: transparent click-catcher when spotlight cutout is active, dimmed fallback otherwise */}
      <div
        className={rect ? 'fixed inset-0 bg-transparent' : 'fixed inset-0 bg-slate-950/75 backdrop-blur-[2px]'}
        onClick={onClose}
        aria-hidden="true"
      />

      {/* Spotlight Ring around real DOM element (darkens outside area only, leaving target sharp & bright) */}
      {rect && (
        <div
          aria-hidden="true"
          className="fixed pointer-events-none rounded-lg border-2 border-cyan-400 shadow-[0_0_0_9999px_rgba(2,6,23,0.78),0_0_28px_rgba(34,211,238,0.48)] transition-all duration-200"
          style={{
            top: `${Math.max(4, rect.top)}px`,
            left: `${Math.max(4, rect.left)}px`,
            width: `${Math.min(rect.width, window.innerWidth - 8)}px`,
            height: `${Math.min(rect.height, window.innerHeight - 8)}px`,
          }}
        />
      )}

      {/* Floating Tour Card (Responsive Bottom-Right on Desktop, Bottom Sheet on Mobile) */}
      <div className="fixed bottom-3 left-3 right-3 sm:left-auto sm:bottom-6 sm:right-6 sm:w-[440px] z-50 ops-surface rounded-xl border border-cyan-500/50 shadow-2xl p-5 space-y-4">
        <div className="flex items-start justify-between gap-3">
          <div className="space-y-1">
            <div className="flex items-center gap-2 text-xs font-mono text-cyan-400">
              <Compass className="w-3.5 h-3.5" aria-hidden="true" />
              <span className="tabular-nums">
                Step {currentStepIndex + 1} of {steps.length}
              </span>
              <span className="text-slate-600" aria-hidden="true">·</span>
              <span className="uppercase">{step.section}</span>
            </div>
            <h2 className="text-base font-semibold text-slate-100">{step.title}</h2>
          </div>

          <button
            type="button"
            onClick={onClose}
            aria-label="Skip Guided Tour"
            className="p-1.5 text-slate-400 hover:text-slate-100 rounded-md hover:bg-slate-800/70"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Progress Bar */}
        <div className="h-1.5 w-full rounded-full bg-slate-800 overflow-hidden">
          <div
            className="h-full rounded-full bg-cyan-400 transition-all duration-200"
            style={{ width: `${progressPct}%` }}
          />
        </div>

        <p className="text-xs sm:text-sm text-slate-300 leading-relaxed">{step.description}</p>

        <div className="px-3 py-2 rounded-md bg-[#070B14] border border-slate-800 flex items-start gap-2 text-xs text-cyan-200">
          <ShieldCheck className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" aria-hidden="true" />
          <span>{step.securityPoint}</span>
        </div>

        {isLast ? (
          <div className="space-y-2.5 pt-1">
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              <button
                type="button"
                onClick={() => {
                  onNavigate('dashboard');
                  onClose();
                }}
                className="inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-100 bg-[#0D1424] border border-slate-700 rounded-md hover:border-cyan-500/50"
              >
                <LayoutDashboard className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Open Dashboard</span>
              </button>
              <button
                type="button"
                onClick={() => {
                  onNavigate('demo', 'hands-on');
                  onClose();
                }}
                className="inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-medium text-white bg-blue-600 rounded-md hover:bg-blue-500"
              >
                <FlaskConical className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Launch Demo</span>
              </button>
            </div>
            <div className="flex items-center justify-between gap-2 pt-1 border-t border-slate-800">
              <button
                type="button"
                onClick={() => onStepChange(0)}
                className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 hover:text-slate-100"
              >
                <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Restart Tour</span>
              </button>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => onStepChange(currentStepIndex - 1)}
                  className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-medium text-slate-200 bg-[#0D1424] border border-slate-700 rounded-md hover:border-slate-500"
                >
                  <ArrowLeft className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Previous</span>
                </button>
                <button
                  type="button"
                  onClick={onClose}
                  className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-medium text-emerald-200 bg-emerald-950/70 border border-emerald-500/50 rounded-md hover:bg-emerald-900/70"
                >
                  <CheckCircle2 className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Finish Tour</span>
                </button>
              </div>
            </div>
          </div>
        ) : (
          <div className="flex items-center justify-between gap-2 pt-1 border-t border-slate-800">
            <div className="flex items-center gap-3">
              <button
                type="button"
                onClick={onClose}
                className="text-xs font-medium text-slate-400 hover:text-slate-200"
              >
                Skip Tour
              </button>
              {currentStepIndex > 0 && (
                <button
                  type="button"
                  onClick={() => onStepChange(0)}
                  className="inline-flex items-center gap-1 text-xs font-medium text-slate-400 hover:text-slate-200"
                >
                  <RotateCcw className="w-3 h-3" aria-hidden="true" />
                  <span>Restart</span>
                </button>
              )}
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={isFirst}
                onClick={() => onStepChange(Math.max(0, currentStepIndex - 1))}
                className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-medium text-slate-200 bg-[#0D1424] border border-slate-700 rounded-md hover:border-slate-500 disabled:opacity-40"
              >
                <ArrowLeft className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Previous</span>
              </button>
              <button
                type="button"
                onClick={() => onStepChange(Math.min(steps.length - 1, currentStepIndex + 1))}
                className="inline-flex items-center gap-1 px-3.5 py-1.5 text-xs font-medium text-white bg-blue-600 rounded-md hover:bg-blue-500"
              >
                <span>Next</span>
                <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
