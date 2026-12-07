import { getCleanEnv } from '../core/env.ts';

export const DEFAULT_PLANNER_MODEL = 'gemini-4-hydrogen';
export const DEFAULT_READER_MODEL = 'gemini-3.1-flash-lite';
export const DEFAULT_READER_FALLBACK_MODEL = 'gemini-4-hydrogen';

export const PLANNER_MODEL = DEFAULT_PLANNER_MODEL;
export const PLANNER_THINKING_LEVEL = 'medium' as const;
export const READER_MODEL = DEFAULT_READER_MODEL;
export const READER_FALLBACK_MODEL = DEFAULT_READER_FALLBACK_MODEL;

export const MAX_MODEL_TURNS = 12;
export const MAX_TOOL_CALLS = 20;
export const MAX_RUN_DURATION_MS = 180_000;
export const DAILY_MODEL_BUDGET_DEFAULT = 80;

export function getGeminiPlannerModel(): string {
  return getCleanEnv('GEMINI_PLANNER_MODEL') || DEFAULT_PLANNER_MODEL;
}

export function getGeminiReaderModel(): string {
  return getCleanEnv('GEMINI_READER_MODEL') || DEFAULT_READER_MODEL;
}

export function getGeminiReaderFallbackModel(): string {
  return getCleanEnv('GEMINI_READER_FALLBACK_MODEL') || DEFAULT_READER_FALLBACK_MODEL;
}

export function isGeminiConfigured(): boolean {
  return getCleanEnv('GEMINI_API_KEY').length > 0;
}

export type GeminiRuntimeMode = 'unconfigured' | 'live' | 'deterministic_fallback';

interface GeminiRuntimeState {
  mode: 'live' | 'deterministic_fallback';
  activeModel: string | null;
  fallbackReason: string | null;
  lastError: string | null;
  updatedAt: string | null;
}

const runtimeState: GeminiRuntimeState = {
  mode: 'live',
  activeModel: null,
  fallbackReason: null,
  lastError: null,
  updatedAt: null,
};

export function recordGeminiSuccess(model: string): void {
  runtimeState.mode = 'live';
  runtimeState.activeModel = model;
  runtimeState.fallbackReason = null;
  runtimeState.lastError = null;
  runtimeState.updatedAt = new Date().toISOString();
}

export function recordGeminiFallback(reason: string, lastError?: string): void {
  runtimeState.mode = 'deterministic_fallback';
  runtimeState.activeModel = null;
  runtimeState.fallbackReason = reason.slice(0, 300);
  runtimeState.lastError = (lastError ?? reason).slice(0, 300);
  runtimeState.updatedAt = new Date().toISOString();
}

export function resetGeminiRuntimeState(): void {
  runtimeState.mode = 'live';
  runtimeState.activeModel = null;
  runtimeState.fallbackReason = null;
  runtimeState.lastError = null;
  runtimeState.updatedAt = null;
}

export function getGeminiRuntimeStatus(): {
  configured: boolean;
  planner_model: string;
  reader_model: string;
  reader_fallback_model: string;
  thinking_level: string;
  runtime_mode: GeminiRuntimeMode;
  active_model: string | null;
  fallback_reason: string | null;
  last_error: string | null;
  label: string;
} {
  const configured = isGeminiConfigured();
  const plannerModel = getGeminiPlannerModel();
  const readerModel = getGeminiReaderModel();
  const readerFallbackModel = getGeminiReaderFallbackModel();

  const runtimeMode: GeminiRuntimeMode = !configured ? 'unconfigured' : runtimeState.mode;
  const label = !configured
    ? 'AI unavailable'
    : runtimeMode === 'deterministic_fallback'
      ? 'Deterministic fallback (model unavailable)'
      : runtimeState.activeModel || plannerModel;

  return {
    configured,
    planner_model: plannerModel,
    reader_model: readerModel,
    reader_fallback_model: readerFallbackModel,
    thinking_level: PLANNER_THINKING_LEVEL,
    runtime_mode: runtimeMode,
    active_model: configured ? runtimeState.activeModel : null,
    fallback_reason: configured ? runtimeState.fallbackReason : null,
    last_error: configured ? runtimeState.lastError : null,
    label,
  };
}
