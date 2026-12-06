import { getCleanEnv } from '../core/env.ts';

export const PLANNER_MODEL = 'gemini-4-hydrogen';
export const PLANNER_THINKING_LEVEL = 'medium' as const;
export const READER_MODEL = 'gemini-3.5-flash-lite';
export const READER_FALLBACK_MODEL = 'gemini-3.1-flash-lite';

export const MAX_MODEL_TURNS = 12;
export const MAX_TOOL_CALLS = 20;
export const MAX_RUN_DURATION_MS = 180_000;
export const DAILY_MODEL_BUDGET_DEFAULT = 80;

export function isGeminiConfigured(): boolean {
  return getCleanEnv('GEMINI_API_KEY').length > 0;
}

export function getGeminiRuntimeStatus(): {
  configured: boolean;
  planner_model: string;
  reader_model: string;
  thinking_level: string;
  label: string;
} {
  const configured = isGeminiConfigured();
  return {
    configured,
    planner_model: PLANNER_MODEL,
    reader_model: READER_MODEL,
    thinking_level: PLANNER_THINKING_LEVEL,
    label: configured ? PLANNER_MODEL : 'AI unavailable',
  };
}
