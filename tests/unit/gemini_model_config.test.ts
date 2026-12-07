import assert from 'node:assert/strict';
import test from 'node:test';
import {
  _setGeminiClientForTests,
  GeminiUnavailableError,
  runIsolatedReader,
  runPlannerInteractionTurn,
} from '../../server/ai/interactionsClient.ts';
import {
  getGeminiPlannerModel,
  getGeminiReaderFallbackModel,
  getGeminiReaderModel,
  getGeminiRuntimeStatus,
  resetGeminiRuntimeState,
} from '../../server/ai/modelConfig.ts';

test('Gemini model IDs are configurable via environment variables and expose valid defaults', () => {
  const prevPlanner = process.env.GEMINI_PLANNER_MODEL;
  const prevReader = process.env.GEMINI_READER_MODEL;
  const prevFallback = process.env.GEMINI_READER_FALLBACK_MODEL;
  try {
    delete process.env.GEMINI_PLANNER_MODEL;
    delete process.env.GEMINI_READER_MODEL;
    delete process.env.GEMINI_READER_FALLBACK_MODEL;
    assert.equal(getGeminiPlannerModel(), 'gemini-4-hydrogen');
    assert.equal(getGeminiReaderModel(), 'gemini-3.1-flash-lite');
    assert.equal(getGeminiReaderFallbackModel(), 'gemini-4-hydrogen');

    process.env.GEMINI_PLANNER_MODEL = 'gemini-2.5-flash';
    process.env.GEMINI_READER_MODEL = 'gemini-2.5-flash-lite';
    process.env.GEMINI_READER_FALLBACK_MODEL = 'gemini-2.5-flash';
    assert.equal(getGeminiPlannerModel(), 'gemini-2.5-flash');
    assert.equal(getGeminiReaderModel(), 'gemini-2.5-flash-lite');
    assert.equal(getGeminiReaderFallbackModel(), 'gemini-2.5-flash');
  } finally {
    if (prevPlanner === undefined) delete process.env.GEMINI_PLANNER_MODEL;
    else process.env.GEMINI_PLANNER_MODEL = prevPlanner;
    if (prevReader === undefined) delete process.env.GEMINI_READER_MODEL;
    else process.env.GEMINI_READER_MODEL = prevReader;
    if (prevFallback === undefined) delete process.env.GEMINI_READER_FALLBACK_MODEL;
    else process.env.GEMINI_READER_FALLBACK_MODEL = prevFallback;
  }
});

test('Mocked 404 invalid model falls back cleanly to configured fallback model, or deterministic fallback status when all models 404', async () => {
  const prevKey = process.env.GEMINI_API_KEY;
  const prevPlanner = process.env.GEMINI_PLANNER_MODEL;
  const prevReader = process.env.GEMINI_READER_MODEL;
  const prevFallback = process.env.GEMINI_READER_FALLBACK_MODEL;

  try {
    process.env.GEMINI_API_KEY = 'stub-key-not-live-tested-with-mock';
    process.env.GEMINI_PLANNER_MODEL = 'gemini-nonexistent-99';
    process.env.GEMINI_READER_MODEL = 'gemini-3.1-flash-lite';
    process.env.GEMINI_READER_FALLBACK_MODEL = 'gemini-4-hydrogen';
    resetGeminiRuntimeState();

    // Case 1: Planner model 404s -> falls back to valid reader model
    const attempted1: string[] = [];
    _setGeminiClientForTests({
      interactions: {
        create: async (req: { model: string }) => {
          attempted1.push(req.model);
          if (req.model === 'gemini-nonexistent-99') {
            const err = new Error('Model gemini-nonexistent-99 not found (404)') as Error & { status: number };
            err.status = 404;
            throw err;
          }
          return {
            id: 'int_mock_fallback_1',
            status: 'completed',
            output_text: 'Recovered via fallback model.',
            steps: [],
          };
        },
      },
    } as never);

    const plannerRes = await runPlannerInteractionTurn({
      systemInstruction: 'Test planner',
      tools: [],
      input: 'Check status',
    });
    assert.deepEqual(attempted1, ['gemini-nonexistent-99', 'gemini-3.1-flash-lite']);
    assert.equal(plannerRes.model, 'gemini-3.1-flash-lite');
    assert.equal(plannerRes.text, 'Recovered via fallback model.');

    const liveStatus = getGeminiRuntimeStatus();
    assert.equal(liveStatus.runtime_mode, 'live');
    assert.equal(liveStatus.active_model, 'gemini-3.1-flash-lite');

    // Case 2: All configured models return 404 -> deterministic fallback mode recorded honestly
    const attempted2: string[] = [];
    _setGeminiClientForTests({
      interactions: {
        create: async (req: { model: string }) => {
          attempted2.push(req.model);
          const err = new Error(`NOT_FOUND: ${req.model} unavailable (404)`) as Error & { status: number };
          err.status = 404;
          throw err;
        },
      },
    } as never);

    await assert.rejects(
      () => runIsolatedReader({ sourceLabel: 'mock_source', rawText: 'Hello untrusted text' }),
      (err: unknown) => err instanceof GeminiUnavailableError && err.message.includes('Deterministic fallback active')
    );
    assert.deepEqual(attempted2, ['gemini-3.1-flash-lite', 'gemini-4-hydrogen']);

    const fallbackStatus = getGeminiRuntimeStatus();
    assert.equal(fallbackStatus.configured, true);
    assert.equal(fallbackStatus.runtime_mode, 'deterministic_fallback');
    assert.ok(fallbackStatus.fallback_reason && fallbackStatus.fallback_reason.includes('404'));
    assert.ok(fallbackStatus.label.includes('Deterministic fallback'));
  } finally {
    _setGeminiClientForTests(null);
    resetGeminiRuntimeState();
    if (prevKey === undefined) delete process.env.GEMINI_API_KEY;
    else process.env.GEMINI_API_KEY = prevKey;
    if (prevPlanner === undefined) delete process.env.GEMINI_PLANNER_MODEL;
    else process.env.GEMINI_PLANNER_MODEL = prevPlanner;
    if (prevReader === undefined) delete process.env.GEMINI_READER_MODEL;
    else process.env.GEMINI_READER_MODEL = prevReader;
    if (prevFallback === undefined) delete process.env.GEMINI_READER_FALLBACK_MODEL;
    else process.env.GEMINI_READER_FALLBACK_MODEL = prevFallback;
  }
});
