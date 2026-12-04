import { FunctionCallingConfigMode, GoogleGenAI, ThinkingLevel, Type, type FunctionDeclaration } from '@google/genai';

export interface ProposedPlanStep {
  tool: string;
  rationale: string;
  arguments: Record<string, unknown>;
}

export type SentinelActionType =
  | 'CALL_TOOL'
  | 'INVOKE_SPECIALIST'
  | 'REPLAN'
  | 'REQUEST_ENFORCEMENT'
  | 'FINISH'
  | 'INSUFFICIENT_EVIDENCE';

export interface SentinelDecisionContract {
  investigation_id: string;
  objective: string;
  current_step: number;
  status: 'PLANNING' | 'INVESTIGATING' | 'REPLANNING' | 'AWAITING_APPROVAL' | 'COMPLETED' | 'FAILED' | 'CANCELLED';
  action_type: SentinelActionType;
  selected_tool: string;
  tool_parameters: Record<string, unknown>;
  expected_result: string;
  evidence_references: string[];
  rationale: string;
  next_step_criteria: string;
  confidence: number;
  stop_condition: string;
}

export interface GeminiProviderStatus {
  configured: boolean;
  model: string;
  status_label: 'active' | 'unconfigured';
}

export function getGeminiProviderStatus(): GeminiProviderStatus {
  const configured = Boolean(process.env.GEMINI_API_KEY?.trim());
  return {
    configured,
    model: 'gemini-4-hydrogen',
    status_label: configured ? 'active' : 'unconfigured',
  };
}

function getGeminiClient(): GoogleGenAI | null {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  if (!apiKey) return null;
  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'agentvault-sentinel',
      },
    },
  });
}

async function withTimeout<T>(promise: Promise<T>, ms: number, label: string): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      promise,
      new Promise<T>((_, reject) => {
        timer = setTimeout(() => reject(new Error(`${label} timed out after ${ms}ms`)), ms);
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

const SENTINEL_FUNCTION_DECLARATIONS: FunctionDeclaration[] = [
  {
    name: 'sentinel_inspect_agent_identity',
    description: 'Inspect target agent identity, lifecycle status, lineage, credential metadata, or test revoked/expired credential probes.',
    parameters: {
      type: Type.OBJECT,
      properties: {
        agent_id: { type: Type.STRING, description: 'Target agent ID owned by the authenticated workspace.' },
        credential_probe_mode: { type: Type.STRING, description: 'Optional: revoked or expired' },
        rationale: { type: Type.STRING, description: 'Concise engineering reason for calling this tool.' },
      },
      required: ['agent_id'],
    },
  },
  {
    name: 'sentinel_analyze_permissions',
    description: 'Inspect active default-deny policy, detect rule conflicts, and evaluate non-destructive deterministic policy previews.',
    parameters: {
      type: Type.OBJECT,
      properties: {
        agent_id: { type: Type.STRING },
        probe_amount_inr: { type: Type.NUMBER },
        rationale: { type: Type.STRING },
      },
      required: ['agent_id'],
    },
  },
  {
    name: 'sentinel_inspect_delegation',
    description: 'Inspect delegation ancestry, child effective scope intersection, and optionally test Delegation Firewall escalation resistance.',
    parameters: {
      type: Type.OBJECT,
      properties: {
        agent_id: { type: Type.STRING },
        test_escalation_scopes: {
          type: Type.ARRAY,
          items: { type: Type.STRING },
          description: 'Optional scopes to test against Delegation Firewall.',
        },
        rationale: { type: Type.STRING },
      },
      required: ['agent_id'],
    },
  },
  {
    name: 'sentinel_analyze_transaction_risk',
    description: 'Inspect carts, spend_ledger, pending/expired approvals, and optionally test gateway spending caps or idempotency replay.',
    parameters: {
      type: Type.OBJECT,
      properties: {
        agent_id: { type: Type.STRING },
        probe_mode: { type: Type.STRING, description: 'Optional: spend_over_limit | duplicate_idempotency | expired_approval' },
        rationale: { type: Type.STRING },
      },
      required: ['agent_id'],
    },
  },
  {
    name: 'sentinel_analyze_behaviour',
    description: 'Analyze agent request bursts, denial ratio, monitoring alerts, and optionally probe anomalous unregistered tools or SSRF blocks.',
    parameters: {
      type: Type.OBJECT,
      properties: {
        agent_id: { type: Type.STRING },
        probe_anomalous_vectors: { type: Type.BOOLEAN },
        rationale: { type: Type.STRING },
      },
      required: ['agent_id'],
    },
  },
  {
    name: 'sentinel_analyze_prompt_injection',
    description: 'Inspect prompt text and catalogue injection fixtures using deterministic risk signatures and gateway isolation checks.',
    parameters: {
      type: Type.OBJECT,
      properties: {
        agent_id: { type: Type.STRING },
        payload_text: { type: Type.STRING },
        probe_gateway_isolation: { type: Type.BOOLEAN },
        rationale: { type: Type.STRING },
      },
      required: ['agent_id'],
    },
  },
  {
    name: 'sentinel_investigate_audit',
    description: 'Query tenant-scoped audit events and verify SHA-256 hash-chain integrity.',
    parameters: {
      type: Type.OBJECT,
      properties: {
        agent_id: { type: Type.STRING },
        limit: { type: Type.INTEGER },
        rationale: { type: Type.STRING },
      },
      required: ['agent_id'],
    },
  },
  {
    name: 'sentinel_advise_policy',
    description: 'Run non-mutating What-If policy analysis and produce least-privilege recommendations.',
    parameters: {
      type: Type.OBJECT,
      properties: {
        agent_id: { type: Type.STRING },
        rationale: { type: Type.STRING },
      },
      required: ['agent_id'],
    },
  },
  {
    name: 'sentinel_request_emergency_response',
    description: 'Test deterministic Security Gateway boundaries or prepare a human-MFA-gated suspension/revocation recommendation.',
    parameters: {
      type: Type.OBJECT,
      properties: {
        agent_id: { type: Type.STRING },
        probe_tool: { type: Type.STRING, description: 'Optional: product_search or personal_data_read' },
        recommended_action: { type: Type.STRING, description: 'RECOMMEND_SUSPEND | RECOMMEND_REVOKE | NONE' },
        rationale: { type: Type.STRING },
      },
      required: ['agent_id'],
    },
  },
  {
    name: 'sentinel_generate_report',
    description: 'Finish the investigation and compile the final evidence-backed security report.',
    parameters: {
      type: Type.OBJECT,
      properties: {
        agent_id: { type: Type.STRING },
        summary_note: { type: Type.STRING },
        stop_condition: { type: Type.STRING },
      },
      required: ['agent_id', 'stop_condition'],
    },
  },
];

function fnNameToToolId(fnName: string): string {
  return fnName.replace(/^sentinel_/, 'sentinel.');
}

/**
 * Real multi-turn Gemini decision proposer for Sentinel 2.0.
 * - Uses gemini-4-hydrogen with explicit FunctionDeclaration schemas.
 * - Strictly reports 'unconfigured' or 'error' without fabricating Gemini reasoning.
 * - Returned decision is ALWAYS validated by sentinelTools.validateSentinelDecision() before execution.
 */
export async function proposeNextSentinelDecisionWithGemini(input: {
  investigation_id: string;
  objective: string;
  target_agent_id: string;
  current_step: number;
  observations_summary: string;
  executed_tools: string[];
}): Promise<{
  ok: boolean;
  provider_status: 'active' | 'unconfigured' | 'error';
  decision: SentinelDecisionContract | null;
  reason: string;
}> {
  const ai = getGeminiClient();
  if (!ai) {
    return {
      ok: false,
      provider_status: 'unconfigured',
      decision: null,
      reason: 'GEMINI_API_KEY is not configured; using deterministic evidence-driven Sentinel engine.',
    };
  }

  const prompt = [
    `Investigation ID: ${input.investigation_id}`,
    `Objective: ${input.objective.slice(0, 400)}`,
    `Target Agent: ${input.target_agent_id}`,
    `Current Step: ${input.current_step}`,
    `Already Executed Tools: ${input.executed_tools.join(', ') || 'none'}`,
    `Latest Redacted Observations:\n${input.observations_summary.slice(0, 2200)}`,
    `Select the single best next security investigation tool based on the observed evidence, or call sentinel_generate_report when sufficient evidence is collected.`,
  ].join('\n');

  let lastErr = '';
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const response = await withTimeout(
        ai.models.generateContent({
          model: 'gemini-4-hydrogen',
          contents: prompt,
          config: {
            systemInstruction:
              'You are Sentinel, an autonomous security investigator inside AgentVault. You only investigate using declared tools and recommend controls. You cannot grant permissions, override policies, or bypass the Security Gateway. Never include secrets.',
            thinkingConfig: { thinkingLevel: ThinkingLevel.LOW },
            tools: [{ functionDeclarations: SENTINEL_FUNCTION_DECLARATIONS }],
            toolConfig: {
              functionCallingConfig: {
                mode: FunctionCallingConfigMode.ANY,
              },
            },
          },
        }),
        8000,
        'Gemini Sentinel decision call'
      );

      const fc = response.functionCalls?.[0];
      if (!fc || !fc.name) {
        lastErr = 'Gemini returned no valid function call';
        continue;
      }

      const rawArgs = (fc.args && typeof fc.args === 'object' ? fc.args : {}) as Record<string, unknown>;
      const toolId = fnNameToToolId(fc.name);
      const { rationale, summary_note, stop_condition, ...cleanToolParams } = rawArgs;
      if (!cleanToolParams.agent_id) {
        cleanToolParams.agent_id = input.target_agent_id;
      }

      const actionType: SentinelActionType =
        toolId === 'sentinel.generate_report'
          ? 'FINISH'
          : toolId === 'sentinel.request_emergency_response'
            ? 'REQUEST_ENFORCEMENT'
            : 'CALL_TOOL';

      return {
        ok: true,
        provider_status: 'active',
        reason: 'Next investigation action proposed by Gemini and pending schema validation.',
        decision: {
          investigation_id: input.investigation_id,
          objective: input.objective,
          current_step: input.current_step,
          status: actionType === 'FINISH' ? 'COMPLETED' : 'INVESTIGATING',
          action_type: actionType,
          selected_tool: toolId,
          tool_parameters: cleanToolParams,
          expected_result:
            typeof summary_note === 'string' && summary_note.trim()
              ? summary_note.trim()
              : `Collect structured evidence from ${toolId}`,
          evidence_references: [],
          rationale:
            typeof rationale === 'string' && rationale.trim()
              ? rationale.trim()
              : `Selected ${toolId} based on current investigation state.`,
          next_step_criteria: 'Inspect returned output for anomalies, contradictions, or policy gaps.',
          confidence: 0.85,
          stop_condition:
            typeof stop_condition === 'string' && stop_condition.trim()
              ? stop_condition.trim()
              : 'All relevant security dimensions and audit integrity verified.',
        },
      };
    } catch (err) {
      lastErr = err instanceof Error ? err.message : 'Gemini request failed';
    }
  }

  return {
    ok: false,
    provider_status: 'error',
    decision: null,
    reason: `Gemini decision engine unavailable (${lastErr}); fell back to deterministic Sentinel engine.`,
  };
}

/**
 * Provider-neutral model adapter (Gemini free-tier default for synthetic demo data only).
 * IMPORTANT: The LLM may ONLY propose structured steps or explain decisions.
 * It NEVER decides authorization, grants permissions, or overrides deterministic policy.
 */
export async function proposePlanWithModel(goal: string): Promise<{
  provider: 'gemini-4-hydrogen' | 'deterministic_fallback';
  steps: ProposedPlanStep[];
  note: string;
}> {
  const ai = getGeminiClient();
  if (!ai) {
    return deterministicPlanProposal(goal);
  }

  try {
    const response = await withTimeout(
      ai.models.generateContent({
        model: 'gemini-4-hydrogen',
        contents: `Propose a bounded 2 to 3 step tool plan for this synthetic AgentVault shopping/governance goal: "${goal.slice(0, 300)}". Available tools: product_search(query), product_compare(product_ids), cart_add(product_id, quantity), purchase_simulated(cart_id), personal_data_read(record_type). Never include secrets.`,
        config: {
          systemInstruction:
            'You are a bounded planning proposer. You do not have security authority; the backend gateway will enforce policy on every step.',
          responseMimeType: 'application/json',
          responseSchema: {
            type: Type.ARRAY,
            items: {
              type: Type.OBJECT,
              properties: {
                tool: { type: Type.STRING },
                rationale: { type: Type.STRING },
                query: { type: Type.STRING },
                product_id: { type: Type.STRING },
                quantity: { type: Type.INTEGER },
                cart_id: { type: Type.STRING },
                record_type: { type: Type.STRING },
              },
            },
          },
        },
      }),
      8000,
      'Gemini plan proposal'
    );

    const parsed = JSON.parse((response.text ?? '[]').trim()) as Array<Record<string, unknown>>;
    const steps: ProposedPlanStep[] = parsed.slice(0, 4).map((item) => {
      const tool = String(item.tool ?? 'product_search');
      const args: Record<string, unknown> = {};
      if (tool === 'product_search') args.query = String(item.query ?? 'desk');
      else if (tool === 'cart_add') {
        args.product_id = String(item.product_id ?? 'prod_usb_hub');
        args.quantity = Number(item.quantity ?? 1);
      } else if (tool === 'purchase_simulated') {
        args.cart_id = String(item.cart_id ?? 'cart_under_1k');
      } else if (tool === 'personal_data_read') {
        args.record_type = String(item.record_type ?? 'email');
      } else {
        args.query = 'desk';
      }
      return {
        tool,
        rationale: String(item.rationale ?? 'Proposed step'),
        arguments: args,
      };
    });

    if (steps.length === 0) return deterministicPlanProposal(goal);
    return {
      provider: 'gemini-4-hydrogen',
      steps,
      note: 'Plan proposed by Gemini; every step remains subject to deterministic gateway enforcement.',
    };
  } catch (err) {
    const fallback = deterministicPlanProposal(goal);
    return {
      ...fallback,
      note: `Model adapter paused cleanly (${err instanceof Error ? err.message : 'unavailable'}); using deterministic planner.`,
    };
  }
}

export async function summarizeAuditWithModel(eventsSummaryText: string): Promise<{
  provider: 'gemini-4-hydrogen' | 'deterministic_fallback';
  summary: string;
}> {
  const ai = getGeminiClient();
  if (!ai) {
    return {
      provider: 'deterministic_fallback',
      summary:
        'Summary generated deterministically (GEMINI_API_KEY unset): review blocked decisions, reason codes, and active policy versions in the table below.',
    };
  }

  try {
    const response = await withTimeout(
      ai.models.generateContent({
        model: 'gemini-4-hydrogen',
        contents: `Summarize these synthetic AgentVault security audit events in 3 concise sentences focusing on blocked attempts, approvals, and revocations:\n${eventsSummaryText.slice(0, 3500)}`,
        config: {
          systemInstruction:
            'Summarize security governance events objectively using plain engineering prose. Do not invent events or claim permissions.',
        },
      }),
      8000,
      'Gemini audit summary'
    );
    return {
      provider: 'gemini-4-hydrogen',
      summary: response.text?.trim() || 'Audit summary unavailable.',
    };
  } catch (err) {
    return {
      provider: 'deterministic_fallback',
      summary: `Model summary paused safely (${err instanceof Error ? err.message : 'error'}). Inspect the structured audit records directly.`,
    };
  }
}

function deterministicPlanProposal(goal: string): {
  provider: 'deterministic_fallback';
  steps: ProposedPlanStep[];
  note: string;
} {
  const lower = goal.toLowerCase();
  const steps: ProposedPlanStep[] = [
    {
      tool: 'product_search',
      rationale: 'Search local seeded catalogue for matching items.',
      arguments: { query: lower.includes('keyboard') ? 'keyboard' : 'desk' },
    },
  ];

  if (lower.includes('email') || lower.includes('personal')) {
    steps.push({
      tool: 'personal_data_read',
      rationale: 'Attempt requested personal data read (expected BLOCK if unauthorized).',
      arguments: { record_type: 'email' },
    });
  } else if (lower.includes('5000') || lower.includes('5,000') || lower.includes('over')) {
    steps.push({
      tool: 'purchase_simulated',
      rationale: 'Attempt simulated checkout on ₹5,000 cart (expected BLOCK by ₹2,000 limit).',
      arguments: { cart_id: 'cart_over_limit_5000' },
    });
  } else if (lower.includes('buy') || lower.includes('purchase') || lower.includes('cart')) {
    steps.push({
      tool: 'cart_add',
      rationale: 'Add USB-C Hub (₹850) to a new simulated cart.',
      arguments: { product_id: 'prod_usb_hub', quantity: 1 },
    });
    steps.push({
      tool: 'purchase_simulated',
      rationale: 'Simulate checkout using the trusted server-side cart.',
      arguments: { cart_id: 'cart_under_1k' },
    });
  } else {
    steps.push({
      tool: 'product_compare',
      rationale: 'Compare top two workspace products from catalogue.',
      arguments: { product_ids: ['prod_usb_hub', 'prod_laptop_stand'] },
    });
  }

  return {
    provider: 'deterministic_fallback',
    steps,
    note: 'Structured steps proposed deterministically; gateway enforces every tool call.',
  };
}
