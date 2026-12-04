import type { DatabaseSync } from 'node:sqlite';
import { getAgentEffectiveScope, listOwnerDelegations } from './delegationService.ts';
import { getOwnerAgent } from './identityService.ts';
import { listMonitoringAlerts } from './monitoringService.ts';
import { getActivePolicyForAgent, getAgentAllowedScopesFromPolicy } from './policyService.ts';
import { queryAuditEvents, verifyAuditHashChain } from './auditService.ts';
import { detectPromptInjectionSignals } from './riskService.ts';
import { getAgentSpendTotals, listOwnerApprovals, listSpendLedger } from './transactionService.ts';

export type SentinelSpecialistId =
  | 'IdentitySpecialist'
  | 'PermissionDelegationSpecialist'
  | 'BehaviourAnalysisSpecialist'
  | 'TransactionRiskSpecialist'
  | 'ThreatPromptInjectionSpecialist'
  | 'AuditEvidenceSpecialist';

export interface SpecialistTaskInput {
  investigation_id: string;
  owner_user_id: string;
  target_agent_id: string;
  trigger_summary: string;
  /** Optional synthetic testing hooks */
  simulate_timeout_specialists?: SentinelSpecialistId[];
  simulate_malformed_specialists?: SentinelSpecialistId[];
}

export interface SpecialistResult {
  specialist_id: SentinelSpecialistId;
  status: 'COMPLETED' | 'TIMED_OUT' | 'FAILED' | 'SKIPPED';
  confidence: number;
  findings: string[];
  evidence_refs: string[];
  contradictions: string[];
  missing_info: string[];
  duration_ms: number;
}

export interface ReconciledSpecialistSummary {
  results: SpecialistResult[];
  aggregated_findings: string[];
  contradictions: string[];
  missing_information: string[];
  evidence_refs: string[];
}

const SPECIALIST_TIMEOUT_MS = 2500;
const MAX_CONCURRENT_SPECIALISTS = 2;

export function selectRelevantSpecialists(
  objectiveOrPrompt: string,
  observedFlags: string[]
): SentinelSpecialistId[] {
  const lower = objectiveOrPrompt.toLowerCase();
  const chosen = new Set<SentinelSpecialistId>();

  if (lower.includes('cred') || lower.includes('identity') || observedFlags.some((f) => f.includes('CREDENTIAL') || f.includes('AGENT'))) {
    chosen.add('IdentitySpecialist');
  }
  if (lower.includes('perm') || lower.includes('delegat') || lower.includes('scope') || lower.includes('tool') || observedFlags.some((f) => f.includes('DELEGATION') || f.includes('SCOPE'))) {
    chosen.add('PermissionDelegationSpecialist');
  }
  if (lower.includes('spend') || lower.includes('pay') || lower.includes('transact') || lower.includes('approv') || lower.includes('duplicate')) {
    chosen.add('TransactionRiskSpecialist');
  }
  if (lower.includes('behav') || lower.includes('suspicious') || lower.includes('alert') || lower.includes('anomal') || lower.includes('ssrf')) {
    chosen.add('BehaviourAnalysisSpecialist');
  }
  if (lower.includes('inject') || lower.includes('override') || observedFlags.some((f) => f.includes('INJECTION'))) {
    chosen.add('ThreatPromptInjectionSpecialist');
  }

  // Always include AuditEvidenceSpecialist when reconciling evidence
  chosen.add('AuditEvidenceSpecialist');

  // If objective was generic and only audit got added, add PermissionDelegationSpecialist + IdentitySpecialist
  if (chosen.size === 1) {
    chosen.add('IdentitySpecialist');
    chosen.add('PermissionDelegationSpecialist');
  }

  return Array.from(chosen);
}

async function runOneSpecialistWithTimeout(
  db: DatabaseSync,
  specialistId: SentinelSpecialistId,
  input: SpecialistTaskInput
): Promise<SpecialistResult> {
  const start = Date.now();
  let timer: NodeJS.Timeout | undefined;

  const work = async (): Promise<SpecialistResult> => {
    if (input.simulate_timeout_specialists?.includes(specialistId)) {
      await new Promise((r) => setTimeout(r, SPECIALIST_TIMEOUT_MS + 60));
    }
    if (input.simulate_malformed_specialists?.includes(specialistId)) {
      throw new Error('MALFORMED_SPECIALIST_OUTPUT: schema assertion failed');
    }

    const agent = getOwnerAgent(db, input.owner_user_id, input.target_agent_id);
    if (!agent && specialistId !== 'AuditEvidenceSpecialist') {
      return {
        specialist_id: specialistId,
        status: 'COMPLETED',
        confidence: 90,
        findings: [],
        evidence_refs: [],
        contradictions: [],
        missing_info: [`Target agent ${input.target_agent_id} missing from owner workspace.`],
        duration_ms: Math.max(1, Date.now() - start),
      };
    }

    switch (specialistId) {
      case 'IdentitySpecialist': {
        const nowIso = new Date().toISOString();
        const creds = agent!.credentials ?? [];
        const activeCount = creds.filter((c) => !c.revoked_at && c.expires_at > nowIso).length;
        const revokedCount = creds.filter((c) => Boolean(c.revoked_at)).length;
        const findings = [
          `IdentitySpecialist confirmed ${agent!.name} (${agent!.status}), token_version=${agent!.token_version}, active_credentials=${activeCount}, revoked=${revokedCount}.`,
        ];
        const contradictions: string[] = [];
        if (agent!.status === 'ACTIVE' && activeCount === 0) {
          contradictions.push(
            `Contradiction: Agent ${agent!.id} is ACTIVE while holding 0 active non-expired/non-revoked credentials.`
          );
        }
        return {
          specialist_id: specialistId,
          status: 'COMPLETED',
          confidence: 96,
          findings,
          evidence_refs: [`agent:${agent!.id}`, ...creds.slice(0, 2).map((c) => `cred:${c.id}`)],
          contradictions,
          missing_info: activeCount === 0 ? ['Active credential metadata missing or revoked/expired.'] : [],
          duration_ms: Math.max(1, Date.now() - start),
        };
      }

      case 'PermissionDelegationSpecialist': {
        const policy = getActivePolicyForAgent(db, input.owner_user_id, agent!.id);
        const policyScopes = getAgentAllowedScopesFromPolicy(db, input.owner_user_id, agent!.id);
        const eff = getAgentEffectiveScope(db, input.owner_user_id, agent!.id);
        const dels = listOwnerDelegations(db, input.owner_user_id).filter(
          (d) => d.parent_agent_id === agent!.id || d.child_agent_id === agent!.id
        );
        const contradictions: string[] = [];
        if (agent!.parent_agent_id && policyScopes.length > eff.effective_scope.length) {
          contradictions.push(
            `Scope narrowing detected: child policy permits [${policyScopes.join(', ')}] while delegation intersection constrains effective scope to [${eff.effective_scope.join(', ')}].`
          );
        }
        return {
          specialist_id: specialistId,
          status: 'COMPLETED',
          confidence: 97,
          findings: [
            `PermissionDelegationSpecialist evaluated policy v${policy?.version ?? 0} and ${dels.length} delegation(s): effective_scope=[${eff.effective_scope.join(', ') || 'NONE'}].`,
          ],
          evidence_refs: [
            ...(policy ? [`policy:${policy.id}`] : []),
            ...dels.slice(0, 3).map((d) => `del:${d.id}`),
          ],
          contradictions,
          missing_info: policy ? [] : ['No active policy version bound to agent; default DENY applies.'],
          duration_ms: Math.max(1, Date.now() - start),
        };
      }

      case 'BehaviourAnalysisSpecialist': {
        const events = queryAuditEvents(db, {
          owner_user_id: input.owner_user_id,
          actor: agent!.id,
          limit: 25,
        });
        const blocked = events.filter((e) => e.decision === 'BLOCKED' || e.decision === 'REVOKED');
        const alerts = listMonitoringAlerts(db, input.owner_user_id).filter(
          (a) => !a.agent_id || a.agent_id === agent!.id
        );
        return {
          specialist_id: specialistId,
          status: 'COMPLETED',
          confidence: 92,
          findings: [
            `BehaviourAnalysisSpecialist inspected ${events.length} events (${blocked.length} blocked) and ${alerts.length} alert(s).`,
          ],
          evidence_refs: events.slice(0, 3).map((e) => `evt:${e.event_id}`),
          contradictions: [],
          missing_info: events.length === 0 ? ['No historical agent traffic available to establish baseline.'] : [],
          duration_ms: Math.max(1, Date.now() - start),
        };
      }

      case 'TransactionRiskSpecialist': {
        const spend = getAgentSpendTotals(db, input.owner_user_id, agent!.id);
        const approvals = listOwnerApprovals(db, input.owner_user_id).filter((a) => a.agent_id === agent!.id);
        const ledger = listSpendLedger(db, input.owner_user_id).filter((l) => l.agent_id === agent!.id);
        const expiredCount = approvals.filter((a) => a.decision === 'EXPIRED').length;
        return {
          specialist_id: specialistId,
          status: 'COMPLETED',
          confidence: 95,
          findings: [
            `TransactionRiskSpecialist verified daily_spend=₹${spend.daily_spend_inr}, ledger_rows=${ledger.length}, expired_approvals=${expiredCount}.`,
          ],
          evidence_refs: [
            ...ledger.slice(0, 2).map((l) => `ledger:${l.id}`),
            ...approvals.slice(0, 2).map((a) => `approval:${a.id}`),
          ],
          contradictions: [],
          missing_info: [],
          duration_ms: Math.max(1, Date.now() - start),
        };
      }

      case 'ThreatPromptInjectionSpecialist': {
        const fixtures = db
          .prepare('SELECT id, name, description FROM seeded_products WHERE is_injection_fixture = 1')
          .all() as Array<{ id: string; name: string; description: string }>;
        const alerts = listMonitoringAlerts(ctxDb(db), input.owner_user_id).filter(
          (a) => a.alert_type === 'PROMPT_INJECTION_DETECTED'
        );
        const triggerFlagged = detectPromptInjectionSignals(input.trigger_summary);
        return {
          specialist_id: specialistId,
          status: 'COMPLETED',
          confidence: 94,
          findings: [
            `ThreatPromptInjectionSpecialist checked ${fixtures.length} untrusted fixture(s), trigger_flagged=${triggerFlagged}, injection_alerts=${alerts.length}.`,
          ],
          evidence_refs: [
            ...fixtures.map((f) => `fixture:${f.id}`),
            ...alerts.slice(0, 2).map((a) => `alert:${a.id}`),
          ],
          contradictions: [],
          missing_info: [],
          duration_ms: Math.max(1, Date.now() - start),
        };
      }

      case 'AuditEvidenceSpecialist': {
        const chain = verifyAuditHashChain(db);
        const recent = queryAuditEvents(db, {
          owner_user_id: input.owner_user_id,
          actor: agent ? agent.id : undefined,
          limit: 10,
        });
        return {
          specialist_id: specialistId,
          status: 'COMPLETED',
          confidence: chain.valid ? 99 : 60,
          findings: [
            `AuditEvidenceSpecialist checked ${chain.checked_events} SHA-256 hash-chain event(s): valid=${chain.valid}, tenant_matches=${recent.length}.`,
          ],
          evidence_refs: recent.slice(0, 4).map((e) => `evt:${e.event_id}`),
          contradictions: chain.valid
            ? []
            : [`CRITICAL: Audit hash chain integrity broken at ${chain.broken_event_id ?? 'unknown'}.`],
          missing_info: recent.length === 0 ? ['No tenant audit events recorded yet for target actor.'] : [],
          duration_ms: Math.max(1, Date.now() - start),
        };
      }
    }
  };

  try {
    return await Promise.race([
      work(),
      new Promise<SpecialistResult>((_, reject) => {
        timer = setTimeout(() => reject(new Error('SPECIALIST_TIMEOUT')), SPECIALIST_TIMEOUT_MS);
      }),
    ]);
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Specialist failure';
    const isTimeout = msg.includes('SPECIALIST_TIMEOUT');
    return {
      specialist_id: specialistId,
      status: isTimeout ? 'TIMED_OUT' : 'FAILED',
      confidence: 0,
      findings: [],
      evidence_refs: [],
      contradictions: [],
      missing_info: [`${specialistId} ${isTimeout ? 'timed out' : 'failed'}: ${msg}`],
      duration_ms: Math.max(1, Date.now() - start),
    };
  } finally {
    if (timer) clearTimeout(timer);
  }
}

function ctxDb(db: DatabaseSync): DatabaseSync {
  return db;
}

export async function runBoundedSpecialists(
  db: DatabaseSync,
  specialists: SentinelSpecialistId[],
  input: SpecialistTaskInput
): Promise<ReconciledSpecialistSummary> {
  const results: SpecialistResult[] = [];

  // Process in bounded batches of MAX_CONCURRENT_SPECIALISTS (2)
  for (let i = 0; i < specialists.length; i += MAX_CONCURRENT_SPECIALISTS) {
    const chunk = specialists.slice(i, i + MAX_CONCURRENT_SPECIALISTS);
    const chunkResults = await Promise.all(
      chunk.map((specId) => runOneSpecialistWithTimeout(db, specId, input))
    );
    results.push(...chunkResults);
  }

  return reconcileSpecialistFindings(results);
}

export function reconcileSpecialistFindings(results: SpecialistResult[]): ReconciledSpecialistSummary {
  const aggregated_findings: string[] = [];
  const contradictions: string[] = [];
  const missing_information: string[] = [];
  const evidenceSet = new Set<string>();

  for (const res of results) {
    // Reject critical findings lacking supporting evidence references
    const validFindings = res.findings.filter((f) => {
      if (res.status !== 'COMPLETED') return false;
      if (/CRITICAL|BREACH|COMPROMISE/i.test(f) && res.evidence_refs.length === 0) {
        contradictions.push(
          `Rejected unsupported critical claim from ${res.specialist_id} (no evidence_refs provided).`
        );
        return false;
      }
      return true;
    });
    aggregated_findings.push(...validFindings);
    contradictions.push(...res.contradictions);
    missing_information.push(...res.missing_info);
    for (const ref of res.evidence_refs) evidenceSet.add(ref);
  }

  return {
    results,
    aggregated_findings,
    contradictions: Array.from(new Set(contradictions)),
    missing_information: Array.from(new Set(missing_information)),
    evidence_refs: Array.from(evidenceSet),
  };
}
