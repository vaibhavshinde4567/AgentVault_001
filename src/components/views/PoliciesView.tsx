import { useEffect, useState, type FormEvent } from 'react';
import { FlaskConical, Plus, ShieldCheck } from 'lucide-react';
import { api } from '../../api/client';
import type { AgentItem, PolicyItem, PolicySimulationResult } from '../../types/agentvault';
import { StatusLabel } from '../StatusBadge';

interface PoliciesViewProps {
  agents: AgentItem[];
  policies: PolicyItem[];
  onRefresh: () => Promise<void>;
}

export function PoliciesView({ agents, policies, onRefresh }: PoliciesViewProps) {
  const defaultAgentId = agents.find((a) => !a.parent_agent_id && a.status === 'ACTIVE')?.id ?? agents[0]?.id ?? '';
  const [evalAgentId, setEvalAgentId] = useState(defaultAgentId);
  const [evalResource, setEvalResource] = useState('payment');
  const [evalAction, setEvalAction] = useState('purchase');
  const [evalAmount, setEvalAmount] = useState<number>(5000);
  const [evalMerchant, setEvalMerchant] = useState('TechCraft Store');
  const [evalResult, setEvalResult] = useState<{
    decision: string;
    reason_code: string;
    policy_version: number | null;
    message: string;
  } | null>(null);

  const [targetAgentId, setTargetAgentId] = useState(defaultAgentId);
  const [policyName, setPolicyName] = useState('Custom Tightened Guardrail');
  const [ruleResource, setRuleResource] = useState('catalog');
  const [ruleAction, setRuleAction] = useState('read');
  const [ruleEffect, setRuleEffect] = useState<'ALLOW' | 'DENY' | 'APPROVAL_REQUIRED'>('ALLOW');
  const [ruleMaxAmount, setRuleMaxAmount] = useState<string>('2000');
  const [ruleApprovalAbove, setRuleApprovalAbove] = useState<string>('1000');
  const [publishError, setPublishError] = useState<string | null>(null);
  const [publishing, setPublishing] = useState(false);

  // Read-only Policy Simulator & What-If Security Analysis
  const [simAgentId, setSimAgentId] = useState(defaultAgentId);
  const [simResource, setSimResource] = useState('payment');
  const [simAction, setSimAction] = useState('purchase');
  const [simEffect, setSimEffect] = useState<'ALLOW' | 'DENY' | 'APPROVAL_REQUIRED'>('ALLOW');
  const [simMaxAmount, setSimMaxAmount] = useState('6000');
  const [simApprovalAbove, setSimApprovalAbove] = useState('1000');
  const [simWhatIfScope, setSimWhatIfScope] = useState('payment:purchase');
  const [simulating, setSimulating] = useState(false);
  const [simError, setSimError] = useState<string | null>(null);
  const [simResult, setSimResult] = useState<PolicySimulationResult | null>(null);

  useEffect(() => {
    if (agents.length === 0) return;
    const preferred =
      agents.find((a) => !a.parent_agent_id && a.status === 'ACTIVE')?.id ?? agents[0].id;
    if (!agents.some((a) => a.id === evalAgentId)) setEvalAgentId(preferred);
    if (!agents.some((a) => a.id === targetAgentId)) setTargetAgentId(preferred);
    if (!agents.some((a) => a.id === simAgentId)) setSimAgentId(preferred);
  }, [agents, evalAgentId, targetAgentId, simAgentId]);

  const handlePreview = async (e: FormEvent) => {
    e.preventDefault();
    const res = await api.evaluatePolicyPreview({
      agent_id: evalAgentId,
      resource: evalResource,
      action: evalAction,
      amount_inr: evalResource === 'payment' ? evalAmount : undefined,
      merchant: evalResource === 'payment' || evalResource === 'cart' ? evalMerchant : undefined,
    });
    setEvalResult(res.evaluation);
  };

  const handleSimulateWhatIf = async (e: FormEvent) => {
    e.preventDefault();
    setSimulating(true);
    setSimError(null);
    try {
      const constraints: Record<string, unknown> = {};
      if (simResource === 'payment') {
        if (simMaxAmount) constraints.max_amount = Number(simMaxAmount);
        if (simApprovalAbove) constraints.require_approval_above = Number(simApprovalAbove);
        constraints.max_daily_amount = 5000;
        constraints.allowed_merchants = ['TechCraft Store', 'KeyWorks Direct', 'DeskLab Supply'];
      }
      const res = await api.simulatePolicyWhatIf({
        agent_id: simAgentId,
        proposed_rules: [
          {
            resource: simResource.trim(),
            action: simAction.trim(),
            effect: simEffect,
            constraints,
            priority: simEffect === 'DENY' ? 10 : 90,
          },
        ],
        what_if_grant_scope: simWhatIfScope.trim() || undefined,
      });
      setSimResult(res.simulation);
    } catch (err) {
      setSimError(err instanceof Error ? err.message : 'Policy simulation failed');
    } finally {
      setSimulating(false);
    }
  };

  const handlePublishRule = async (e: FormEvent) => {
    e.preventDefault();
    setPublishing(true);
    setPublishError(null);
    try {
      const existingActive = policies.find(
        (p) => p.subject_agent_id === targetAgentId && p.status === 'ACTIVE'
      );
      const existingRules =
        existingActive?.rules.map((r) => ({
          resource: r.resource,
          action: r.action,
          effect: r.effect,
          constraints: r.constraints,
          priority: r.priority,
        })) ?? [];

      const constraints: Record<string, unknown> = {};
      if (ruleResource === 'payment' && ruleMaxAmount) {
        constraints.max_amount = Number(ruleMaxAmount);
        constraints.max_daily_amount = 5000;
        constraints.allowed_merchants = ['TechCraft Store', 'KeyWorks Direct', 'DeskLab Supply'];
      }
      if (ruleResource === 'payment' && ruleApprovalAbove) {
        constraints.require_approval_above = Number(ruleApprovalAbove);
      }

      const nextRules = [
        {
          resource: ruleResource,
          action: ruleAction,
          effect: ruleEffect,
          constraints,
          priority: ruleEffect === 'DENY' ? 10 : 90,
        },
        ...existingRules.filter((r) => !(r.resource === ruleResource && r.action === ruleAction)),
      ];

      await api.publishPolicy({
        subject_agent_id: targetAgentId,
        name: policyName,
        rules: nextRules,
      });
      await onRefresh();
    } catch (err) {
      setPublishError(err instanceof Error ? err.message : 'Failed to publish policy version');
    } finally {
      setPublishing(false);
    }
  };

  return (
    <div data-tour-id="policies-rules" className="space-y-8">
      <div className="border-b border-slate-800 pb-4">
        <h1 className="text-xl font-semibold text-slate-100">Permission Centre (Default-Deny Policy Engine)</h1>
        <p className="text-sm text-slate-400 mt-1">
          All policies default to <code className="font-mono text-rose-300">DENY</code>. Explicit{' '}
          <code className="font-mono text-rose-300">DENY</code> rules override{' '}
          <code className="font-mono text-emerald-300">ALLOW</code>, and wildcard scopes are rejected by default.
        </p>
      </div>

      {/* Policy Dry-Run Evaluator + Publish New Version */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <form onSubmit={handlePreview} className="ops-surface rounded-lg p-6 space-y-4">
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-cyan-400" aria-hidden="true" />
            <h2 className="text-base font-semibold text-slate-100">Deterministic Policy Evaluator</h2>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div>
              <label htmlFor="eval-agent" className="block text-xs font-medium text-slate-300 mb-1">
                Agent
              </label>
              <select
                id="eval-agent"
                value={evalAgentId}
                onChange={(e) => setEvalAgentId(e.target.value)}
                className="w-full px-3 py-2 text-xs border border-slate-700 rounded-md bg-[#070B14] text-slate-100"
              >
                {agents.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.name}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="eval-resource" className="block text-xs font-medium text-slate-300 mb-1">
                Resource
              </label>
              <select
                id="eval-resource"
                value={evalResource}
                onChange={(e) => setEvalResource(e.target.value)}
                className="w-full px-3 py-2 text-xs border border-slate-700 rounded-md bg-[#070B14] text-slate-100"
              >
                <option value="catalog">catalog</option>
                <option value="cart">cart</option>
                <option value="payment">payment</option>
                <option value="email">email</option>
                <option value="profile">profile</option>
                <option value="agent">agent</option>
                <option value="web">web</option>
              </select>
            </div>
            <div>
              <label htmlFor="eval-action" className="block text-xs font-medium text-slate-300 mb-1">
                Action
              </label>
              <select
                id="eval-action"
                value={evalAction}
                onChange={(e) => setEvalAction(e.target.value)}
                className="w-full px-3 py-2 text-xs border border-slate-700 rounded-md bg-[#070B14] text-slate-100"
              >
                <option value="read">read</option>
                <option value="write">write</option>
                <option value="purchase">purchase</option>
                <option value="delegate">delegate</option>
                <option value="search">search</option>
                <option value="scrape">scrape</option>
              </select>
            </div>
          </div>

          {evalResource === 'payment' && (
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label htmlFor="eval-amount" className="block text-xs font-medium text-slate-300 mb-1">
                  Amount (INR)
                </label>
                <input
                  id="eval-amount"
                  type="number"
                  value={evalAmount}
                  onChange={(e) => setEvalAmount(Number(e.target.value))}
                  className="w-full px-3 py-2 text-xs font-mono tabular-nums border border-slate-700 rounded-md bg-[#070B14] text-slate-100"
                />
              </div>
              <div>
                <label htmlFor="eval-merchant" className="block text-xs font-medium text-slate-300 mb-1">
                  Merchant
                </label>
                <input
                  id="eval-merchant"
                  type="text"
                  value={evalMerchant}
                  onChange={(e) => setEvalMerchant(e.target.value)}
                  className="w-full px-3 py-2 text-xs border border-slate-700 rounded-md bg-[#070B14] text-slate-100"
                />
              </div>
            </div>
          )}

          <button
            type="submit"
            className="px-4 py-2 text-xs font-medium text-white bg-blue-600 rounded-md hover:bg-blue-500 transition-colors"
          >
            Evaluate Policy Decision
          </button>

          {evalResult && (
            <div className="p-4 bg-[#070B14] border border-slate-800 rounded-md space-y-1.5">
              <div className="flex items-center justify-between">
                <StatusLabel value={evalResult.decision} />
                <span className="font-mono text-xs text-cyan-300">
                  {evalResult.reason_code} · v{evalResult.policy_version ?? 0}
                </span>
              </div>
              <p className="text-xs text-slate-300">{evalResult.message}</p>
            </div>
          )}
        </form>

        <form onSubmit={handlePublishRule} className="ops-surface rounded-lg p-6 space-y-4">
          <h2 className="text-base font-semibold text-slate-100">Publish Versioned Policy Update</h2>
          {publishError && (
            <div className="p-3 bg-rose-950/60 border border-rose-500/40 rounded text-xs text-rose-200">
              {publishError}
            </div>
          )}
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label htmlFor="pol-agent" className="block text-xs font-medium text-slate-300 mb-1">
                Subject Agent
              </label>
              <select
                id="pol-agent"
                value={targetAgentId}
                onChange={(e) => setTargetAgentId(e.target.value)}
                className="w-full px-3 py-2 text-xs border border-slate-700 rounded-md bg-[#070B14] text-slate-100"
              >
                {agents.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.name}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="pol-name" className="block text-xs font-medium text-slate-300 mb-1">
                Policy Version Label
              </label>
              <input
                id="pol-name"
                type="text"
                required
                value={policyName}
                onChange={(e) => setPolicyName(e.target.value)}
                className="w-full px-3 py-2 text-xs border border-slate-700 rounded-md bg-[#070B14] text-slate-100"
              />
            </div>
          </div>

          <div className="grid grid-cols-3 gap-3">
            <div>
              <label htmlFor="rule-res" className="block text-xs font-medium text-slate-300 mb-1">
                Resource
              </label>
              <input
                id="rule-res"
                type="text"
                required
                value={ruleResource}
                onChange={(e) => setRuleResource(e.target.value)}
                className="w-full px-3 py-2 text-xs font-mono border border-slate-700 rounded-md bg-[#070B14] text-slate-100"
              />
            </div>
            <div>
              <label htmlFor="rule-act" className="block text-xs font-medium text-slate-300 mb-1">
                Action
              </label>
              <input
                id="rule-act"
                type="text"
                required
                value={ruleAction}
                onChange={(e) => setRuleAction(e.target.value)}
                className="w-full px-3 py-2 text-xs font-mono border border-slate-700 rounded-md bg-[#070B14] text-slate-100"
              />
            </div>
            <div>
              <label htmlFor="rule-eff" className="block text-xs font-medium text-slate-300 mb-1">
                Effect
              </label>
              <select
                id="rule-eff"
                value={ruleEffect}
                onChange={(e) => setRuleEffect(e.target.value as 'ALLOW' | 'DENY' | 'APPROVAL_REQUIRED')}
                className="w-full px-3 py-2 text-xs border border-slate-700 rounded-md bg-[#070B14] text-slate-100"
              >
                <option value="ALLOW">ALLOW</option>
                <option value="APPROVAL_REQUIRED">APPROVAL_REQUIRED</option>
                <option value="DENY">DENY</option>
              </select>
            </div>
          </div>

          {ruleResource === 'payment' && (
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label htmlFor="rule-max" className="block text-xs font-medium text-slate-300 mb-1">
                  Max Per-Tx (₹)
                </label>
                <input
                  id="rule-max"
                  type="number"
                  value={ruleMaxAmount}
                  onChange={(e) => setRuleMaxAmount(e.target.value)}
                  className="w-full px-3 py-2 text-xs font-mono tabular-nums border border-slate-700 rounded-md bg-[#070B14] text-slate-100"
                />
              </div>
              <div>
                <label htmlFor="rule-app" className="block text-xs font-medium text-slate-300 mb-1">
                  Approval Above (₹)
                </label>
                <input
                  id="rule-app"
                  type="number"
                  value={ruleApprovalAbove}
                  onChange={(e) => setRuleApprovalAbove(e.target.value)}
                  className="w-full px-3 py-2 text-xs font-mono tabular-nums border border-slate-700 rounded-md bg-[#070B14] text-slate-100"
                />
              </div>
            </div>
          )}

          <button
            type="submit"
            disabled={publishing}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-slate-200 bg-[#0D1424] border border-slate-700 rounded-md hover:border-slate-500 disabled:opacity-50"
          >
            <Plus className="w-3.5 h-3.5" aria-hidden="true" />
            <span>{publishing ? 'Publishing...' : 'Publish New Policy Version'}</span>
          </button>
        </form>
      </div>

      {/* Security Policy Simulator & What-If Analysis (Strictly Read-Only) */}
      <section className="ops-surface rounded-lg p-6 space-y-5 border border-cyan-500/35">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <div className="flex items-center gap-2">
              <FlaskConical className="w-4 h-4 text-cyan-400" aria-hidden="true" />
              <h2 className="text-base font-semibold text-slate-100">
                Security Policy Simulator &amp; What-If Analysis
              </h2>
            </div>
            <p className="text-xs text-slate-400 mt-1">
              Test hypothetical rules and delegation grants without modifying active security policies or granting permissions.
            </p>
          </div>
          <span className="font-mono text-xs text-cyan-400">POST /v1/policies/simulate (Read-Only)</span>
        </div>

        <form onSubmit={handleSimulateWhatIf} className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3 items-end">
          <div>
            <label htmlFor="sim-agent" className="block text-xs font-medium text-slate-300 mb-1">
              Target Agent
            </label>
            <select
              id="sim-agent"
              value={simAgentId}
              onChange={(e) => setSimAgentId(e.target.value)}
              className="w-full px-3 py-2 text-xs border border-slate-700 rounded-md bg-[#070B14] text-slate-100"
            >
              {agents.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.name}
                </option>
              ))}
            </select>
          </div>
          <div>
            <label htmlFor="sim-resource" className="block text-xs font-medium text-slate-300 mb-1">
              Hypothetical Resource
            </label>
            <input
              id="sim-resource"
              type="text"
              required
              value={simResource}
              onChange={(e) => setSimResource(e.target.value)}
              className="w-full px-3 py-2 text-xs font-mono border border-slate-700 rounded-md bg-[#070B14] text-slate-100"
            />
          </div>
          <div>
            <label htmlFor="sim-action" className="block text-xs font-medium text-slate-300 mb-1">
              Hypothetical Action
            </label>
            <input
              id="sim-action"
              type="text"
              required
              value={simAction}
              onChange={(e) => setSimAction(e.target.value)}
              className="w-full px-3 py-2 text-xs font-mono border border-slate-700 rounded-md bg-[#070B14] text-slate-100"
            />
          </div>
          <div>
            <label htmlFor="sim-effect" className="block text-xs font-medium text-slate-300 mb-1">
              Proposed Effect
            </label>
            <select
              id="sim-effect"
              value={simEffect}
              onChange={(e) => setSimEffect(e.target.value as 'ALLOW' | 'DENY' | 'APPROVAL_REQUIRED')}
              className="w-full px-3 py-2 text-xs border border-slate-700 rounded-md bg-[#070B14] text-slate-100"
            >
              <option value="ALLOW">ALLOW</option>
              <option value="APPROVAL_REQUIRED">APPROVAL_REQUIRED</option>
              <option value="DENY">DENY</option>
            </select>
          </div>
          <div>
            <label htmlFor="sim-whatif-scope" className="block text-xs font-medium text-slate-300 mb-1">
              What-If Grant Scope
            </label>
            <input
              id="sim-whatif-scope"
              type="text"
              value={simWhatIfScope}
              onChange={(e) => setSimWhatIfScope(e.target.value)}
              placeholder="e.g. payment:purchase"
              className="w-full px-3 py-2 text-xs font-mono border border-slate-700 rounded-md bg-[#070B14] text-slate-100"
            />
          </div>
          <div>
            <button
              type="submit"
              disabled={simulating}
              className="w-full px-4 py-2 text-xs font-medium text-white bg-blue-600 rounded-md hover:bg-blue-500 disabled:opacity-50 whitespace-nowrap"
            >
              {simulating ? 'Simulating...' : 'Run What-If Simulation'}
            </button>
          </div>
        </form>

        {simResource === 'payment' && (
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 max-w-md">
            <div>
              <label htmlFor="sim-max-amt" className="block text-xs font-medium text-slate-300 mb-1">
                Simulated Max Per-Tx (₹)
              </label>
              <input
                id="sim-max-amt"
                type="number"
                value={simMaxAmount}
                onChange={(e) => setSimMaxAmount(e.target.value)}
                className="w-full px-3 py-2 text-xs font-mono tabular-nums border border-slate-700 rounded-md bg-[#070B14] text-slate-100"
              />
            </div>
            <div>
              <label htmlFor="sim-app-amt" className="block text-xs font-medium text-slate-300 mb-1">
                Simulated Approval Threshold (₹)
              </label>
              <input
                id="sim-app-amt"
                type="number"
                value={simApprovalAbove}
                onChange={(e) => setSimApprovalAbove(e.target.value)}
                className="w-full px-3 py-2 text-xs font-mono tabular-nums border border-slate-700 rounded-md bg-[#070B14] text-slate-100"
              />
            </div>
          </div>
        )}

        {simError && (
          <div className="p-3 bg-rose-950/60 border border-rose-500/40 rounded text-xs text-rose-200">
            {simError}
          </div>
        )}

        {simResult && (
          <div className="space-y-4 pt-3 border-t border-slate-800 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <span className="font-semibold text-slate-100">{simResult.agent_name}</span>
                <span className="font-mono text-slate-400">v{simResult.existing_policy_version ?? 0}</span>
              </div>
              <span className="px-2.5 py-1 rounded bg-emerald-950/60 border border-emerald-500/40 font-mono text-[11px] text-emerald-300">
                Active Policy Mutated: {String(simResult.active_policy_mutated).toUpperCase()}
              </span>
            </div>

            {simResult.what_if_delegation_analysis && (
              <div className="p-3.5 rounded-md bg-[#070B14] border border-slate-800 space-y-1">
                <div className="font-semibold text-cyan-300">
                  What-If Delegation Analysis ({simResult.what_if_delegation_analysis.requested_scope})
                </div>
                <p className="text-slate-200">{simResult.what_if_delegation_analysis.consequence}</p>
                <div className="font-mono text-[11px] text-slate-400">
                  Chain: [{simResult.what_if_delegation_analysis.parent_chain.join(' -> ') || 'root'}] ·
                  Allowed under current chain:{' '}
                  {simResult.what_if_delegation_analysis.allowed_under_current_chain ? 'YES' : 'NO'}
                </div>
              </div>
            )}

            <div className="overflow-x-auto rounded-lg border border-slate-800">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="bg-[#070B14] border-b border-slate-800 text-slate-400">
                    <th className="py-2 px-3 font-medium">Probe Scenario</th>
                    <th className="py-2 px-3 font-medium">Existing Decision</th>
                    <th className="py-2 px-3 font-medium">Proposed Decision</th>
                    <th className="py-2 px-3 font-medium">Security Impact</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {simResult.differences.map((d) => (
                    <tr key={d.probe_label} className={d.changed ? 'bg-amber-950/15' : ''}>
                      <td className="py-2 px-3 font-medium text-slate-100">{d.probe_label}</td>
                      <td className="py-2 px-3">
                        <StatusLabel value={d.existing_decision} />
                      </td>
                      <td className="py-2 px-3">
                        <StatusLabel value={d.proposed_decision} />
                      </td>
                      <td className="py-2 px-3 text-slate-300">{d.security_impact}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div className="p-3.5 rounded-md bg-[#070B14] border border-slate-800 space-y-2">
                <div className="font-semibold text-slate-200">Affected Agents &amp; Effective Scopes</div>
                <div className="space-y-1.5">
                  {simResult.affected_agents.map((ag) => (
                    <div key={ag.agent_id} className="text-[11px] border-b border-slate-800/70 pb-1.5 last:border-0">
                      <div className="font-medium text-slate-100">
                        {ag.name} ({ag.relationship})
                      </div>
                      <div className="font-mono text-slate-400">
                        Current: [{ag.current_effective_scope.join(', ') || 'NONE'}]
                      </div>
                      <div className="font-mono text-cyan-300">
                        Simulated: [{ag.simulated_effective_scope.join(', ') || 'NONE'}]
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              <div className="p-3.5 rounded-md bg-[#070B14] border border-slate-800 space-y-2">
                <div className="font-semibold text-amber-300">Least-Privilege Recommendations</div>
                <ul className="list-disc pl-4 space-y-1 text-slate-300">
                  {simResult.recommendations.map((rec, idx) => (
                    <li key={idx}>{rec}</li>
                  ))}
                </ul>
              </div>
            </div>
          </div>
        )}
      </section>

      {/* Versioned Policies List */}
      <section className="space-y-4">
        <h2 className="text-base font-semibold text-slate-100">Active &amp; Archived Policy Versions</h2>
        {policies.map((pol) => (
          <div key={pol.id} className="ops-surface rounded-lg overflow-hidden">
            <div className="px-6 py-3.5 border-b border-slate-800 flex flex-wrap items-center justify-between gap-2 bg-[#070B14]">
              <div className="flex flex-wrap items-center gap-3 text-xs">
                <span className="font-semibold text-slate-100">{pol.name}</span>
                <span className="text-slate-600">·</span>
                <span className="font-mono text-cyan-400">v{pol.version}</span>
                <span className="text-slate-600">·</span>
                <span className="font-mono text-slate-300">{pol.subject_agent_id}</span>
                <span className="text-slate-600">·</span>
                <span className="font-mono text-rose-300">default={pol.default_effect}</span>
              </div>
              <StatusLabel value={pol.status} />
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400">
                    <th className="py-2 px-4 font-medium">Resource</th>
                    <th className="py-2 px-4 font-medium">Action</th>
                    <th className="py-2 px-4 font-medium">Effect</th>
                    <th className="py-2 px-4 font-medium">Constraints</th>
                    <th className="py-2 px-4 font-medium text-right">Priority</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {pol.rules.map((r) => (
                    <tr key={r.id}>
                      <td className="py-2 px-4 font-mono text-slate-100">{r.resource}</td>
                      <td className="py-2 px-4 font-mono text-cyan-300">{r.action}</td>
                      <td className="py-2 px-4">
                        <StatusLabel value={r.effect} />
                      </td>
                      <td className="py-2 px-4 font-mono text-[11px] text-slate-400">
                        {Object.keys(r.constraints).length ? JSON.stringify(r.constraints) : 'none'}
                      </td>
                      <td className="py-2 px-4 font-mono text-right text-slate-300 tabular-nums">
                        {r.priority}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        ))}
      </section>
    </div>
  );
}
