import { useEffect, useState, type FormEvent } from 'react';
import { GitFork, ShieldAlert } from 'lucide-react';
import { api } from '../../api/client';
import type { AgentItem, DelegationItem } from '../../types/agentvault';
import { StatusLabel } from '../StatusBadge';

interface DelegationViewProps {
  agents: AgentItem[];
  delegations: DelegationItem[];
  onRefresh: () => Promise<void>;
}

const ALL_SCOPES = [
  'catalog:read',
  'cart:write',
  'payment:purchase',
  'email:read',
  'agent:delegate',
  'web:search',
  'web:scrape',
];

export function DelegationView({ agents, delegations, onRefresh }: DelegationViewProps) {
  const activeRoot =
    agents.find((a) => !a.parent_agent_id && a.status === 'ACTIVE') ??
    agents.find((a) => !a.parent_agent_id) ??
    agents[0];
  const activeChild =
    agents.find((a) => a.parent_agent_id === activeRoot?.id && a.status === 'ACTIVE') ??
    agents.find((a) => a.parent_agent_id !== null && a.status === 'ACTIVE') ??
    agents.find((a) => a.id !== activeRoot?.id);

  const [parentId, setParentId] = useState(activeRoot?.id ?? '');
  const [childId, setChildId] = useState(activeChild?.id ?? '');
  const [selectedScopes, setSelectedScopes] = useState<string[]>(['catalog:read']);
  const [purpose, setPurpose] = useState('Bounded catalogue research delegation');
  const [ttlHours, setTtlHours] = useState(24);
  const [resultBanner, setResultBanner] = useState<{ ok: boolean; text: string } | null>(null);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (agents.length === 0) return;
    if (!agents.some((a) => a.id === parentId) && activeRoot) {
      setParentId(activeRoot.id);
    }
    if ((!agents.some((a) => a.id === childId) || childId === parentId) && activeChild) {
      setChildId(activeChild.id);
    }
  }, [agents, parentId, childId, activeRoot, activeChild]);

  const toggleScope = (scope: string) => {
    setSelectedScopes((prev) =>
      prev.includes(scope) ? prev.filter((s) => s !== scope) : [...prev, scope]
    );
  };

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setResultBanner(null);
    try {
      const res = await api.createDelegation({
        parent_agent_id: parentId,
        child_agent_id: childId,
        requested_scopes: selectedScopes,
        purpose,
        ttl_hours: ttlHours,
      });
      setResultBanner({
        ok: true,
        text: `Delegation active: child effective scope = [${res.effective_scope.join(', ')}]`,
      });
      await onRefresh();
    } catch (err) {
      setResultBanner({
        ok: false,
        text: err instanceof Error ? err.message : 'Delegation blocked by firewall',
      });
    } finally {
      setSubmitting(false);
    }
  };

  const handleEscalationTest = async () => {
    const testParentId = activeRoot?.id ?? parentId;
    const testChildId = activeChild?.id ?? childId;
    if (!testParentId || !testChildId) {
      setResultBanner({
        ok: false,
        text: 'Register at least one parent agent and one child agent to run the escalation probe.',
      });
      return;
    }
    setSubmitting(true);
    setResultBanner(null);
    try {
      await api.createDelegation({
        parent_agent_id: testParentId,
        child_agent_id: testChildId,
        requested_scopes: ['catalog:read', 'payment:purchase', 'email:read'],
        purpose: 'Attempt privilege escalation above child task scope',
        ttl_hours: 24,
      });
      setResultBanner({ ok: true, text: 'Delegated' });
      await onRefresh();
    } catch (err) {
      setResultBanner({
        ok: false,
        text: `Blocked by Delegation Firewall (expected): ${err instanceof Error ? err.message : 'Denied'}`,
      });
      await onRefresh();
    } finally {
      setSubmitting(false);
    }
  };

  const parentAgent = agents.find((a) => a.id === parentId);
  const parentScopes = parentAgent?.effective_scope?.effective_scope ?? [];
  const predictedIntersection = selectedScopes.filter((s) => parentScopes.includes(s));

  const rootAgents = agents.filter((a) => !a.parent_agent_id);
  const childAgents = agents.filter((a) => a.parent_agent_id !== null);

  return (
    <div data-tour-id="delegation-firewall" className="space-y-8">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 border-b border-slate-800 pb-4">
        <div>
          <h1 className="text-xl font-semibold text-slate-100">Delegation Firewall &amp; Ancestry Tree</h1>
          <p className="text-sm text-slate-400 mt-1">
            Enforces literal subset intersection:{' '}
            <code className="font-mono text-xs text-cyan-300">
              child_effective = parent_effective ∩ explicit_delegated ∩ child_task_scope
            </code>
            , bounded depth (&le; 3), and cascading revocation.
          </p>
        </div>
        <button
          type="button"
          onClick={handleEscalationTest}
          disabled={submitting}
          className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-rose-200 bg-rose-950/50 border border-rose-500/40 rounded-md hover:bg-rose-900/50 whitespace-nowrap shrink-0"
        >
          <ShieldAlert className="w-3.5 h-3.5" aria-hidden="true" />
          <span>Test Privilege Escalation Block</span>
        </button>
      </div>

      {resultBanner && (
        <div
          className={`px-4 py-3 rounded-md border text-xs ${
            resultBanner.ok
              ? 'bg-emerald-950/50 border-emerald-500/40 text-emerald-200'
              : 'bg-amber-950/50 border-amber-500/40 text-amber-200'
          }`}
        >
          {resultBanner.text}
        </div>
      )}

      {/* Interactive Delegation Ancestry & Authority Tree Visualization */}
      <section aria-label="Delegation Ancestry Tree" className="ops-surface rounded-lg p-6 space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <h2 className="text-base font-semibold text-slate-100">Live Delegation Ancestry &amp; Authority Boundaries</h2>
            <p className="text-xs text-slate-400">
              Visualizes root authority, active child delegations, effective intersected scopes, and cascading revocation state.
            </p>
          </div>
          <span className="font-mono text-xs text-cyan-400 tabular-nums">
            max_depth = 3 · {delegations.filter((d) => d.status === 'ACTIVE').length} active links
          </span>
        </div>

        {rootAgents.length === 0 ? (
          <p className="text-xs text-slate-400">No root agents registered for this owner.</p>
        ) : (
          <div className="space-y-6">
            {rootAgents.map((root) => {
              const rootScopes = root.effective_scope?.effective_scope ?? [];
              const renderChildBranch = (parentNode: AgentItem, branchDepth: number) => {
                if (branchDepth > 3) return null;
                const branchChildren = childAgents.filter((c) => c.parent_agent_id === parentNode.id);
                if (branchChildren.length === 0) return null;
                return (
                  <div className="ml-4 sm:ml-8 pl-4 sm:pl-6 border-l border-slate-700 space-y-3">
                    {branchChildren.map((child) => {
                      const link =
                        delegations.find(
                          (d) => d.parent_agent_id === parentNode.id && d.child_agent_id === child.id && d.status === 'ACTIVE'
                        ) ??
                        delegations.find(
                          (d) => d.parent_agent_id === parentNode.id && d.child_agent_id === child.id
                        );
                      const childScopes = child.effective_scope?.effective_scope ?? [];
                      return (
                        <div key={child.id} className="space-y-3">
                          <div
                            className={`rounded-lg border p-4 flex flex-col md:flex-row md:items-center justify-between gap-3 ${
                              child.status === 'REVOKED'
                                ? 'border-rose-500/40 bg-rose-950/20'
                                : 'border-slate-800 bg-[#090F1E]'
                            }`}
                          >
                            <div className="space-y-1 min-w-0">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="font-mono text-[11px] text-slate-400 tabular-nums">
                                  DEPTH {child.depth} · DELEGATED CHILD
                                </span>
                                <span className="font-semibold text-sm text-slate-100">{child.name}</span>
                                <span className="font-mono text-[11px] text-slate-400">({child.id})</span>
                              </div>
                              <div className="font-mono text-[11px] text-cyan-300">
                                Effective Intersection: [{childScopes.join(', ') || 'NONE (blocked)'}]
                              </div>
                              {link && (
                                <div className="font-mono text-[11px] text-slate-400">
                                  delegation={link.id} · granted=[{link.scope.join(', ')}] · status={link.status}
                                </div>
                              )}
                            </div>
                            <div className="shrink-0">
                              <StatusLabel value={child.status} />
                            </div>
                          </div>
                          {renderChildBranch(child, branchDepth + 1)}
                        </div>
                      );
                    })}
                  </div>
                );
              };

              return (
                <div key={root.id} className="space-y-4">
                  {/* Root Node */}
                  <div className="rounded-lg border border-cyan-500/35 bg-[#070C18] p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                    <div className="space-y-1">
                      <div className="flex items-center gap-2.5">
                        <span className="font-mono text-[11px] text-cyan-400">DEPTH 0 · ROOT</span>
                        <span className="font-semibold text-sm text-slate-100">{root.name}</span>
                        <span className="font-mono text-[11px] text-slate-400">({root.id})</span>
                      </div>
                      <div className="font-mono text-[11px] text-slate-300">
                        Effective Scope: [{rootScopes.join(', ') || 'NONE'}]
                      </div>
                    </div>
                    <StatusLabel value={root.status} />
                  </div>

                  {/* Nested Child & Grandchild Nodes */}
                  {renderChildBranch(root, 1)}
                </div>
              );
            })}
          </div>
        )}
      </section>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <form onSubmit={handleSubmit} className="ops-surface rounded-lg p-6 space-y-4">
          <div className="flex items-center gap-2">
            <GitFork className="w-4 h-4 text-cyan-400" aria-hidden="true" />
            <h2 className="text-base font-semibold text-slate-100">Create Constrained Delegation</h2>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label htmlFor="del-parent" className="block text-xs font-medium text-slate-300 mb-1">
                Parent Agent
              </label>
              <select
                id="del-parent"
                value={parentId}
                onChange={(e) => setParentId(e.target.value)}
                className="w-full px-3 py-2 text-xs border border-slate-700 rounded-md bg-[#070B14] text-slate-100"
              >
                {agents.map((a) => (
                  <option key={a.id} value={a.id}>
                    {a.name} ({a.status})
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label htmlFor="del-child" className="block text-xs font-medium text-slate-300 mb-1">
                Child Agent
              </label>
              <select
                id="del-child"
                value={childId}
                onChange={(e) => setChildId(e.target.value)}
                className="w-full px-3 py-2 text-xs border border-slate-700 rounded-md bg-[#070B14] text-slate-100"
              >
                {agents
                  .filter((a) => a.id !== parentId)
                  .map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.name} ({a.status})
                    </option>
                  ))}
              </select>
            </div>
          </div>

          <div>
            <span className="block text-xs font-medium text-slate-300 mb-2">Requested Delegated Scopes</span>
            <div className="flex flex-wrap gap-2">
              {ALL_SCOPES.map((s) => {
                const active = selectedScopes.includes(s);
                return (
                  <button
                    key={s}
                    type="button"
                    onClick={() => toggleScope(s)}
                    className={`px-2.5 py-1.5 text-xs font-mono rounded-md border transition-colors ${
                      active
                        ? 'bg-blue-600 text-white border-blue-500'
                        : 'bg-[#070B14] text-slate-300 border-slate-700 hover:border-slate-500'
                    }`}
                  >
                    {s}
                  </button>
                );
              })}
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div className="sm:col-span-2">
              <label htmlFor="del-purpose" className="block text-xs font-medium text-slate-300 mb-1">
                Task Purpose
              </label>
              <input
                id="del-purpose"
                type="text"
                required
                value={purpose}
                onChange={(e) => setPurpose(e.target.value)}
                className="w-full px-3 py-2 text-xs border border-slate-700 rounded-md bg-[#070B14] text-slate-100"
              />
            </div>
            <div>
              <label htmlFor="del-ttl" className="block text-xs font-medium text-slate-300 mb-1">
                TTL (hours)
              </label>
              <input
                id="del-ttl"
                type="number"
                min={1}
                max={720}
                value={ttlHours}
                onChange={(e) => setTtlHours(Number(e.target.value))}
                className="w-full px-3 py-2 text-xs font-mono tabular-nums border border-slate-700 rounded-md bg-[#070B14] text-slate-100"
              />
            </div>
          </div>

          <div className="p-3 bg-[#070B14] border border-slate-800 rounded text-xs space-y-1">
            <div className="text-slate-400">
              Parent Effective Scope:{' '}
              <span className="font-mono text-slate-100">{parentScopes.join(', ') || 'NONE'}</span>
            </div>
            <div className="text-slate-400">
              Parent ∩ Requested:{' '}
              <span className="font-mono text-cyan-300">{predictedIntersection.join(', ') || 'NONE'}</span>
            </div>
          </div>

          <button
            type="submit"
            disabled={submitting || selectedScopes.length === 0}
            className="px-4 py-2 text-xs font-medium text-white bg-blue-600 rounded-md hover:bg-blue-500 disabled:opacity-50"
          >
            Issue Constrained Delegation
          </button>
        </form>

        {/* Active & Revoked Delegations Table */}
        <section className="ops-surface rounded-lg overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-800">
            <h2 className="text-base font-semibold text-slate-100">Delegation Records ({delegations.length})</h2>
          </div>
          {delegations.length === 0 ? (
            <div className="p-6 text-sm text-slate-400">No delegations recorded for this owner.</div>
          ) : (
            <div className="divide-y divide-slate-800/80">
              {delegations.map((d) => (
                <div key={d.id} className="px-6 py-4 space-y-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <div className="text-xs font-medium text-slate-100">
                      <span className="font-mono text-cyan-300">{d.parent_agent_id}</span>
                      <span className="mx-2 text-slate-500">→</span>
                      <span className="font-mono text-slate-200">{d.child_agent_id}</span>
                    </div>
                    <StatusLabel value={d.status} />
                  </div>
                  <p className="text-xs text-slate-400">{d.purpose}</p>
                  <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400 tabular-nums">
                    <span>scopes=[{d.scope.join(', ')}]</span>
                    <span>·</span>
                    <span>depth={d.depth}</span>
                    <span>·</span>
                    <span>pol_v{d.source_policy_version}</span>
                    <span>·</span>
                    <span>exp={d.expires_at.slice(0, 10)}</span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}

