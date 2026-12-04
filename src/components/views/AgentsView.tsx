import { useState, type FormEvent } from 'react';
import { Copy, KeyRound, PauseCircle, PlayCircle, Plus, RotateCw, ShieldOff } from 'lucide-react';
import { api } from '../../api/client';
import type { AgentItem } from '../../types/agentvault';
import { StatusLabel } from '../StatusBadge';

interface AgentsViewProps {
  agents: AgentItem[];
  onRefresh: () => Promise<void>;
}

export function AgentsView({ agents, onRefresh }: AgentsViewProps) {
  const [name, setName] = useState('');
  const [purpose, setPurpose] = useState('');
  const [parentAgentId, setParentAgentId] = useState('');
  const [ttlHours, setTtlHours] = useState(720);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [oneTimeSecret, setOneTimeSecret] = useState<{
    agentName: string;
    keyPrefix: string;
    rawKey: string;
    copied?: boolean;
  } | null>(null);

  const [exchangeKeyInput, setExchangeKeyInput] = useState('');
  const [exchangedTokenResult, setExchangedTokenResult] = useState<string | null>(null);
  const [exchangeError, setExchangeError] = useState<string | null>(null);

  const handleRegister = async (e: FormEvent) => {
    e.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      const res = await api.registerAgent({
        name,
        purpose,
        parent_agent_id: parentAgentId || null,
        ttl_hours: ttlHours,
      });
      setOneTimeSecret({
        agentName: res.agent.name,
        keyPrefix: res.key_prefix,
        rawKey: res.raw_api_key,
      });
      setName('');
      setPurpose('');
      setParentAgentId('');
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to register agent');
    } finally {
      setSubmitting(false);
    }
  };

  const handleRotate = async (agent: AgentItem) => {
    setError(null);
    try {
      const res = await api.rotateCredential(agent.id);
      setOneTimeSecret({
        agentName: agent.name,
        keyPrefix: res.key_prefix,
        rawKey: res.raw_api_key,
      });
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Rotation failed');
    }
  };

  const handleToggleSuspend = async (agent: AgentItem) => {
    setError(null);
    try {
      const next = agent.status === 'ACTIVE' ? 'SUSPENDED' : 'ACTIVE';
      await api.transitionAgentStatus(agent.id, next);
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Status update failed');
    }
  };

  const handleKillSwitch = async (agent: AgentItem) => {
    setError(null);
    try {
      await api.revokeAgent(agent.id, `Emergency kill switch clicked for ${agent.name}`);
      await onRefresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Revocation failed');
    }
  };

  const handleExchangeToken = async (e: FormEvent) => {
    e.preventDefault();
    setExchangeError(null);
    setExchangedTokenResult(null);
    try {
      const res = await api.exchangeAgentToken(exchangeKeyInput);
      setExchangedTokenResult(
        `Agent: ${res.agent_id} | Version: v${res.token_version} | Expires in: ${res.expires_in}s | Token: ${res.access_token}`
      );
    } catch (err) {
      setExchangeError(err instanceof Error ? err.message : 'Token exchange rejected');
    }
  };

  return (
    <div data-tour-id="agents-registry" className="space-y-8">
      <div className="border-b border-slate-800 pb-4">
        <h1 className="text-xl font-semibold text-slate-100">Agent Management &amp; Credentials</h1>
        <p className="text-sm text-slate-400 mt-1">
          Register parent and child agents, issue high-entropy API keys (hashed at rest; displayed once), rotate credentials, or trigger the cascading emergency kill switch.
        </p>
      </div>

      {error && (
        <div className="px-4 py-3 bg-rose-950/60 border border-rose-500/40 rounded-md text-xs text-rose-200">
          {error}
        </div>
      )}

      {/* One-time raw API key reveal banner */}
      {oneTimeSecret && (
        <div className="bg-[#050811] border border-cyan-500/40 text-slate-100 rounded-lg p-5 space-y-3 ops-focus-glow">
          <div className="flex items-center justify-between gap-4">
            <div>
              <p className="text-xs font-medium text-cyan-400">One-Time Credential Reveal</p>
              <p className="text-sm font-semibold">
                Save this API key for {oneTimeSecret.agentName} now — it will never be shown again.
              </p>
            </div>
            <button
              type="button"
              onClick={() => setOneTimeSecret(null)}
              className="px-3 py-1.5 text-xs font-medium text-slate-300 border border-slate-700 rounded-md hover:bg-slate-800 whitespace-nowrap"
            >
              Dismiss
            </button>
          </div>
          <div className="flex items-center justify-between gap-3 bg-[#090F1E] border border-slate-800 rounded-md px-4 py-2.5">
            <code className="text-xs font-mono text-emerald-300 break-all">{oneTimeSecret.rawKey}</code>
            <button
              type="button"
              onClick={() => {
                void navigator.clipboard.writeText(oneTimeSecret.rawKey);
                setOneTimeSecret({ ...oneTimeSecret, copied: true });
              }}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium bg-slate-800 hover:bg-slate-700 rounded text-white shrink-0"
            >
              <Copy className="w-3.5 h-3.5" aria-hidden="true" />
              <span>{oneTimeSecret.copied ? 'Copied' : 'Copy'}</span>
            </button>
          </div>
        </div>
      )}

      {/* Agent Table */}
      <section className="ops-surface rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-800 flex items-center justify-between">
          <h2 className="text-base font-semibold text-slate-100">Registered Agents ({agents.length})</h2>
        </div>

        {agents.length === 0 ? (
          <div className="p-8 text-center text-sm text-slate-400">
            No agents registered for this owner yet. Use the form below to register one.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 bg-[#070B14] text-slate-400">
                  <th className="py-3 px-4 font-medium">Agent &amp; ID</th>
                  <th className="py-3 px-4 font-medium">Owner / Ancestry</th>
                  <th className="py-3 px-4 font-medium">Credential Prefix</th>
                  <th className="py-3 px-4 font-medium">Effective Scope</th>
                  <th className="py-3 px-4 font-medium">Status</th>
                  <th className="py-3 px-4 font-medium text-right">Controls</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {agents.map((a) => {
                  const activeCred = a.credentials?.find((c) => c.revoked_at === null);
                  const isRevoked = a.status === 'REVOKED';
                  return (
                    <tr key={a.id} className="hover:bg-slate-800/35">
                      <td className="py-3 px-4 align-top">
                        <div className="font-semibold text-slate-100">{a.name}</div>
                        <div className="font-mono text-[11px] text-slate-400">{a.id}</div>
                        <p className="text-slate-400 mt-1 max-w-xs">{a.purpose}</p>
                      </td>
                      <td className="py-3 px-4 align-top space-y-1">
                        <div className="font-mono text-slate-300">{a.owner_user_id}</div>
                        <div className="text-slate-400 tabular-nums">
                          {a.parent_agent_id ? `Parent: ${a.parent_agent_id} (d=${a.depth})` : 'Root Agent (d=0)'}
                        </div>
                        <div className="font-mono text-[11px] text-slate-400 tabular-nums">
                          token_v{a.token_version} · exp {a.expires_at.slice(0, 10)}
                        </div>
                      </td>
                      <td className="py-3 px-4 align-top font-mono text-slate-200">
                        {activeCred ? (
                          <div>
                            <div>{activeCred.key_prefix}***</div>
                            <div className="text-[11px] text-slate-400 tabular-nums">
                              {activeCred.last_used_at
                                ? `last used ${activeCred.last_used_at.slice(0, 16).replace('T', ' ')}`
                                : 'digest stored only'}
                            </div>
                          </div>
                        ) : (
                          <span className="text-rose-400">All keys invalidated</span>
                        )}
                      </td>
                      <td className="py-3 px-4 align-top font-mono text-[11px] text-cyan-300 max-w-[200px]">
                        {a.effective_scope?.effective_scope.length
                          ? a.effective_scope.effective_scope.join(', ')
                          : 'NONE (default-deny)'}
                      </td>
                      <td className="py-3 px-4 align-top">
                        <StatusLabel value={a.status} />
                      </td>
                      <td className="py-3 px-4 align-top text-right">
                        <div className="inline-flex items-center justify-end gap-2">
                          <button
                            type="button"
                            disabled={isRevoked}
                            onClick={() => void handleRotate(a)}
                            aria-label={`Rotate key for ${a.name}`}
                            className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-slate-200 bg-[#0D1424] border border-slate-700 rounded hover:border-slate-500 disabled:opacity-40 whitespace-nowrap"
                          >
                            <RotateCw className="w-3 h-3" aria-hidden="true" />
                            <span>Rotate Key</span>
                          </button>
                          <button
                            type="button"
                            disabled={isRevoked}
                            onClick={() => void handleToggleSuspend(a)}
                            aria-label={`${a.status === 'ACTIVE' ? 'Suspend' : 'Activate'} ${a.name}`}
                            className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-slate-200 bg-[#0D1424] border border-slate-700 rounded hover:border-slate-500 disabled:opacity-40 whitespace-nowrap"
                          >
                            {a.status === 'ACTIVE' ? (
                              <>
                                <PauseCircle className="w-3 h-3" aria-hidden="true" />
                                <span>Suspend</span>
                              </>
                            ) : (
                              <>
                                <PlayCircle className="w-3 h-3" aria-hidden="true" />
                                <span>Activate</span>
                              </>
                            )}
                          </button>
                          <button
                            type="button"
                            disabled={isRevoked}
                            onClick={() => void handleKillSwitch(a)}
                            aria-label={`Revoke ${a.name}`}
                            className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-white bg-rose-600 rounded hover:bg-rose-500 disabled:opacity-40 whitespace-nowrap"
                          >
                            <ShieldOff className="w-3 h-3" aria-hidden="true" />
                            <span>Kill Switch</span>
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Register Agent + Token Exchange */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <form onSubmit={handleRegister} className="ops-surface rounded-lg p-6 space-y-4">
          <h2 className="text-base font-semibold text-slate-100">Register New Agent</h2>
          <p className="text-xs text-slate-400">
            New agents start with a default-deny baseline policy until explicit rules or delegations are granted.
          </p>

          <div>
            <label htmlFor="agent-name" className="block text-xs font-medium text-slate-300 mb-1">
              Agent Name
            </label>
            <input
              id="agent-name"
              type="text"
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="e.g. InventoryAuditor"
              className="w-full px-3 py-2 text-sm border border-slate-700 rounded-md bg-[#070B14] text-slate-100 placeholder:text-slate-500"
            />
          </div>

          <div>
            <label htmlFor="agent-purpose" className="block text-xs font-medium text-slate-300 mb-1">
              Declared Purpose
            </label>
            <input
              id="agent-purpose"
              type="text"
              required
              value={purpose}
              onChange={(e) => setPurpose(e.target.value)}
              placeholder="e.g. Read-only catalogue verification"
              className="w-full px-3 py-2 text-sm border border-slate-700 rounded-md bg-[#070B14] text-slate-100 placeholder:text-slate-500"
            />
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label htmlFor="agent-parent" className="block text-xs font-medium text-slate-300 mb-1">
                Optional Parent Agent
              </label>
              <select
                id="agent-parent"
                value={parentAgentId}
                onChange={(e) => setParentAgentId(e.target.value)}
                className="w-full px-3 py-2 text-sm border border-slate-700 rounded-md bg-[#070B14] text-slate-100"
              >
                <option value="">None (Root Agent)</option>
                {agents
                  .filter((a) => a.status === 'ACTIVE')
                  .map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.name} ({a.id})
                    </option>
                  ))}
              </select>
            </div>

            <div>
              <label htmlFor="agent-ttl" className="block text-xs font-medium text-slate-300 mb-1">
                Expiry TTL (hours)
              </label>
              <input
                id="agent-ttl"
                type="number"
                min={1}
                max={8760}
                value={ttlHours}
                onChange={(e) => setTtlHours(Number(e.target.value))}
                className="w-full px-3 py-2 text-sm border border-slate-700 rounded-md bg-[#070B14] text-slate-100 font-mono tabular-nums"
              />
            </div>
          </div>

          <button
            type="submit"
            disabled={submitting}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-white bg-blue-600 rounded-md hover:bg-blue-500 transition-colors whitespace-nowrap disabled:opacity-50"
          >
            <Plus className="w-3.5 h-3.5" aria-hidden="true" />
            <span>{submitting ? 'Registering...' : 'Register Agent & Issue Key'}</span>
          </button>
        </form>

        <form onSubmit={handleExchangeToken} className="ops-surface rounded-lg p-6 space-y-4">
          <div className="flex items-center gap-2">
            <KeyRound className="w-4 h-4 text-cyan-400" aria-hidden="true" />
            <h2 className="text-base font-semibold text-slate-100">Credential-to-JWT Exchange Tester</h2>
          </div>
          <p className="text-xs text-slate-400">
            Exchange a machine API key (<code className="font-mono text-cyan-300">avk_live_*</code>) via{' '}
            <code className="font-mono text-cyan-300">POST /v1/agents/token</code> for a short-lived scoped gateway JWT.
          </p>

          <div>
            <label htmlFor="exchange-key" className="block text-xs font-medium text-slate-300 mb-1">
              Agent API Key
            </label>
            <input
              id="exchange-key"
              type="password"
              required
              value={exchangeKeyInput}
              onChange={(e) => setExchangeKeyInput(e.target.value)}
              placeholder="Paste newly issued avk_live_... key"
              className="w-full px-3 py-2 text-sm font-mono border border-slate-700 rounded-md bg-[#070B14] text-slate-100 placeholder:text-slate-500"
            />
          </div>

          <button
            type="submit"
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-slate-200 bg-[#0D1424] border border-slate-700 rounded-md hover:border-slate-500 transition-colors whitespace-nowrap"
          >
            <span>Exchange for Scoped JWT</span>
          </button>

          {exchangeError && (
            <div className="p-3 bg-rose-950/60 border border-rose-500/40 rounded text-xs text-rose-200">
              {exchangeError}
            </div>
          )}
          {exchangedTokenResult && (
            <div className="p-3 bg-[#050811] border border-emerald-500/40 text-emerald-300 rounded text-xs font-mono break-all">
              {exchangedTokenResult}
            </div>
          )}
        </form>
      </div>
    </div>
  );
}

