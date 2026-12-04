import { useEffect, useState } from 'react';
import { FileCheck2, RefreshCw, Search, ShieldCheck, Sparkles } from 'lucide-react';
import { api } from '../../api/client';
import type { AuditChainVerification, AuditEventItem } from '../../types/agentvault';
import { StatusLabel } from '../StatusBadge';

interface AuditViewProps {
  events: AuditEventItem[];
  integrity: AuditChainVerification | null;
  onFilter: (params: { actor?: string; tool?: string; decision?: string; search?: string }) => Promise<void>;
}

export function AuditView({ events, integrity, onFilter }: AuditViewProps) {
  const [search, setSearch] = useState('');
  const [decision, setDecision] = useState('');
  const [tool, setTool] = useState('');
  const [selectedEvent, setSelectedEvent] = useState<AuditEventItem | null>(null);
  const [aiSummary, setAiSummary] = useState<{ provider: string; summary: string } | null>(null);
  const [summarizing, setSummarizing] = useState(false);
  const [verifiedProof, setVerifiedProof] = useState<AuditChainVerification | null>(integrity);
  const [verifyingChain, setVerifyingChain] = useState(false);

  useEffect(() => {
    setVerifiedProof(integrity);
  }, [integrity]);

  const applyFilter = async () => {
    await onFilter({
      search: search.trim() || undefined,
      decision: decision || undefined,
      tool: tool || undefined,
    });
  };

  const handleSummarize = async () => {
    setSummarizing(true);
    try {
      const res = await api.summarizeAudit();
      setAiSummary(res);
    } finally {
      setSummarizing(false);
    }
  };

  const handleVerifyChain = async () => {
    setVerifyingChain(true);
    try {
      const res = await api.verifyAuditChain();
      setVerifiedProof(res.integrity);
    } finally {
      setVerifyingChain(false);
    }
  };

  const activeProof = verifiedProof ?? integrity;

  return (
    <div data-tour-id="audit-ledger" className="space-y-8">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 border-b border-slate-800 pb-4">
        <div>
          <h1 className="text-xl font-semibold text-slate-100">Audit Centre (Append-Only Event Ledger)</h1>
          <p className="text-sm text-slate-400 mt-1">
            Every gateway decision, policy version, reason code, parent chain, and outcome is recorded with secret redaction and SHA-256 hash chaining.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          <button
            type="button"
            disabled={verifyingChain}
            onClick={() => void handleVerifyChain()}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-cyan-200 bg-cyan-950/60 border border-cyan-500/40 rounded-md hover:bg-cyan-900/60 whitespace-nowrap disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${verifyingChain ? 'animate-spin' : ''}`} aria-hidden="true" />
            <span>{verifyingChain ? 'Verifying Hashes...' : 'Verify Full SHA-256 Chain'}</span>
          </button>
          <button
            type="button"
            disabled={summarizing}
            onClick={handleSummarize}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-slate-200 bg-[#0D1424] border border-slate-700 rounded-md hover:border-slate-500 whitespace-nowrap disabled:opacity-50"
          >
            <Sparkles className="w-3.5 h-3.5 text-cyan-400" aria-hidden="true" />
            <span>{summarizing ? 'Summarizing...' : 'Summarize Recent Events'}</span>
          </button>
        </div>
      </div>

      {/* Cryptographic Hash-Chain Proof Panel */}
      {activeProof && (
        <section aria-label="Audit Hash Chain Proof" className="ops-surface rounded-lg p-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              {activeProof.valid ? (
                <ShieldCheck className="w-4 h-4 text-emerald-400" aria-hidden="true" />
              ) : (
                <FileCheck2 className="w-4 h-4 text-rose-400" aria-hidden="true" />
              )}
              <h2 className="text-sm font-semibold text-slate-100">
                Tamper-Evident SHA-256 Ledger Proof
              </h2>
              <StatusLabel value={activeProof.valid ? 'VERIFIED' : 'BROKEN'} />
            </div>
            <span className="font-mono text-[11px] text-slate-400 tabular-nums">
              checked at {activeProof.verified_at.slice(0, 19).replace('T', ' ')} UTC
            </span>
          </div>

          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
            <div className="bg-[#070B14] border border-slate-800 rounded p-3">
              <div className="text-slate-400">Events Audited</div>
              <div className="font-mono text-sm font-semibold text-slate-100 mt-0.5 tabular-nums">
                {activeProof.checked_events}
              </div>
            </div>
            <div className="bg-[#070B14] border border-slate-800 rounded p-3">
              <div className="text-slate-400">SHA-256 Recomputed</div>
              <div className="font-mono text-sm font-semibold text-cyan-300 mt-0.5 tabular-nums">
                {activeProof.hashes_recomputed}
              </div>
            </div>
            <div className="bg-[#070B14] border border-slate-800 rounded p-3">
              <div className="text-slate-400">Genesis Anchor</div>
              <div className="font-mono text-sm font-semibold text-emerald-400 mt-0.5">
                {activeProof.genesis_valid ? '0000... VALID' : 'INVALID'}
              </div>
            </div>
            <div className="bg-[#070B14] border border-slate-800 rounded p-3">
              <div className="text-slate-400">Chain Link Integrity</div>
              <div className="font-mono text-sm font-semibold text-emerald-400 mt-0.5">
                {activeProof.chain_links_valid ? 'UNBROKEN' : 'TAMPERED'}
              </div>
            </div>
          </div>

          {activeProof.head_hash && (
            <div className="font-mono text-[11px] text-slate-400 break-all">
              head_event_hash: <span className="text-cyan-300">{activeProof.head_hash}</span>
            </div>
          )}
          {activeProof.failure_reason && (
            <div className="font-mono text-xs text-rose-300">
              failure: {activeProof.failure_reason} (event: {activeProof.broken_event_id})
            </div>
          )}
        </section>
      )}

      {aiSummary && (
        <div className="ops-surface border-cyan-500/40 rounded-lg p-5 space-y-1">
          <div className="text-xs font-mono text-cyan-400">Audit Summary ({aiSummary.provider})</div>
          <p className="text-sm text-slate-200">{aiSummary.summary}</p>
        </div>
      )}

      {/* Filter Bar */}
      <div className="ops-surface rounded-lg p-4 flex flex-wrap items-end gap-3">
        <div className="flex-1 min-w-[200px]">
          <label htmlFor="aud-search" className="block text-xs font-medium text-slate-300 mb-1">
            Search Request ID, Actor, Reason, or Summary
          </label>
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-2.5" aria-hidden="true" />
            <input
              id="aud-search"
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="e.g. LIMIT_EXCEEDED or req_"
              className="w-full pl-8 pr-3 py-2 text-xs border border-slate-700 rounded-md bg-[#070B14] text-slate-100 placeholder:text-slate-500"
            />
          </div>
        </div>
        <div>
          <label htmlFor="aud-decision" className="block text-xs font-medium text-slate-300 mb-1">
            Decision
          </label>
          <select
            id="aud-decision"
            value={decision}
            onChange={(e) => setDecision(e.target.value)}
            className="px-3 py-2 text-xs border border-slate-700 rounded-md bg-[#070B14] text-slate-100"
          >
            <option value="">All Decisions</option>
            <option value="EXECUTED">EXECUTED</option>
            <option value="BLOCKED">BLOCKED</option>
            <option value="APPROVAL_REQUIRED">APPROVAL_REQUIRED</option>
            <option value="REVOKED">REVOKED</option>
          </select>
        </div>
        <div>
          <label htmlFor="aud-tool" className="block text-xs font-medium text-slate-300 mb-1">
            Tool
          </label>
          <select
            id="aud-tool"
            value={tool}
            onChange={(e) => setTool(e.target.value)}
            className="px-3 py-2 text-xs border border-slate-700 rounded-md bg-[#070B14] text-slate-100"
          >
            <option value="">All Tools</option>
            <option value="product_search">product_search</option>
            <option value="product_compare">product_compare</option>
            <option value="cart_add">cart_add</option>
            <option value="purchase_simulated">purchase_simulated</option>
            <option value="personal_data_read">personal_data_read</option>
            <option value="agent_delegate">agent_delegate</option>
            <option value="kill_switch">kill_switch</option>
          </select>
        </div>
        <button
          type="button"
          onClick={() => void applyFilter()}
          className="px-4 py-2 text-xs font-medium text-white bg-blue-600 rounded-md hover:bg-blue-500 whitespace-nowrap"
        >
          Apply Filters
        </button>
      </div>

      {/* Audit Table */}
      <section className="ops-surface rounded-lg overflow-hidden">
        <div className="px-6 py-3.5 border-b border-slate-800 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-100">Audit Event Ledger ({events.length})</h2>
        </div>
        {events.length === 0 ? (
          <div className="p-8 text-center text-sm text-slate-400">No audit events match the active filters.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 bg-[#070B14] text-slate-400">
                  <th className="py-2.5 px-4 font-medium">Seq / Timestamp</th>
                  <th className="py-2.5 px-4 font-medium">Actor</th>
                  <th className="py-2.5 px-4 font-medium">Tool · Resource:Action</th>
                  <th className="py-2.5 px-4 font-medium">Decision</th>
                  <th className="py-2.5 px-4 font-medium">Reason Code</th>
                  <th className="py-2.5 px-4 font-medium">Channel</th>
                  <th className="py-2.5 px-4 font-medium text-right">Detail</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {events.map((e) => (
                  <tr key={e.event_id} className="hover:bg-slate-800/35">
                    <td className="py-2.5 px-4 font-mono text-slate-300 tabular-nums whitespace-nowrap">
                      #{e.seq} · {e.timestamp.slice(0, 10)} {e.timestamp.slice(11, 19)}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-slate-100">{e.actor}</td>
                    <td className="py-2.5 px-4 font-mono text-cyan-300">
                      {e.tool} ({e.resource}:{e.action})
                    </td>
                    <td className="py-2.5 px-4">
                      <StatusLabel value={e.decision} />
                    </td>
                    <td className="py-2.5 px-4 font-mono text-slate-200">{e.reason_code}</td>
                    <td className="py-2.5 px-4 font-mono text-slate-400">{e.channel}</td>
                    <td className="py-2.5 px-4 text-right">
                      <button
                        type="button"
                        onClick={() => setSelectedEvent(selectedEvent?.event_id === e.event_id ? null : e)}
                        className="text-xs font-medium text-cyan-400 hover:underline whitespace-nowrap"
                      >
                        {selectedEvent?.event_id === e.event_id ? 'Hide' : 'Inspect'}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {selectedEvent && (
        <section className="bg-[#050811] border border-cyan-500/40 text-slate-100 rounded-lg p-6 space-y-2 text-xs">
          <div className="flex items-center justify-between">
            <h3 className="font-semibold text-sm text-cyan-300">Audit Event Inspection ({selectedEvent.event_id})</h3>
            <button
              type="button"
              onClick={() => setSelectedEvent(null)}
              className="text-xs text-slate-400 hover:text-white"
            >
              Close
            </button>
          </div>
          <p className="text-slate-200">{selectedEvent.result_summary}</p>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2 pt-2 font-mono text-[11px] text-slate-400">
            <div>request_id: {selectedEvent.request_id}</div>
            <div>timestamp: {selectedEvent.timestamp}</div>
            <div>policy_version: {selectedEvent.policy_version ?? 'N/A'}</div>
            <div>execution_status: {selectedEvent.execution_status}</div>
            <div className="md:col-span-2">parent_chain: {JSON.stringify(selectedEvent.parent_chain)}</div>
            <div className="md:col-span-2 truncate">previous_hash: {selectedEvent.previous_hash}</div>
            <div className="md:col-span-2 truncate text-cyan-300">event_hash: {selectedEvent.event_hash}</div>
          </div>
        </section>
      )}
    </div>
  );
}

