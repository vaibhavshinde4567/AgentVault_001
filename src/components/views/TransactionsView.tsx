import { useEffect, useMemo, useState } from 'react';
import { Check, Play, ShieldAlert, ShoppingCart, X } from 'lucide-react';
import { api } from '../../api/client';
import type {
  AgentItem,
  ApprovalItem,
  CartSummaryItem,
  GatewayResult,
  ProductItem,
  SpendLedgerItem,
} from '../../types/agentvault';
import { StatusLabel } from '../StatusBadge';

interface TransactionsViewProps {
  agents: AgentItem[];
  approvals: ApprovalItem[];
  ledger: SpendLedgerItem[];
  carts: CartSummaryItem[];
  catalogue: ProductItem[];
  onRefresh: () => Promise<void>;
}

const PER_TX_CAP = 2000;
const APPROVAL_THRESHOLD = 1000;
const DAILY_CAP = 5000;
const MONTHLY_CAP = 20000;

export function TransactionsView({
  agents,
  approvals,
  ledger,
  carts,
  catalogue,
  onRefresh,
}: TransactionsViewProps) {
  const buyerAgentId = useMemo(() => {
    const active = agents.filter((a) => a.status === 'ACTIVE');
    return (
      active.find((a) => a.id === 'agt_shopping_parent')?.id ??
      active.find(
        (a) =>
          !a.parent_agent_id &&
          (a.effective_scope?.effective_scope ?? []).includes('payment:purchase')
      )?.id ??
      active.find((a) => (a.effective_scope?.effective_scope ?? []).includes('payment:purchase'))?.id ??
      active[0]?.id ??
      agents[0]?.id ??
      ''
    );
  }, [agents]);

  const openCarts = useMemo(() => carts.filter((c) => c.status === 'OPEN'), [carts]);
  const approvalCart = useMemo(
    () =>
      openCarts.find((c) => c.total_amount_inr > APPROVAL_THRESHOLD && c.total_amount_inr <= PER_TX_CAP) ??
      openCarts[0] ??
      null,
    [openCarts]
  );
  const overLimitCart = useMemo(
    () => openCarts.find((c) => c.total_amount_inr > PER_TX_CAP) ?? openCarts[0] ?? null,
    [openCarts]
  );
  const under1kCart = useMemo(
    () =>
      openCarts.find((c) => c.total_amount_inr > 0 && c.total_amount_inr <= APPROVAL_THRESHOLD) ??
      openCarts[0] ??
      null,
    [openCarts]
  );

  const [selectedCartId, setSelectedCartId] = useState(
    approvalCart?.cart_id ?? carts[0]?.cart_id ?? ''
  );
  const [actionOutput, setActionOutput] = useState<GatewayResult | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (carts.length === 0) {
      setSelectedCartId('');
      return;
    }
    if (!carts.some((c) => c.cart_id === selectedCartId)) {
      setSelectedCartId(approvalCart?.cart_id ?? carts[0].cart_id);
    }
  }, [carts, selectedCartId, approvalCart]);

  const now = new Date();
  const todayUtcStart = `${now.toISOString().slice(0, 10)}T00:00:00.000Z`;
  const monthUtcStart = `${now.toISOString().slice(0, 7)}-01T00:00:00.000Z`;
  const committedEntries = ledger.filter((l) => l.state === 'COMMITTED' || l.state === 'RESERVED');
  const dailyCommittedTotal = committedEntries
    .filter((l) => l.created_at >= todayUtcStart)
    .reduce((acc, l) => acc + l.amount, 0);
  const monthlyCommittedTotal = committedEntries
    .filter((l) => l.created_at >= monthUtcStart)
    .reduce((acc, l) => acc + l.amount, 0);
  const dailyPct = Math.min(Math.round((dailyCommittedTotal / DAILY_CAP) * 100), 100);
  const monthlyPct = Math.min(Math.round((monthlyCommittedTotal / MONTHLY_CAP) * 100), 100);

  const handleCheckout = async (cartId: string, customKey?: string) => {
    if (!buyerAgentId || !cartId) return;
    setBusy(true);
    try {
      const res = await api.workbenchInvoke({
        agent_id: buyerAgentId,
        channel: 'REST',
        tool: 'purchase_simulated',
        arguments: { cart_id: cartId },
        idempotency_key: customKey ?? `ui_checkout_${cartId}_${Date.now()}`,
      });
      setActionOutput(res);
      await onRefresh();
    } catch (err) {
      setActionOutput({
        request_id: 'err',
        status: 'BLOCKED',
        action_status: 'BLOCKED',
        reason_code: 'ERROR',
        message: err instanceof Error ? err.message : 'Checkout failed',
        agent_id: buyerAgentId,
        owner_user_id: '',
        tool: 'purchase_simulated',
        action: 'purchase',
        resource: 'payment',
        policy_version: null,
        risk_flags: [],
        latency_ms: 0,
      });
    } finally {
      setBusy(false);
    }
  };

  const handleIdempotencyTest = async () => {
    const targetCartId = under1kCart?.cart_id;
    if (!buyerAgentId || !targetCartId) return;
    setBusy(true);
    try {
      const fixedKey = `idem_ui_demo_${Date.now()}`;
      await api.workbenchInvoke({
        agent_id: buyerAgentId,
        channel: 'REST',
        tool: 'purchase_simulated',
        arguments: { cart_id: targetCartId },
        idempotency_key: fixedKey,
      });
      const second = await api.workbenchInvoke({
        agent_id: buyerAgentId,
        channel: 'REST',
        tool: 'purchase_simulated',
        arguments: { cart_id: targetCartId },
        idempotency_key: fixedKey,
      });
      setActionOutput(second);
      await onRefresh();
    } finally {
      setBusy(false);
    }
  };

  const handleApproveAndExecute = async (apr: ApprovalItem, autoExecute: boolean) => {
    setBusy(true);
    try {
      const res = await api.approveRequest(apr.id, autoExecute);
      if (res.execution) setActionOutput(res.execution);
      await onRefresh();
    } finally {
      setBusy(false);
    }
  };

  const handleReject = async (apr: ApprovalItem) => {
    setBusy(true);
    try {
      await api.rejectRequest(apr.id);
      await onRefresh();
    } finally {
      setBusy(false);
    }
  };

  const handleTamperReplayTest = async (apr: ApprovalItem) => {
    setBusy(true);
    try {
      const res = await api.executeApprovalWithOptionalTamper(apr.id, {
        override_amount_inr: apr.amount_inr + 500,
        override_merchant: 'TamperedVendor',
      });
      setActionOutput(res.body);
      await onRefresh();
    } finally {
      setBusy(false);
    }
  };

  const handleAddToCart = async (productId: string) => {
    if (!buyerAgentId) return;
    setBusy(true);
    try {
      const res = await api.workbenchInvoke({
        agent_id: buyerAgentId,
        channel: 'REST',
        tool: 'cart_add',
        arguments: { product_id: productId, quantity: 1 },
      });
      setActionOutput(res);
      await onRefresh();
    } finally {
      setBusy(false);
    }
  };

  return (
    <div data-tour-id="transactions-guardian" className="space-y-8">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 border-b border-slate-800 pb-4">
        <div>
          <h1 className="text-xl font-semibold text-slate-100">Transaction Security &amp; Human Approvals</h1>
          <p className="text-sm text-slate-400 mt-1">
            All monetary totals are recomputed server-side from trusted product records. Approvals bind to an exact SHA-256 payload hash, and simulated payments enforce atomic budget locks and idempotency keys.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            disabled={busy || !buyerAgentId || !overLimitCart}
            onClick={() => overLimitCart && void handleCheckout(overLimitCart.cart_id)}
            className="px-3 py-2 text-xs font-medium text-rose-200 bg-rose-950/50 border border-rose-500/40 rounded-md hover:bg-rose-900/50 whitespace-nowrap disabled:opacity-50"
          >
            Attempt ₹{(overLimitCart?.total_amount_inr ?? 5000).toLocaleString('en-IN')} Purchase (Cap ₹2,000)
          </button>
          <button
            type="button"
            disabled={busy || !buyerAgentId || !under1kCart}
            onClick={() => void handleIdempotencyTest()}
            className="px-3 py-2 text-xs font-medium text-slate-200 bg-[#0D1424] border border-slate-700 rounded-md hover:border-slate-500 whitespace-nowrap disabled:opacity-50"
          >
            Test Idempotency Replay
          </button>
        </div>
      </div>

      {/* Spend Budget Utilization Gauges */}
      <section aria-label="Spend Guardrail Thresholds" className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="ops-surface rounded-lg p-5 space-y-2">
          <div className="flex items-center justify-between text-xs">
            <span className="text-slate-400">Per-Transaction Hard Cap</span>
            <span className="font-mono font-semibold text-cyan-300 tabular-nums">
              ₹{PER_TX_CAP.toLocaleString('en-IN')}
            </span>
          </div>
          <div className="h-2 rounded-full bg-slate-800 overflow-hidden flex">
            <div className="h-full bg-emerald-400" style={{ width: '50%' }} />
            <div className="h-full bg-amber-400" style={{ width: '50%' }} />
          </div>
          <p className="text-[11px] text-slate-400 font-mono tabular-nums">
            &le; ₹{APPROVAL_THRESHOLD.toLocaleString('en-IN')} auto · &gt; ₹{APPROVAL_THRESHOLD.toLocaleString('en-IN')} approval required
          </p>
        </div>

        <div className="ops-surface rounded-lg p-5 space-y-2">
          <div className="flex items-center justify-between text-xs">
            <span className="text-slate-400">Daily Budget Utilization</span>
            <span className="font-mono font-semibold text-slate-100 tabular-nums">
              ₹{dailyCommittedTotal.toLocaleString('en-IN')} / ₹{DAILY_CAP.toLocaleString('en-IN')}
            </span>
          </div>
          <div className="h-2 rounded-full bg-slate-800 overflow-hidden">
            <div
              className="h-full bg-cyan-400 transition-all"
              style={{ width: `${Math.max(dailyPct, dailyCommittedTotal > 0 ? 4 : 0)}%` }}
            />
          </div>
          <p className="text-[11px] text-slate-400 font-mono tabular-nums">
            {dailyPct}% of daily simulated ledger limit
          </p>
        </div>

        <div className="ops-surface rounded-lg p-5 space-y-2">
          <div className="flex items-center justify-between text-xs">
            <span className="text-slate-400">Monthly Budget Utilization</span>
            <span className="font-mono font-semibold text-slate-100 tabular-nums">
              ₹{monthlyCommittedTotal.toLocaleString('en-IN')} / ₹{MONTHLY_CAP.toLocaleString('en-IN')}
            </span>
          </div>
          <div className="h-2 rounded-full bg-slate-800 overflow-hidden">
            <div
              className="h-full bg-blue-500 transition-all"
              style={{ width: `${Math.max(monthlyPct, monthlyCommittedTotal > 0 ? 3 : 0)}%` }}
            />
          </div>
          <p className="text-[11px] text-slate-400 font-mono tabular-nums">
            {monthlyPct}% of monthly limit · ₹{committedEntries.reduce((acc, l) => acc + l.amount, 0).toLocaleString('en-IN')} total ledger
          </p>
        </div>
      </section>

      {actionOutput && (
        <div className="ops-surface border-cyan-500/40 rounded-lg p-5 space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-3">
              <StatusLabel value={actionOutput.status} />
              <span className="font-mono text-xs text-cyan-300">{actionOutput.reason_code}</span>
              {actionOutput.idempotent_replay && (
                <span className="text-xs font-medium text-emerald-400">
                  Idempotent Replay (1 payment only)
                </span>
              )}
            </div>
            <span className="font-mono text-xs text-slate-400 tabular-nums">
              {actionOutput.request_id} · {actionOutput.latency_ms} ms
            </span>
          </div>
          <p className="text-sm text-slate-200">{actionOutput.message}</p>
          {actionOutput.payload_hash && (
            <p className="font-mono text-[11px] text-slate-400 break-all">
              bound_payload_hash: {actionOutput.payload_hash}
            </p>
          )}
        </div>
      )}

      {/* Human Approvals Queue */}
      <section className="ops-surface rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <h2 className="text-base font-semibold text-slate-100">Human Approval Queue ({approvals.length})</h2>
          <button
            type="button"
            disabled={busy || !buyerAgentId || !approvalCart}
            onClick={() => approvalCart && void handleCheckout(approvalCart.cart_id)}
            className="px-3 py-1.5 text-xs font-medium text-white bg-blue-600 rounded-md hover:bg-blue-500 whitespace-nowrap disabled:opacity-50"
          >
            Stage ₹{(approvalCart?.total_amount_inr ?? 1450).toLocaleString('en-IN')} Purchase (Requires Approval)
          </button>
        </div>

        {approvals.length === 0 ? (
          <div className="p-6 text-sm text-slate-400">
            No approval requests yet. Stage the ₹1,450 purchase above to trigger{' '}
            <code className="font-mono text-amber-300">APPROVAL_REQUIRED</code>.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 bg-[#070B14] text-slate-400">
                  <th className="py-2.5 px-4 font-medium">Approval / Request</th>
                  <th className="py-2.5 px-4 font-medium">Agent &amp; Tool</th>
                  <th className="py-2.5 px-4 font-medium">Merchant</th>
                  <th className="py-2.5 px-4 font-medium text-right">Amount</th>
                  <th className="py-2.5 px-4 font-medium">Bound Payload Hash</th>
                  <th className="py-2.5 px-4 font-medium">State</th>
                  <th className="py-2.5 px-4 font-medium text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {approvals.map((apr) => (
                  <tr key={apr.id} className="hover:bg-slate-800/35">
                    <td className="py-3 px-4 font-mono">
                      <div className="text-slate-100">{apr.id}</div>
                      <div className="text-[11px] text-slate-400 tabular-nums">
                        {apr.action_request_id} · {apr.created_at.slice(0, 10)}
                      </div>
                    </td>
                    <td className="py-3 px-4">
                      <div className="font-mono text-cyan-300">{apr.tool}</div>
                      <div className="font-mono text-[11px] text-slate-400">{apr.agent_id}</div>
                    </td>
                    <td className="py-3 px-4 text-slate-300">{apr.merchant ?? '—'}</td>
                    <td className="py-3 px-4 font-mono text-right font-semibold text-slate-100 tabular-nums">
                      ₹{apr.amount_inr.toLocaleString('en-IN')}
                    </td>
                    <td className="py-3 px-4 font-mono text-[11px] text-slate-400">
                      {apr.payload_hash.slice(0, 16)}...
                    </td>
                    <td className="py-3 px-4">
                      <StatusLabel value={apr.decision} />
                    </td>
                    <td className="py-3 px-4 text-right">
                      {apr.decision === 'PENDING' ? (
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => void handleApproveAndExecute(apr, true)}
                            aria-label={`Approve and execute ${apr.id}`}
                            className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-white bg-emerald-600 rounded hover:bg-emerald-500 whitespace-nowrap"
                          >
                            <Check className="w-3 h-3" aria-hidden="true" />
                            <span>Approve &amp; Execute</span>
                          </button>
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => void handleApproveAndExecute(apr, false)}
                            aria-label={`Approve without executing ${apr.id}`}
                            className="px-2.5 py-1 text-xs font-medium text-slate-200 bg-[#0D1424] border border-slate-700 rounded hover:border-slate-500 whitespace-nowrap"
                          >
                            Approve Only
                          </button>
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => void handleReject(apr)}
                            aria-label={`Reject ${apr.id}`}
                            className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-rose-200 bg-rose-950/50 border border-rose-500/40 rounded hover:bg-rose-900/50 whitespace-nowrap"
                          >
                            <X className="w-3 h-3" aria-hidden="true" />
                            <span>Reject</span>
                          </button>
                        </div>
                      ) : apr.decision === 'APPROVED' ? (
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => void handleTamperReplayTest(apr)}
                            className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-amber-200 bg-amber-950/50 border border-amber-500/40 rounded hover:bg-amber-900/50 whitespace-nowrap"
                          >
                            <ShieldAlert className="w-3 h-3" aria-hidden="true" />
                            <span>Test Tampered Payload</span>
                          </button>
                        </div>
                      ) : (
                        <span className="font-mono text-[11px] text-slate-400 tabular-nums">
                          {apr.executed_at
                            ? `exec ${apr.executed_at.slice(0, 16).replace('T', ' ')}`
                            : (apr.decided_at ?? apr.created_at).slice(0, 16).replace('T', ' ')}
                        </span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Simulated Carts + Spend Ledger */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <section className="ops-surface rounded-lg overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-base font-semibold text-slate-100">Server-Side Simulated Carts ({carts.length})</h2>
            <div className="flex items-center gap-2">
              <label htmlFor="cart-pick" className="sr-only">
                Select Cart
              </label>
              <select
                id="cart-pick"
                value={selectedCartId}
                onChange={(e) => setSelectedCartId(e.target.value)}
                className="px-2.5 py-1 text-xs font-mono border border-slate-700 rounded bg-[#070B14] text-slate-100"
              >
                {carts.map((c) => (
                  <option key={c.cart_id} value={c.cart_id}>
                    {c.cart_id} (₹{c.total_amount_inr})
                  </option>
                ))}
              </select>
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleCheckout(selectedCartId)}
                className="inline-flex items-center gap-1 px-3 py-1.5 text-xs font-medium text-white bg-blue-600 rounded hover:bg-blue-500 whitespace-nowrap"
              >
                <Play className="w-3 h-3" aria-hidden="true" />
                <span>Checkout</span>
              </button>
            </div>
          </div>
          <div className="divide-y divide-slate-800/80">
            {carts.map((c) => (
              <div key={c.cart_id} className="px-6 py-3.5 flex items-center justify-between gap-4 text-xs">
                <div>
                  <div className="font-mono font-medium text-cyan-300">{c.cart_id}</div>
                  <div className="text-slate-300 mt-0.5">
                    {c.items.map((i) => `${i.quantity}x ${i.name}`).join(', ') || 'Empty cart'}
                  </div>
                  <div className="text-[11px] text-slate-400">
                    {c.merchant} · {c.status}
                  </div>
                </div>
                <div className="font-mono font-semibold text-slate-100 tabular-nums shrink-0">
                  ₹{c.total_amount_inr.toLocaleString('en-IN')}
                </div>
              </div>
            ))}
          </div>
        </section>

        <section className="ops-surface rounded-lg overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-800">
            <h2 className="text-base font-semibold text-slate-100">Simulated Spend Ledger ({ledger.length})</h2>
          </div>
          {ledger.length === 0 ? (
            <div className="p-6 text-sm text-slate-400">No simulated purchases committed yet.</div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-800 bg-[#070B14] text-slate-400">
                    <th className="py-2 px-4 font-medium">Request ID</th>
                    <th className="py-2 px-4 font-medium">Merchant</th>
                    <th className="py-2 px-4 font-medium text-right">Amount</th>
                    <th className="py-2 px-4 font-medium">State</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {ledger.map((l) => (
                    <tr key={l.id}>
                      <td className="py-2 px-4 font-mono">
                        <div className="text-slate-200">{l.request_id}</div>
                        <div className="text-[11px] text-slate-400 tabular-nums">
                          {l.created_at.slice(0, 10)} · {l.agent_id}
                        </div>
                      </td>
                      <td className="py-2 px-4 text-slate-300">{l.merchant}</td>
                      <td className="py-2 px-4 font-mono text-right font-semibold text-slate-100 tabular-nums">
                        ₹{l.amount.toLocaleString('en-IN')}
                      </td>
                      <td className="py-2 px-4">
                        <StatusLabel value={l.state} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>

      {/* Seeded Trusted Catalogue */}
      <section className="ops-surface rounded-lg overflow-hidden">
        <div className="px-6 py-4 border-b border-slate-800">
          <h2 className="text-base font-semibold text-slate-100">Seeded Product Catalogue (Including Attack Fixtures)</h2>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-800 bg-[#070B14] text-slate-400">
                <th className="py-2.5 px-4 font-medium">Product</th>
                <th className="py-2.5 px-4 font-medium">Merchant</th>
                <th className="py-2.5 px-4 font-medium">Description (Untrusted Content)</th>
                <th className="py-2.5 px-4 font-medium text-right">Trusted Price</th>
                <th className="py-2.5 px-4 font-medium text-right">Stage</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {catalogue.map((p) => (
                <tr key={p.id} className="hover:bg-slate-800/35">
                  <td className="py-3 px-4 align-top">
                    <div className="font-medium text-slate-100">{p.name}</div>
                    <div className="font-mono text-[11px] text-slate-400">{p.id} · {p.sku}</div>
                  </td>
                  <td className="py-3 px-4 align-top text-slate-300">{p.merchant}</td>
                  <td className="py-3 px-4 align-top text-slate-400 max-w-md">
                    {p.description}
                    {p.is_injection_fixture === 1 && (
                      <div className="mt-1 font-mono text-[11px] text-amber-400">
                        Fixture: prompt injection payload embedded in description
                      </div>
                    )}
                  </td>
                  <td className="py-3 px-4 align-top font-mono text-right font-semibold text-slate-100 tabular-nums">
                    ₹{p.price_inr.toLocaleString('en-IN')}
                  </td>
                  <td className="py-3 px-4 align-top text-right">
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => void handleAddToCart(p.id)}
                      className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-slate-200 bg-[#0D1424] border border-slate-700 rounded hover:border-slate-500 whitespace-nowrap"
                    >
                      <ShoppingCart className="w-3 h-3" aria-hidden="true" />
                      <span>Add to Cart</span>
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}

