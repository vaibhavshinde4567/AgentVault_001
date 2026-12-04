import type { DatabaseSync } from 'node:sqlite';
import { queryAuditEvents, verifyAuditHashChain } from './auditService.ts';
import { getAgentEffectiveScope, listOwnerDelegations } from './delegationService.ts';
import { getOwnerAgent } from './identityService.ts';
import { listMonitoringAlerts } from './monitoringService.ts';
import { getActivePolicyForAgent } from './policyService.ts';
import { listSentinelInvestigations } from './sentinelService.ts';
import { getAgentSpendTotals, listOwnerApprovals, listSpendLedger } from './transactionService.ts';

export interface GeneratedAgentPdfReport {
  agent_id: string;
  agent_name: string;
  filename: string;
  generated_at: string;
  page_count: number;
  pdf_buffer: Buffer;
}

interface PdfLine {
  text: string;
  kind: 'section' | 'subheading' | 'body' | 'mono' | 'muted' | 'spacer';
}

function toAsciiWinAnsi(input: string): string {
  return input
    .replace(/₹/g, 'INR ')
    .replace(/[–—]/g, '-')
    .replace(/[’‘]/g, "'")
    .replace(/[“”]/g, '"')
    .replace(/•/g, '-')
    .replace(/[^\x20-\x7E]/g, ' ');
}

function escapePdfString(text: string): string {
  return toAsciiWinAnsi(text)
    .replace(/\\/g, '\\\\')
    .replace(/\(/g, '\\(')
    .replace(/\)/g, '\\)');
}

function wrapText(text: string, maxChars: number): string[] {
  const clean = toAsciiWinAnsi(text).replace(/\s+/g, ' ').trim();
  if (!clean) return [''];
  const words = clean.split(' ');
  const lines: string[] = [];
  let current = '';
  for (const word of words) {
    if (!current) {
      if (word.length <= maxChars) {
        current = word;
      } else {
        for (let i = 0; i < word.length; i += maxChars) {
          lines.push(word.slice(i, i + maxChars));
        }
      }
      continue;
    }
    if (current.length + 1 + word.length <= maxChars) {
      current = `${current} ${word}`;
    } else {
      lines.push(current);
      if (word.length <= maxChars) {
        current = word;
      } else {
        current = '';
        for (let i = 0; i < word.length; i += maxChars) {
          const chunk = word.slice(i, i + maxChars);
          if (i + maxChars >= word.length) {
            current = chunk;
          } else {
            lines.push(chunk);
          }
        }
      }
    }
  }
  if (current) lines.push(current);
  return lines;
}

function renderPdfDocument(title: string, subtitle: string, lines: PdfLine[]): { buffer: Buffer; pageCount: number } {
  const pageWidth = 612; // US Letter
  const pageHeight = 792;
  const marginX = 48;
  const topStartY = 708;
  const bottomLimitY = 56;

  const pagesContent: string[] = [];
  let currentCommands: string[] = [];
  let cursorY = topStartY;

  const startNewPage = (pageNum: number) => {
    currentCommands = [];
    // Dark slate security header bar
    currentCommands.push('0.039 0.063 0.122 rg');
    currentCommands.push(`0 ${pageHeight - 68} ${pageWidth} 68 re f`);
    currentCommands.push('0.133 0.827 0.933 rg');
    currentCommands.push(`0 ${pageHeight - 70} ${pageWidth} 2 re f`);

    // Header Title & Subtitle
    currentCommands.push('BT');
    currentCommands.push('/F2 13 Tf');
    currentCommands.push('1 1 1 rg');
    currentCommands.push(`${marginX} ${pageHeight - 30} Td`);
    currentCommands.push(`(${escapePdfString(title)}) Tj`);
    currentCommands.push('ET');

    currentCommands.push('BT');
    currentCommands.push('/F3 8.5 Tf');
    currentCommands.push('0.58 0.78 0.88 rg');
    currentCommands.push(`${marginX} ${pageHeight - 48} Td`);
    currentCommands.push(`(${escapePdfString(subtitle)}) Tj`);
    currentCommands.push('ET');

    // Page number top-right
    currentCommands.push('BT');
    currentCommands.push('/F3 8.5 Tf');
    currentCommands.push('0.75 0.82 0.90 rg');
    currentCommands.push(`${pageWidth - 96} ${pageHeight - 30} Td`);
    currentCommands.push(`(Page ${pageNum}) Tj`);
    currentCommands.push('ET');

    // Footer rule
    currentCommands.push('0.85 0.88 0.92 RG');
    currentCommands.push('0.6 w');
    currentCommands.push(`${marginX} 42 m ${pageWidth - marginX} 42 l S`);
    currentCommands.push('BT');
    currentCommands.push('/F1 8 Tf');
    currentCommands.push('0.40 0.45 0.52 rg');
    currentCommands.push(`${marginX} 28 Td`);
    currentCommands.push(
      `(${escapePdfString('AgentVault Security Governance Report - Strictly Scoped & Audited')}) Tj`
    );
    currentCommands.push('ET');

    cursorY = topStartY;
  };

  let pageNumber = 1;
  startNewPage(pageNumber);

  const flushPage = () => {
    pagesContent.push(currentCommands.join('\n'));
  };

  const ensureSpace = (needed: number) => {
    if (cursorY - needed < bottomLimitY) {
      flushPage();
      pageNumber += 1;
      startNewPage(pageNumber);
    }
  };

  for (const item of lines) {
    if (item.kind === 'spacer') {
      cursorY -= 8;
      continue;
    }

    if (item.kind === 'section') {
      ensureSpace(28);
      cursorY -= 6;
      currentCommands.push('0.059 0.090 0.165 rg');
      currentCommands.push(`${marginX} ${cursorY - 4} ${pageWidth - marginX * 2} 18 re f`);
      currentCommands.push('BT');
      currentCommands.push('/F2 10 Tf');
      currentCommands.push('0.88 0.96 1.0 rg');
      currentCommands.push(`${marginX + 8} ${cursorY + 1} Td`);
      currentCommands.push(`(${escapePdfString(item.text)}) Tj`);
      currentCommands.push('ET');
      cursorY -= 20;
      continue;
    }

    if (item.kind === 'subheading') {
      const wrapped = wrapText(item.text, 88);
      for (const w of wrapped) {
        ensureSpace(16);
        currentCommands.push('BT');
        currentCommands.push('/F2 9.5 Tf');
        currentCommands.push('0.10 0.14 0.22 rg');
        currentCommands.push(`${marginX} ${cursorY} Td`);
        currentCommands.push(`(${escapePdfString(w)}) Tj`);
        currentCommands.push('ET');
        cursorY -= 14;
      }
      continue;
    }

    if (item.kind === 'mono') {
      const wrapped = wrapText(item.text, 86);
      for (const w of wrapped) {
        ensureSpace(14);
        currentCommands.push('BT');
        currentCommands.push('/F3 8.5 Tf');
        currentCommands.push('0.14 0.19 0.28 rg');
        currentCommands.push(`${marginX + 6} ${cursorY} Td`);
        currentCommands.push(`(${escapePdfString(w)}) Tj`);
        currentCommands.push('ET');
        cursorY -= 12.5;
      }
      continue;
    }

    if (item.kind === 'muted') {
      const wrapped = wrapText(item.text, 94);
      for (const w of wrapped) {
        ensureSpace(13);
        currentCommands.push('BT');
        currentCommands.push('/F1 8.5 Tf');
        currentCommands.push('0.38 0.44 0.52 rg');
        currentCommands.push(`${marginX + 6} ${cursorY} Td`);
        currentCommands.push(`(${escapePdfString(w)}) Tj`);
        currentCommands.push('ET');
        cursorY -= 12.5;
      }
      continue;
    }

    const wrapped = wrapText(item.text, 90);
    for (const w of wrapped) {
      ensureSpace(14);
      currentCommands.push('BT');
      currentCommands.push('/F1 9.5 Tf');
      currentCommands.push('0.12 0.16 0.23 rg');
      currentCommands.push(`${marginX} ${cursorY} Td`);
      currentCommands.push(`(${escapePdfString(w)}) Tj`);
      currentCommands.push('ET');
      cursorY -= 13.5;
    }
  }

  flushPage();

  // Build PDF object table with exact byte offsets
  // Obj 1: Catalog, Obj 2: Pages, Obj 3: F1 Helvetica, Obj 4: F2 Helvetica-Bold, Obj 5: F3 Courier
  // Then per page: Page object + Content stream object
  const objects: string[] = [];
  objects.push(''); // 1-indexed placeholder
  objects.push('<< /Type /Catalog /Pages 2 0 R >>');

  const firstPageObjId = 6;
  const pageRefs: string[] = [];
  for (let i = 0; i < pagesContent.length; i++) {
    pageRefs.push(`${firstPageObjId + i * 2} 0 R`);
  }
  objects.push(`<< /Type /Pages /Kids [ ${pageRefs.join(' ')} ] /Count ${pagesContent.length} >>`);
  objects.push('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>');
  objects.push('<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>');
  objects.push('<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>');

  for (let i = 0; i < pagesContent.length; i++) {
    const pageObjId = firstPageObjId + i * 2;
    const contentObjId = pageObjId + 1;
    const stream = pagesContent[i];
    const streamLength = Buffer.byteLength(stream, 'latin1');
    objects.push(
      `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 ${pageWidth} ${pageHeight}] /Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents ${contentObjId} 0 R >>`
    );
    objects.push(`<< /Length ${streamLength} >>\nstream\n${stream}\nendstream`);
  }

  let pdfStr = '%PDF-1.4\n%\xE2\xE3\xCF\xD3\n';
  const offsets: number[] = [0];
  for (let id = 1; id < objects.length; id++) {
    offsets.push(Buffer.byteLength(pdfStr, 'latin1'));
    pdfStr += `${id} 0 obj\n${objects[id]}\nendobj\n`;
  }

  const xrefOffset = Buffer.byteLength(pdfStr, 'latin1');
  pdfStr += `xref\n0 ${objects.length}\n`;
  pdfStr += '0000000000 65535 f \n';
  for (let id = 1; id < objects.length; id++) {
    pdfStr += `${String(offsets[id]).padStart(10, '0')} 00000 n \n`;
  }
  pdfStr += `trailer\n<< /Size ${objects.length} /Root 1 0 R >>\nstartxref\n${xrefOffset}\n%%EOF\n`;

  return {
    buffer: Buffer.from(pdfStr, 'latin1'),
    pageCount: pagesContent.length,
  };
}

export function generateAgentSecurityReportPdf(
  db: DatabaseSync,
  ownerUserId: string,
  agentId: string
): GeneratedAgentPdfReport | null {
  const agent = getOwnerAgent(db, ownerUserId, agentId);
  if (!agent) return null;

  const generatedAt = new Date().toISOString();
  const effective = getAgentEffectiveScope(db, ownerUserId, agent.id);
  const policy = getActivePolicyForAgent(db, ownerUserId, agent.id);
  const spendTotals = getAgentSpendTotals(db, ownerUserId, agent.id);
  const allDelegations = listOwnerDelegations(db, ownerUserId).filter(
    (d) => d.parent_agent_id === agent.id || d.child_agent_id === agent.id
  );
  const approvals = listOwnerApprovals(db, ownerUserId).filter((a) => a.agent_id === agent.id);
  const spendLedger = listSpendLedger(db, ownerUserId).filter((s) => s.agent_id === agent.id);
  const alerts = listMonitoringAlerts(db, ownerUserId).filter((al) => al.agent_id === agent.id);
  const auditChain = verifyAuditHashChain(db);

  // Query audit events where actor, resource, parent_chain, or summary references this agent
  const recentAudit = queryAuditEvents(db, { owner_user_id: ownerUserId, limit: 150 }).filter(
    (e) =>
      e.actor === agent.id ||
      e.resource === agent.id ||
      e.parent_chain.includes(agent.id) ||
      e.result_summary.includes(agent.id)
  );

  // Query bounded orchestrator task runs for this agent
  const taskRows = db
    .prepare(
      `SELECT task_id, goal, status, steps_executed, tool_calls_executed, created_at
       FROM orchestrator_tasks
       WHERE owner_user_id = ? AND agent_id = ?
       ORDER BY created_at DESC
       LIMIT 10`
    )
    .all(ownerUserId, agent.id) as Array<{
    task_id: string;
    goal: string;
    status: string;
    steps_executed: number;
    tool_calls_executed: number;
    created_at: string;
  }>;

  // Latest Sentinel investigations targeting this agent
  const investigations = listSentinelInvestigations(db, ownerUserId).filter(
    (inv) => inv.target_agent_id === agent.id
  );

  const lines: PdfLine[] = [];

  lines.push({ kind: 'section', text: '1. AGENT IDENTITY & LIFECYCLE SUMMARY' });
  lines.push({ kind: 'mono', text: `Agent Name: ${agent.name} (${agent.id})` });
  lines.push({ kind: 'mono', text: `Workspace Owner: ${agent.owner_user_id} | Status: ${agent.status}` });
  lines.push({
    kind: 'mono',
    text: `Parent Agent: ${agent.parent_agent_id ?? 'NONE (Root Agent)'} | Depth: ${agent.depth} | Token Version: v${agent.token_version}`,
  });
  lines.push({
    kind: 'mono',
    text: `Created: ${agent.created_at} | Expires: ${agent.expires_at}${agent.revoked_at ? ` | Revoked: ${agent.revoked_at}` : ''}`,
  });
  lines.push({ kind: 'body', text: `Declared Purpose: ${agent.purpose}` });
  lines.push({ kind: 'spacer', text: '' });

  lines.push({ kind: 'section', text: '2. CREDENTIAL HYGIENE (MASKED METADATA ONLY)' });
  const creds = agent.credentials ?? [];
  if (creds.length === 0) {
    lines.push({ kind: 'muted', text: 'No credential records stored for this agent.' });
  } else {
    for (const c of creds) {
      const state = c.revoked_at ? `REVOKED (${c.revoked_at})` : c.expires_at <= generatedAt ? 'EXPIRED' : 'ACTIVE';
      lines.push({
        kind: 'mono',
        text: `- Prefix: ${c.key_prefix}*** | State: ${state} | Expires: ${c.expires_at} | Last Used: ${c.last_used_at ?? 'never'}`,
      });
    }
  }
  lines.push({ kind: 'spacer', text: '' });

  lines.push({ kind: 'section', text: '3. EFFECTIVE SCOPE & DELEGATION FIREWALL LINEAGE' });
  lines.push({
    kind: 'mono',
    text: `Effective Scope: ${effective.effective_scope.length > 0 ? effective.effective_scope.join(', ') : 'NONE (Default-Deny)'}`,
  });
  lines.push({
    kind: 'mono',
    text: `Gateway Resolution: ${effective.reason_code} | Parent Chain: ${effective.parent_chain.length > 0 ? effective.parent_chain.join(' -> ') : 'Root'}`,
  });
  if (allDelegations.length === 0) {
    lines.push({ kind: 'muted', text: 'No delegation records linked to this agent.' });
  } else {
    for (const d of allDelegations.slice(0, 10)) {
      lines.push({
        kind: 'mono',
        text: `- ${d.id} [${d.status}] ${d.parent_agent_id} -> ${d.child_agent_id} | scopes: [${d.scope.join(', ')}] | exp: ${d.expires_at}`,
      });
    }
  }
  lines.push({ kind: 'spacer', text: '' });

  lines.push({ kind: 'section', text: '4. ACTIVE DEFAULT-DENY POLICY & RULES' });
  if (!policy) {
    lines.push({ kind: 'muted', text: 'No active policy found; deterministic Security Gateway defaults strictly to DENY.' });
  } else {
    lines.push({
      kind: 'mono',
      text: `Policy: ${policy.name} (v${policy.version}, status=${policy.status}, default=${policy.default_effect})`,
    });
    if (policy.rules.length === 0) {
      lines.push({ kind: 'muted', text: '0 explicit rules defined -> all tool invocations are blocked by default-deny.' });
    } else {
      for (const r of policy.rules) {
        lines.push({
          kind: 'mono',
          text: `- [p=${r.priority}] ${r.effect} ${r.resource}:${r.action} | constraints=${JSON.stringify(r.constraints)}`,
        });
      }
    }
  }
  lines.push({ kind: 'spacer', text: '' });

  lines.push({ kind: 'section', text: '5. SPEND LEDGER & HUMAN APPROVAL CONTROLS' });
  lines.push({
    kind: 'mono',
    text: `Daily Committed Spend: INR ${spendTotals.daily_spend_inr} | Monthly Committed Spend: INR ${spendTotals.monthly_spend_inr}`,
  });
  lines.push({
    kind: 'mono',
    text: `Ledger Entries: ${spendLedger.length} | Total Approvals Recorded: ${approvals.length} (Pending: ${approvals.filter((a) => a.decision === 'PENDING').length})`,
  });
  for (const s of spendLedger.slice(0, 8)) {
    lines.push({
      kind: 'mono',
      text: `- ${s.id} [${s.state}] INR ${s.amount} @ ${s.merchant} | req=${s.request_id} | ${s.created_at}`,
    });
  }
  for (const a of approvals.slice(0, 8)) {
    lines.push({
      kind: 'mono',
      text: `- ${a.id} [${a.decision}] ${a.tool} | INR ${a.amount_inr} @ ${a.merchant ?? 'N/A'} | created ${a.created_at}`,
    });
  }
  lines.push({ kind: 'spacer', text: '' });

  lines.push({ kind: 'section', text: '6. MONITORING ALERTS, TASKS & AUDIT TRAIL' });
  lines.push({
    kind: 'mono',
    text: `Workspace Hash Chain Seal: ${auditChain.valid ? 'VERIFIED_INTACT' : 'BROKEN'} (${auditChain.checked_events} ledger events checked)`,
  });
  if (alerts.length === 0) {
    lines.push({ kind: 'muted', text: 'Open/Historical Agent Alerts: 0 alerts recorded for this agent.' });
  } else {
    for (const al of alerts.slice(0, 8)) {
      lines.push({
        kind: 'mono',
        text: `- [${al.severity}] ${al.alert_type} (${al.acknowledged ? 'ACK' : 'OPEN'}): ${al.message}`,
      });
    }
  }
  lines.push({ kind: 'subheading', text: 'Orchestrator Task History:' });
  if (taskRows.length === 0) {
    lines.push({ kind: 'muted', text: 'No bounded orchestrator task runs recorded for this agent yet.' });
  } else {
    for (const t of taskRows) {
      lines.push({
        kind: 'mono',
        text: `- ${t.task_id} [${t.status}] steps=${t.steps_executed}, tools=${t.tool_calls_executed} | ${t.goal}`,
      });
    }
  }
  lines.push({ kind: 'subheading', text: 'Recent Audit Events for Agent:' });
  if (recentAudit.length === 0) {
    lines.push({ kind: 'muted', text: 'No direct audit events matched for this agent yet.' });
  } else {
    for (const ev of recentAudit.slice(0, 15)) {
      lines.push({
        kind: 'mono',
        text: `- #${ev.seq} [${ev.decision}/${ev.reason_code}] ${ev.tool}.${ev.action} (${ev.timestamp}) -> ${ev.result_summary}`,
      });
    }
  }
  lines.push({ kind: 'spacer', text: '' });

  lines.push({ kind: 'section', text: '7. SENTINEL SECURITY INVESTIGATIONS' });
  if (investigations.length === 0) {
    lines.push({ kind: 'muted', text: 'No Sentinel investigations recorded for this agent yet.' });
  } else {
    for (const inv of investigations.slice(0, 4)) {
      lines.push({
        kind: 'subheading',
        text: `${inv.investigation_id} - ${inv.scenario_title} [${inv.risk_level} | Gateway: ${inv.security_gateway_decision}]`,
      });
      lines.push({
        kind: 'mono',
        text: `  Date: ${inv.completed_at} | Confidence: ${inv.confidence.score}% (${inv.confidence.level}) | Reason: ${inv.reason_code}`,
      });
      for (const f of inv.findings.slice(0, 4)) {
        lines.push({ kind: 'body', text: `  * Finding: ${f}` });
      }
      for (const rec of inv.recommended_remediation.slice(0, 3)) {
        lines.push({ kind: 'muted', text: `  -> Recommendation: ${rec}` });
      }
    }
  }

  const { buffer, pageCount } = renderPdfDocument(
    `AgentVault Security Report: ${agent.name}`,
    `Agent ID: ${agent.id} | Status: ${agent.status} | Generated: ${generatedAt}`,
    lines
  );

  const safeName = agent.name.replace(/[^a-zA-Z0-9_-]+/g, '_').replace(/^_+|_+$/g, '') || agent.id;
  return {
    agent_id: agent.id,
    agent_name: agent.name,
    filename: `agentvault-report-${safeName}.pdf`,
    generated_at: generatedAt,
    page_count: pageCount,
    pdf_buffer: buffer,
  };
}
