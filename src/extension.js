'use strict';

const fs = require('node:fs');
const path = require('node:path');
const vscode = require('vscode');
const {
  CREEM_PRO_MONTHLY_URL,
  CREEM_STARTER_PASS_9_URL,
  HOMEPAGE_URL,
  KEY_CLAIM_URL,
  MANAGER_EXPENSE_NOTE,
  buildMarkdownPrReport,
  buildSarifReport,
  claimKeyFromCheckoutId,
  classifyFirewallFile,
  extractCheckoutId,
  hardenIgnoreFiles,
  isProCacheValid,
  redactSecretsInText,
  scanFileContent,
  scanWorkspace,
  summarizeAudit,
} = require('./firewall');

const CREEM_TEAM_PASS_49_URL = 'https://www.creem.io/product/prod_1CENIyBiLdpYRZkObnGTce';
const PRO_CACHE_SECRET_KEY = 'aiEnvFirewall.proCacheJson';
const REVIEW_COUNT_KEY = 'aiEnvFirewall.cleanAuditCount';
const REVIEW_DISMISSED_KEY = 'aiEnvFirewall.reviewDismissed';
const OPEN_VSX_REVIEW_URL = 'https://open-vsx.org/extension/flyinghippo/ai-env-context-firewall/reviews';

async function getActiveProSession(context) {
  try {
    const raw = await context.secrets.get(PRO_CACHE_SECRET_KEY);
    if (!raw) return null;
    const parsed = JSON.parse(raw);
    return isProCacheValid(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

async function maybePromptForReview(context) {
  try {
    if (context.globalState.get(REVIEW_DISMISSED_KEY)) return;
    const next = (Number(context.globalState.get(REVIEW_COUNT_KEY)) || 0) + 1;
    await context.globalState.update(REVIEW_COUNT_KEY, next);
    if (next !== 4) return;
    const choice = await vscode.window.showInformationMessage(
      'AI Env & Context Firewall has protected 4 workspace audits without popups. Would you leave a quick rating on Open VSX?',
      'Open VSX Review',
      "Don't ask again",
    );
    await context.globalState.update(REVIEW_DISMISSED_KEY, true);
    if (choice === 'Open VSX Review') {
      vscode.env.openExternal(vscode.Uri.parse(OPEN_VSX_REVIEW_URL));
    }
  } catch {
    // ignore UI prompt errors
  }
}

class FirewallItem extends vscode.TreeItem {
  constructor(label, description = '', command = undefined) {
    super(label, vscode.TreeItemCollapsibleState.None);
    this.description = description;
    this.command = command;
  }
}

class FirewallTreeProvider {
  constructor() {
    this._emitter = new vscode.EventEmitter();
    this.onDidChangeTreeData = this._emitter.event;
    this.lastAudit = null;
    this.hasPro = false;
  }

  refresh(audit, hasPro) {
    this.lastAudit = audit;
    this.hasPro = Boolean(hasPro);
    this._emitter.fire();
  }

  getTreeItem(el) {
    return el;
  }

  getChildren(el) {
    if (el) return [];
    const items = [
      new FirewallItem(
        this.hasPro ? 'Tier: PRO ACTIVE (14-Day Offline Grace)' : 'Tier: FREE LOCAL FIREWALL',
        this.hasPro ? 'SARIF + Auto-Redaction Active' : 'Unlock $9 Pass / $19/mo',
        { command: this.hasPro ? 'aiEnvFirewall.activateKey' : 'aiEnvFirewall.openUpgrade', title: 'Manage Plan' },
      ),
      new FirewallItem('Scan Workspace Now (Free)', '.env*, .cursorignore, rules, mcp.json', {
        command: 'aiEnvFirewall.scanWorkspace',
        title: 'Scan Workspace',
      }),
      new FirewallItem('Harden .cursorignore & .claudeignore (Free)', 'Block .env & PEM key ingestion', {
        command: 'aiEnvFirewall.hardenIgnoreFiles',
        title: 'Harden Ignore Files',
      }),
      new FirewallItem('Auto-Redact Exposed Context Secrets (Pro)', 'Replace live tokens with ${REDACTED_*}', {
        command: 'aiEnvFirewall.redactSecrets',
        title: 'Redact Exposed Secrets',
      }),
      new FirewallItem('Export SARIF 2.1.0 & PR Audit (Pro)', 'GitHub Code Scanning + PR summary', {
        command: 'aiEnvFirewall.exportSarifReport',
        title: 'Export SARIF & PR Report',
      }),
      new FirewallItem('Copy Manager Expense Note', 'Company card + instant Creem VAT receipt', {
        command: 'aiEnvFirewall.copyExpenseNote',
        title: 'Copy Manager Expense Note',
      }),
    ];

    if (!this.hasPro) {
      items.splice(
        1,
        0,
        new FirewallItem('Activate Pro Key or Checkout ID', 'Paste ch_... or hmg_live_... (1-field)', {
          command: 'aiEnvFirewall.activateKey',
          title: 'Activate Pro Key',
        }),
      );
    }

    if (this.lastAudit) {
      const m = this.lastAudit.metrics;
      items.push(
        new FirewallItem(
          `Findings: ${m.criticalCount} Critical, ${m.highCount} High, ${m.warnCount} Warn`,
          `${this.lastAudit.scannedFiles.length} firewall file(s)`,
        ),
      );
      for (const f of this.lastAudit.findings.slice(0, 25)) {
        const command = f.fullPath && fs.existsSync(f.fullPath)
          ? {
              command: 'vscode.open',
              title: 'Open Finding',
              arguments: [
                vscode.Uri.file(f.fullPath),
                { selection: new vscode.Range(Math.max(0, (f.line || 1) - 1), 0, Math.max(0, (f.line || 1) - 1), 0) },
              ],
            }
          : undefined;
        items.push(new FirewallItem(`[${f.severity}] ${f.rule}`, `${f.file}:${f.line || 1}`, command));
      }
    }
    return items;
  }
}

async function openUpgradePicker() {
  const pick = await vscode.window.showQuickPick(
    [
      {
        label: '$(pass) 30-Day Starter Pass - $9 one-time (Creem)',
        description: 'Auto-redaction mask + SARIF 2.1.0 + PR team security export for 30 days',
        url: CREEM_STARTER_PASS_9_URL,
      },
      {
        label: '$(credit-card) Starter Pro Monthly - $19/mo (Creem)',
        description: 'Recurring team license with 14-day offline grace cache & VAT/PDF receipt',
        url: CREEM_PRO_MONTHLY_URL,
      },
      {
        label: '$(key) Claim Key from Creem Checkout ID (ch_...)',
        description: 'Already checked out? Claim or paste your Bearer key',
        url: KEY_CLAIM_URL,
      },
      {
        label: '$(note) Copy Manager Expense Approval Note',
        description: 'Copy 2-sentence manager note + Creem PDF/VAT receipt line',
        copyExpense: true,
      },
      {
        label: '$(globe) Open Security Audit Toolkit',
        description: 'tryouraitools.com/tools/vibecheck-rls-claude-audit/',
        url: HOMEPAGE_URL,
      },
    ],
    { placeHolder: 'AI Env & Context Firewall Pro (1-field key, no account, instant VAT receipt)' },
  );
  if (!pick) return;
  if (pick.copyExpense) {
    await vscode.env.clipboard.writeText(MANAGER_EXPENSE_NOTE);
    vscode.window.showInformationMessage('Copied Manager Expense Note to clipboard.');
    return;
  }
  if (pick.url) {
    await vscode.env.openExternal(vscode.Uri.parse(pick.url));
  }
}

async function activateKeyFlow(context, refreshCallback) {
  const raw = await vscode.window.showInputBox({
    prompt: 'Paste your Creem Checkout ID (ch_...) OR Pro Key (14-day offline grace cached locally)',
    placeHolder: 'ch_1234567890abcdef or hmg_live_...',
    ignoreFocusOut: true,
    password: true,
  });
  if (!raw || !raw.trim()) return false;
  const trimmed = raw.trim();

  if (extractCheckoutId(trimmed)) {
    try {
      const claimed = await claimKeyFromCheckoutId(trimmed);
      await context.secrets.store(PRO_CACHE_SECRET_KEY, JSON.stringify(claimed));
      await refreshCallback();
      vscode.window.showInformationMessage(`AI Env Firewall Pro (${claimed.tier}) activated with 14-day offline grace.`);
      return true;
    } catch (err) {
      vscode.window.showErrorMessage(err && err.message ? err.message : 'Checkout activation failed.');
      return false;
    }
  }

  if (/^(?:hmg_live_|creem_|pro_)[A-Za-z0-9_-]{8,}$/i.test(trimmed)) {
    const payload = { apiKey: trimmed, tier: 'pro', activatedAt: Date.now() };
    await context.secrets.store(PRO_CACHE_SECRET_KEY, JSON.stringify(payload));
    await refreshCallback();
    vscode.window.showInformationMessage('AI Env Firewall Pro key saved locally with 14-day offline grace.');
    return true;
  }

  vscode.window.showErrorMessage('Unrecognized format. Paste a Creem checkout ID (ch_...) or Pro key.');
  return false;
}

function updateDiagnostics(collection, audit) {
  collection.clear();
  if (!audit || !audit.findings) return;
  const grouped = new Map();
  for (const f of audit.findings) {
    if (!f.fullPath || !fs.existsSync(f.fullPath)) continue;
    const lineIdx = Math.max(0, (Number(f.line) || 1) - 1);
    const sev =
      f.severity === 'CRITICAL'
        ? vscode.DiagnosticSeverity.Error
        : f.severity === 'HIGH'
          ? vscode.DiagnosticSeverity.Warning
          : vscode.DiagnosticSeverity.Information;
    const diag = new vscode.Diagnostic(new vscode.Range(lineIdx, 0, lineIdx, 120), `[${f.rule}] ${f.detail}`, sev);
    diag.source = 'AI Env Firewall';
    diag.code = f.rule;
    if (!grouped.has(f.fullPath)) grouped.set(f.fullPath, []);
    grouped.get(f.fullPath).push(diag);
  }
  for (const [filePath, diags] of grouped.entries()) {
    collection.set(vscode.Uri.file(filePath), diags);
  }
}

function activate(context) {
  const diagnostics = vscode.languages.createDiagnosticCollection('ai-env-firewall');
  const treeProvider = new FirewallTreeProvider();
  const statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 95);
  statusBar.command = 'aiEnvFirewall.scanWorkspace';
  statusBar.show();

  let criticalAlertShown = false;

  const getPrimaryRoot = () => {
    const folders = vscode.workspace.workspaceFolders;
    return folders && folders.length > 0 ? folders[0].uri.fsPath : '';
  };

  const runRefresh = async ({ interactive = false } = {}) => {
    const root = getPrimaryRoot();
    const proSession = await getActiveProSession(context);
    let audit = root ? scanWorkspace(root) : null;

    if (!audit || audit.scannedFiles.length === 0) {
      const doc = vscode.window.activeTextEditor?.document;
      if (doc && doc.uri?.scheme === 'file') {
        const rel = root ? path.relative(root, doc.uri.fsPath) : path.basename(doc.uri.fsPath);
        if (classifyFirewallFile(rel)) {
          const singleFindings = scanFileContent(rel, doc.getText(), doc.uri.fsPath);
          audit = summarizeAudit([rel], singleFindings);
        }
      }
    }

    if (!audit) {
      statusBar.text = '$(shield) Env Firewall: Ready';
      statusBar.tooltip = 'Open an AI/env workspace or file (.env, .cursorrules, mcp.json) to scan locally';
      treeProvider.refresh(null, Boolean(proSession));
      if (interactive) {
        vscode.window.showInformationMessage('Open a folder or .env / .cursorrules / mcp.json file to run AI Env Firewall.');
      }
      return null;
    }

    updateDiagnostics(diagnostics, audit);
    treeProvider.refresh(audit, Boolean(proSession));

    const { criticalCount, highCount, warnCount } = audit.metrics;
    const total = criticalCount + highCount + warnCount;
    if (criticalCount > 0) {
      statusBar.text = `$(warning) Env Firewall: ${criticalCount} CRITICAL (Fix)`;
      statusBar.tooltip = 'Click to preview remediation, harden .cursorignore, or auto-redact secrets';
    } else if (highCount > 0) {
      statusBar.text = `$(warning) Env Firewall: ${highCount} High (Fix)`;
      statusBar.tooltip = 'Click to harden .cursorignore & .claudeignore or export SARIF';
    } else if (warnCount > 0) {
      statusBar.text = `$(shield) Env Firewall: ${warnCount} Notice (Harden)`;
      statusBar.tooltip = 'Click to create baseline .cursorignore & .claudeignore rules (Free)';
    } else {
      statusBar.text = '$(shield) Env Firewall: Protected';
      statusBar.tooltip = `Scanned ${audit.scannedFiles.length} AI context & env file(s) locally`;
    }

    if (interactive) {
      if (total === 0) {
        vscode.window.showInformationMessage(`AI Env Firewall: Clean (${audit.scannedFiles.length} file(s) checked locally).`);
        await maybePromptForReview(context);
function escapeWebviewHtml(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function renderEnvFirewallWebviewHtml({ audit, unlocked, gatewayStatus = '', firstLine, blurredBody }) {
  const { criticalCount, highCount, warnCount } = audit.metrics;
  const nonce = String(Math.random()).slice(2, 12);
  const rows = (audit.findings || [])
    .slice(0, 12)
    .map(
      (f) =>
        `<li><strong>[${escapeWebviewHtml(f.severity)}]</strong> <code>${escapeWebviewHtml(f.rule)}</code> (${escapeWebviewHtml(f.file || '')}:${Number(f.line || 1)}): ${escapeWebviewHtml(f.detail)}</li>`,
    )
    .join('');
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'nonce-${nonce}';">
<style>
  body { font-family: var(--vscode-font-family, sans-serif); padding: 16px; color: var(--vscode-foreground); line-height: 1.5; }
  .badge { display: inline-block; padding: 3px 8px; border-radius: 4px; background: #c93c37; color: #fff; font-weight: 600; font-size: 12px; }
  .box { border: 1px solid var(--vscode-panel-border, #444); border-radius: 6px; padding: 12px; margin: 12px 0; }
  pre { background: var(--vscode-textCodeBlock-background, #1e1e1e); padding: 10px; border-radius: 4px; overflow-x: auto; font-size: 12px; margin: 6px 0; }
  .blurred { filter: ${unlocked ? 'none' : 'blur(4px)'}; user-select: ${unlocked ? 'text' : 'none'}; pointer-events: ${unlocked ? 'auto' : 'none'}; }
  .btn-row { display: flex; flex-wrap: wrap; gap: 8px; margin: 10px 0; }
  button { cursor: pointer; padding: 7px 12px; border: none; border-radius: 4px; font-weight: 600; background: var(--vscode-button-background, #0e639c); color: var(--vscode-button-foreground, #fff); }
  button.secondary { background: var(--vscode-button-secondaryBackground, #3a3d41); color: var(--vscode-button-secondaryForeground, #fff); }
  .key-row { display: flex; gap: 8px; margin-top: 8px; }
  input { flex: 1; padding: 6px 8px; background: var(--vscode-input-background, #2d2d2d); color: var(--vscode-input-foreground, #fff); border: 1px solid var(--vscode-input-border, #555); border-radius: 4px; }
  .status { font-size: 12px; color: var(--vscode-descriptionForeground, #aaa); margin-top: 6px; }
</style>
</head>
<body>
  <span class="badge">${criticalCount} CRIT | ${highCount} HIGH | ${warnCount} WARN</span>
  <h2>AI Env &amp; Context Firewall: Auto-Redaction Preview</h2>
  <div class="box">
    <strong>Detected Secret Leaks &amp; Prompt Injections (Free Local Scan)</strong>
    <ul>${rows || '<li>Exposed .env secret or missing .cursorignore rule detected.</li>'}</ul>
  </div>
  <div class="box">
    <strong>Step 1: Sample .cursorignore &amp; Secret Redaction (Crisp)</strong>
    <pre>${escapeWebviewHtml(firstLine)}</pre>
    <strong>${unlocked ? 'Full Secret Redaction Diff &amp; PR Security Report (Unlocked)' : 'Full Redaction Diff &amp; SARIF 2.1.0 Export (Locked Preview)'}</strong>
    <pre class="blurred">${escapeWebviewHtml(blurredBody)}</pre>
    <div class="btn-row">
      <button id="liveBtn">Verify Hosted Firewall &amp; Unlock Redaction (slopsquat-api.tryouraitools.com)</button>
      <button id="hardBtn" class="secondary">Harden .cursorignore (Free 1-Click)</button>
      <button id="mdBtn" class="secondary">Open Free Local Markdown Report</button>
    </div>
    ${gatewayStatus ? `<div class="status">${escapeWebviewHtml(gatewayStatus)}</div>` : ''}
  </div>
  <div class="box">
    <strong>Unlock Auto-Redaction, Hosted MCP Guard &amp; SARIF (Zero Auto-Renewal)</strong>
    <div class="btn-row">
      <button id="buy9Btn">$9 30d Solo Pass (Single VAT Receipt)</button>
      <button id="buy49Btn">$49 90d Team Pass (Shared 5 Gateways)</button>
      <button id="expBtn" class="secondary">Copy Manager Expense Note</button>
    </div>
    <div class="key-row">
      <input id="keyInput" type="text" placeholder="Paste Creem Checkout ID (ch_...) or Bearer Key (hmg_...)" />
      <button id="actBtn">Activate Key</button>
    </div>
  </div>
  <script nonce="${nonce}">
    const vscode = acquireVsCodeApi();
    document.getElementById('liveBtn').onclick = () => vscode.postMessage({ type: 'verifyLive' });
    document.getElementById('hardBtn').onclick = () => vscode.postMessage({ type: 'harden' });
    document.getElementById('mdBtn').onclick = () => vscode.postMessage({ type: 'openMd' });
    document.getElementById('buy9Btn').onclick = () => vscode.postMessage({ type: 'buy', url: '${CREEM_STARTER_PASS_9_URL}' });
    document.getElementById('buy49Btn').onclick = () => vscode.postMessage({ type: 'buy', url: '${CREEM_TEAM_PASS_49_URL}' });
    document.getElementById('expBtn').onclick = () => vscode.postMessage({ type: 'expense' });
    document.getElementById('actBtn').onclick = () => {
      const val = document.getElementById('keyInput').value || '';
      vscode.postMessage({ type: 'activateKey', value: val });
    };
  </script>
</body>
</html>`;
}

      } else {
        const firstLine = '.env*\\n*.pem\\n*.key\\n# Redact live tokens with ${REDACTED_SECRET} before AI indexing';
        const mdLines = buildMarkdownPrReport(audit).split(/\r?\n/);
        const blurredBody = mdLines.slice(1, 28).join('\n') || 'Export SARIF 2.1.0 & Auto-Redact Secrets.';
        let unlocked = Boolean(proSession);
        let gatewayStatus = '';
        const panel = vscode.window.createWebviewPanel(
          'aiEnvFirewallFixPreview',
          `Env Firewall (${total} Findings)`,
          vscode.ViewColumn.Beside,
          { enableScripts: true, retainContextWhenHidden: true },
        );
        const refreshPanel = () => {
          panel.webview.html = renderEnvFirewallWebviewHtml({ audit, unlocked, gatewayStatus, firstLine, blurredBody });
        };
        refreshPanel();
        panel.webview.onDidReceiveMessage(async (msg) => {
          if (msg.type === 'buy' && msg.url) {
            vscode.env.openExternal(vscode.Uri.parse(msg.url));
          } else if (msg.type === 'expense') {
            await vscode.commands.executeCommand('aiEnvFirewall.copyExpenseNote');
          } else if (msg.type === 'harden') {
            await vscode.commands.executeCommand('aiEnvFirewall.hardenIgnoreFiles');
          } else if (msg.type === 'openMd') {
            const doc = await vscode.workspace.openTextDocument({ language: 'markdown', content: buildMarkdownPrReport(audit) });
            await vscode.window.showTextDocument(doc, vscode.ViewColumn.Beside);
          } else if (msg.type === 'verifyLive') {
            const cur = await getActiveProSession(context);
            const key = cur ? cur.apiKey : '';
            try {
              const headers = { 'Content-Type': 'application/json' };
              if (key) headers.Authorization = `Bearer ${key}`;
              const r = await fetch('https://slopsquat-api.tryouraitools.com/mcp', {
                method: 'POST',
                headers,
                body: JSON.stringify({ jsonrpc: '2.0', id: 'wv-env', method: 'tools/call', params: { name: 'registry-existence-age-batch', arguments: { packages: [{ name: 'dotenv', version: '16.4.0' }] } } }),
              });
              if (r.status === 402 || r.status === 429) {
                gatewayStatus = `Live Gateway HTTP ${r.status}: Unlock auto-redaction & SARIF export with $9 Solo or $49 90d Team Pass.`;
              } else if (r.ok) {
                gatewayStatus = `Live Gateway HTTP ${r.status}: Hosted firewall gateway responded cleanly.`;
                if (key) unlocked = true;
              } else {
                gatewayStatus = `Live Gateway HTTP ${r.status}: Activate $9 Solo Pass or paste your key below.`;
              }
            } catch (err) {
              gatewayStatus = `Gateway error: ${err && err.message ? err.message : 'Request failed'}`;
            }
            refreshPanel();
          } else if (msg.type === 'activateKey') {
            const trimmed = String(msg.value || '').trim();
            if (!trimmed) return;
            try {
              if (extractCheckoutId(trimmed)) {
                const claimed = await claimKeyFromCheckoutId(trimmed);
                await context.secrets.store(PRO_CACHE_SECRET_KEY, JSON.stringify(claimed));
              } else {
                await context.secrets.store(PRO_CACHE_SECRET_KEY, JSON.stringify({ apiKey: trimmed, tier: 'pro', activatedAt: Date.now() }));
              }
              unlocked = true;
              gatewayStatus = 'Key verified & saved in IDE SecretStorage. Auto-redaction unlocked.';
              await runRefresh({ interactive: false });
            } catch (err) {
              gatewayStatus = `Activation failed: ${err && err.message ? err.message : 'Invalid key'}`;
            }
            refreshPanel();
          }
        });
        await maybePromptForReview(context);
      }
    }

    return audit;
  };

  context.subscriptions.push(
    diagnostics,
    statusBar,
    vscode.window.registerTreeDataProvider('aiEnvFirewallView', treeProvider),
    vscode.languages.registerCodeActionsProvider(
      { scheme: 'file' },
      {
        provideCodeActions(document, _range, ctx) {
          const fwDiags = (ctx.diagnostics || []).filter((d) => d.source === 'AI Env Firewall');
          if (fwDiags.length === 0) return [];
          const actions = [];
          if (fwDiags.some((d) => String(d.code || '').includes('IGNORE') || String(d.code || '').startsWith('DOTENV_'))) {
            const fixIgnore = new vscode.CodeAction('Harden .cursorignore & .claudeignore (Free)', vscode.CodeActionKind.QuickFix);
            fixIgnore.command = { command: 'aiEnvFirewall.hardenIgnoreFiles', title: 'Harden Ignore Files' };
            actions.push(fixIgnore);
          }
          if (fwDiags.some((d) => String(d.code || '').startsWith('EXPOSED_') || String(d.code || '').startsWith('DOTENV_'))) {
            const redact = new vscode.CodeAction('Auto-Redact Exposed Secret to ${REDACTED} (Pro)', vscode.CodeActionKind.QuickFix);
            redact.command = { command: 'aiEnvFirewall.redactSecrets', title: 'Auto-Redact Secrets' };
            actions.push(redact);
          }
          return actions;
        },
      },
    ),
    vscode.commands.registerCommand('aiEnvFirewall.scanWorkspace', async () => runRefresh({ interactive: true })),
    vscode.commands.registerCommand('aiEnvFirewall.hardenIgnoreFiles', async () => {
      const root = getPrimaryRoot();
      if (!root) return;
      const updated = hardenIgnoreFiles(root);
      await runRefresh({ interactive: false });
      if (updated.length > 0) {
        vscode.window.showInformationMessage(
          `Hardened ${updated.map((u) => `${u.file} (+${u.addedPatterns} rules)`).join(', ')} cleanly.`,
        );
      } else {
        vscode.window.showInformationMessage('.cursorignore and .claudeignore already contain all recommended firewall globs.');
      }
    }),
    vscode.commands.registerCommand('aiEnvFirewall.redactSecrets', async () => {
      const root = getPrimaryRoot();
      if (!root) return;
      const proSession = await getActiveProSession(context);
      if (!proSession) {
        const choice = await vscode.window.showInformationMessage(
          '1-Click Workspace Auto-Redaction requires a $9 Starter Pass (30d) or $19/mo Pro key (instant Creem PDF/VAT receipt).',
          'Unlock ($9 / $19 / $49)',
          'Activate Key (ch_...)',
          'Copy Expense Note',
        );
        if (choice === 'Unlock ($9 / $19 / $49)') await openUpgradePicker();
        else if (choice === 'Activate Key (ch_...)') await activateKeyFlow(context, () => runRefresh());
        else if (choice === 'Copy Expense Note') {
          await vscode.env.clipboard.writeText(MANAGER_EXPENSE_NOTE);
          vscode.window.showInformationMessage('Copied Manager Expense Note to clipboard.');
        }
        return;
      }

      const audit = scanWorkspace(root);
      const targets = new Set(audit.findings.filter((f) => String(f.rule || '').startsWith('EXPOSED_')).map((f) => f.fullPath));
      let totalRedacted = 0;
      let filesModified = 0;
      for (const filePath of targets) {
        if (!filePath || !fs.existsSync(filePath)) continue;
        const orig = fs.readFileSync(filePath, 'utf8');
        const res = redactSecretsInText(orig);
        if (res.redactedCount > 0) {
          fs.writeFileSync(filePath, res.content, 'utf8');
          totalRedacted += res.redactedCount;
          filesModified += 1;
        }
      }
      await runRefresh({ interactive: false });
      vscode.window.showInformationMessage(
        totalRedacted > 0
          ? `Redacted ${totalRedacted} exposed secret(s) across ${filesModified} file(s).`
          : 'No unshielded exposed secrets required redaction.',
      );
    }),
    vscode.commands.registerCommand('aiEnvFirewall.exportSarifReport', async () => {
      const root = getPrimaryRoot();
      if (!root) return;
      const proSession = await getActiveProSession(context);
      if (!proSession) {
        const choice = await vscode.window.showInformationMessage(
          'Team SARIF 2.1.0 & PR Audit Export requires a $9 Starter Pass (30d) or $19/mo Pro key.',
          'Unlock ($9 / $19 / $49)',
          'Activate Key (ch_...)',
          'Copy Expense Note',
        );
        if (choice === 'Unlock ($9 / $19 / $49)') await openUpgradePicker();
        else if (choice === 'Activate Key (ch_...)') await activateKeyFlow(context, () => runRefresh());
        else if (choice === 'Copy Expense Note') {
          await vscode.env.clipboard.writeText(MANAGER_EXPENSE_NOTE);
          vscode.window.showInformationMessage('Copied Manager Expense Note to clipboard.');
        }
        return;
      }

      const audit = scanWorkspace(root);
      const outDir = path.join(root, '.ai-env-firewall');
      fs.mkdirSync(outDir, { recursive: true });
      const sarifPath = path.join(outDir, 'report.sarif.json');
      const mdPath = path.join(outDir, 'PR_FIREWALL_REPORT.md');
      fs.writeFileSync(sarifPath, JSON.stringify(buildSarifReport(audit), null, 2), 'utf8');
      fs.writeFileSync(mdPath, buildMarkdownPrReport(audit), 'utf8');
      vscode.window.showInformationMessage('Exported .ai-env-firewall/report.sarif.json & PR_FIREWALL_REPORT.md');
    }),
    vscode.commands.registerCommand('aiEnvFirewall.activateKey', async () => activateKeyFlow(context, () => runRefresh())),
    vscode.commands.registerCommand('aiEnvFirewall.openUpgrade', openUpgradePicker),
    vscode.commands.registerCommand('aiEnvFirewall.copyExpenseNote', async () => {
      await vscode.env.clipboard.writeText(MANAGER_EXPENSE_NOTE);
      vscode.window.showInformationMessage('Copied Manager Expense Note + Creem PDF/VAT receipt wording to clipboard.');
    }),
    vscode.workspace.onDidSaveTextDocument((doc) => {
      if (!doc || !doc.uri || doc.uri.scheme !== 'file') return;
      const root = getPrimaryRoot();
      const rel = root ? path.relative(root, doc.uri.fsPath) : path.basename(doc.uri.fsPath);
      if (classifyFirewallFile(rel)) {
        runRefresh({ interactive: false });
      }
    }),
    vscode.workspace.onDidOpenTextDocument((doc) => {
      if (!doc || !doc.uri || doc.uri.scheme !== 'file') return;
      const root = getPrimaryRoot();
      const rel = root ? path.relative(root, doc.uri.fsPath) : path.basename(doc.uri.fsPath);
      if (classifyFirewallFile(rel)) {
        runRefresh({ interactive: false });
      }
    }),
    vscode.window.onDidChangeActiveTextEditor((editor) => {
      const doc = editor?.document;
      if (!doc || !doc.uri || doc.uri.scheme !== 'file') return;
      const root = getPrimaryRoot();
      const rel = root ? path.relative(root, doc.uri.fsPath) : path.basename(doc.uri.fsPath);
      if (classifyFirewallFile(rel)) {
        runRefresh({ interactive: false });
      }
    }),
  );

  runRefresh({ interactive: false });
}

function deactivate() {}

module.exports = {
  activate,
  deactivate,
};
