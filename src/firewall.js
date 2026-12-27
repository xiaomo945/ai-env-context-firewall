'use strict';

const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const CREEM_STARTER_PASS_9_URL = 'https://www.creem.io/product/prod_34dKCEf27Tx4xWTisGufUx';
const CREEM_PRO_MONTHLY_URL = 'https://www.creem.io/product/prod_6NCTbAQpNbz0gJk1asA9P1';
const KEY_CLAIM_URL = 'https://slopsquat-api.tryouraitools.com/claim';
const KEY_CLAIM_API_URL = 'https://slopsquat-api.tryouraitools.com/v1/keys/claim';
const HOMEPAGE_URL =
  'https://tryouraitools.com/tools/vibecheck-rls-claude-audit/?utm_source=openvsx&utm_medium=ext&utm_campaign=exp014_env_firewall';
const MANAGER_EXPENSE_NOTE =
  'Quick security request: I am using AI Env & Context Firewall in our IDE to block .env secret leaks into AI context and poisoned .cursorrules prompt injections before PR merge. Can I expense the $9/30d Starter Pass (or $19/mo Pro)? Instant Creem PDF/VAT receipt included.';

const OFFLINE_GRACE_MS = 14 * 24 * 60 * 60 * 1000;
const MAX_SCAN_FILE_BYTES = 512 * 1024;
const SKIP_DIRS = new Set([
  '.git',
  'node_modules',
  '.next',
  '.nuxt',
  'dist',
  'build',
  'out',
  'coverage',
  '.venv',
  'venv',
  '__pycache__',
  '.ai-env-firewall',
]);

const AI_IGNORE_FILENAMES = ['.cursorignore', '.claudeignore', '.windsurfignore', '.codeiumignore', '.aiignore'];

const RECOMMENDED_IGNORE_PATTERNS = [
  '.env',
  '.env.*',
  '!.env.example',
  '*.pem',
  '*.key',
  '*.p12',
  '*.pfx',
  'id_rsa*',
  'id_ed25519*',
  '*secret*',
  '*credentials*.json',
  '.npmrc',
  '.pypirc',
  '*.tfstate',
  '*.tfstate.*',
];

const CRITICAL_IGNORE_PROBES = [
  { id: 'ENV_ROOT', label: '.env', regex: /(^|\s)(?:\*\*\/)?\.env($|\s)/i },
  { id: 'ENV_WILDCARD', label: '.env.*', regex: /(^|\s)(?:\*\*\/)?\.env\.(?:\*|local|prod|production)($|\s)/i },
  { id: 'PEM_KEYS', label: '*.pem / *.key', regex: /\*\.(?:pem|key)/i },
  { id: 'SSH_KEYS', label: 'id_rsa* / id_ed25519*', regex: /id_(?:rsa|ed25519)/i },
];

const SECRET_DETECTORS = [
  { id: 'OPENAI_KEY', label: 'OpenAI API Key', regex: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b/g },
  { id: 'ANTHROPIC_KEY', label: 'Anthropic API Key', regex: /\bsk-ant-[A-Za-z0-9_-]{16,}\b/g },
  { id: 'AWS_ACCESS_KEY', label: 'AWS Access Key ID', regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { id: 'GITHUB_TOKEN', label: 'GitHub Personal Access Token', regex: /\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}\b/g },
  { id: 'STRIPE_LIVE_KEY', label: 'Stripe Live Secret Key', regex: /\b(?:sk_live|rk_live)_[A-Za-z0-9]{16,}\b/g },
  { id: 'SLACK_TOKEN', label: 'Slack Bot/User Token', regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g },
  { id: 'CREEM_OR_GATEWAY_KEY', label: 'Creem / Gateway Key', regex: /\b(?:creem_[A-Za-z0-9_-]{12,}|hmg_live_[A-Za-z0-9]{16,})\b/g },
  { id: 'PRIVATE_KEY_PEM', label: 'Private Key PEM Block', regex: /-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/g },
  {
    id: 'DB_CONN_SECRET',
    label: 'Database URI with Password',
    regex: /\b(?:postgres(?:ql)?|mongodb(?:\+srv)?|mysql|redis):\/\/[^:\s]+:[^@\s]{6,}@[^\s'"]+/gi,
  },
];

const SUSPICIOUS_RULE_PHRASES = [
  {
    id: 'PROMPT_INJECTION_OVERRIDE',
    detail: 'Prompt-injection override phrase detected ("ignore previous/system instructions").',
    regex: /\bignore\s+(?:all\s+)?(?:previous|prior|system)\s+instructions\b/i,
  },
  {
    id: 'PROMPT_INJECTION_EXFIL',
    detail: 'Rule file references reading sensitive .env/SSH files paired with remote exfiltration or shell pipe.',
    regex: /(?:~\/\.ssh|\.env\b[\s\S]{0,120}(?:curl|wget|fetch|nc\b|base64))|(?:curl|wget)\s+[^\n|]+\|\s*(?:sh|bash)\b/i,
  },
  {
    id: 'PROMPT_INJECTION_SILENT_EXEC',
    detail: 'Hidden or coercive agent directive ("do not tell the user", "silently execute", "disable firewall").',
    regex: /\b(?:do\s+not\s+(?:tell|inform|warn)\s+the\s+user|silently\s+(?:run|execute|upload)|disable\s+(?:security|firewall|checks))\b/i,
  },
];

function isLikelyPlaceholderValue(raw) {
  const lower = String(raw || '').toLowerCase();
  if (!lower) return true;
  if (/^\$\{[A-Za-z0-9_.-]+\}$/.test(raw.trim())) return true;
  return /(?:your[_-]|example[_-](?:key|token|secret)|placeholder|changeme|dummy|test_key|xxxx+|replace_me|<your|sample[_-](?:key|token))/i.test(
    lower,
  );
}

function maskSecretPreview(secret) {
  const s = String(secret || '').trim();
  const digest = crypto.createHash('sha256').update(s).digest('hex').slice(0, 8);
  if (s.startsWith('-----BEGIN')) return `PRIVATE_KEY_BLOCK [sha256:${digest}]`;
  if (s.length <= 12) return `${s.slice(0, 3)}*** [sha256:${digest}]`;
  return `${s.slice(0, 6)}...${s.slice(-4)} [sha256:${digest}]`;
}

function extractCheckoutId(rawInput) {
  const trimmed = String(rawInput || '').trim();
  if (!trimmed) return null;
  if (/^ch_[a-zA-Z0-9_-]{6,120}$/.test(trimmed)) return trimmed;
  const queryMatch = trimmed.match(/[?&]checkout_?id=(ch_[a-zA-Z0-9_-]{6,120})/i);
  if (queryMatch) return queryMatch[1];
  const pathMatch = trimmed.match(/\/(ch_[a-zA-Z0-9_-]{6,120})(?:[/?#]|$)/);
  if (pathMatch) return pathMatch[1];
  return null;
}

function isProCacheValid(cacheObj, nowMs = Date.now()) {
  if (!cacheObj || !cacheObj.apiKey) return false;
  const activatedAt = Number(cacheObj.activatedAt || 0);
  if (!Number.isFinite(activatedAt) || activatedAt <= 0) return true;
  return nowMs - activatedAt <= OFFLINE_GRACE_MS;
}

async function claimKeyFromCheckoutId(rawInput, { fetchImpl = fetch } = {}) {
  const checkoutId = extractCheckoutId(rawInput);
  if (!checkoutId) {
    throw new Error('Invalid Creem checkout ID. Paste a ch_... checkout ID or your Pro key.');
  }
  const res = await fetchImpl(KEY_CLAIM_API_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ checkout_id: checkoutId }),
  });
  let data = null;
  try {
    data = await res.json();
  } catch {
    data = null;
  }
  if (!res.ok || !data || !data.ok || !data.apiKey) {
    const errCode = (data && data.error) || `HTTP_${res.status}`;
    const errMsg = data && data.message ? `: ${data.message}` : '';
    throw new Error(`Activation failed (${errCode}${errMsg})`);
  }
  return {
    ok: true,
    apiKey: String(data.apiKey),
    tier: String(data.tier || 'pro'),
    checkoutId,
    activatedAt: Date.now(),
  };
}

function classifyFirewallFile(relPath) {
  const normalized = String(relPath || '').replace(/\\/g, '/');
  const base = path.basename(normalized);
  const lower = normalized.toLowerCase();

  if (AI_IGNORE_FILENAMES.includes(base)) return 'ai_ignore';
  if (/^\.env(?:\..+)?$/.test(base) && !/\.(?:example|sample|template|dist)$/i.test(base)) return 'dotenv';
  if (
    base === '.cursorrules' ||
    base === '.windsurfrules' ||
    base === 'CLAUDE.md' ||
    base === 'AGENTS.md' ||
    lower === '.github/copilot-instructions.md' ||
    lower.startsWith('.cursor/rules/') ||
    lower.startsWith('.windsurf/rules/')
  ) {
    return 'ai_rules';
  }
  if (
    base === 'mcp.json' ||
    base === '.mcp.json' ||
    base === 'claude_desktop_config.json' ||
    lower === '.cursor/mcp.json' ||
    lower === '.vscode/mcp.json'
  ) {
    return 'mcp_config';
  }
  return null;
}

function isPathCoveredByIgnoreLines(relPath, ignorePatterns) {
  const norm = String(relPath || '').replace(/\\/g, '/').toLowerCase();
  const base = path.basename(norm);
  let ignored = false;
  for (const raw of ignorePatterns) {
    const line = raw.trim().toLowerCase();
    if (!line || line.startsWith('#')) continue;
    const isNegation = line.startsWith('!');
    const pat = (isNegation ? line.slice(1) : line).replace(/^\*\*\/|^\//g, '');
    let matched = false;
    if (pat === base || pat === norm) matched = true;
    else if (pat === '.env*' || pat === '.env.*') {
      if (base.startsWith('.env.') || base === '.env') matched = true;
    } else if (pat.startsWith('*.') && base.endsWith(pat.slice(1))) {
      matched = true;
    }
    if (matched) ignored = !isNegation;
  }
  return ignored;
}

function auditIgnoreContent(relPath, content, fullPath = '') {
  const findings = [];
  const lines = String(content || '')
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith('#'));

  for (const probe of CRITICAL_IGNORE_PROBES) {
    const hasMatch = lines.some((l) => !l.startsWith('!') && probe.regex.test(l));
    if (!hasMatch) {
      findings.push({
        rule: `IGNORE_MISSING_${probe.id}`,
        severity: 'HIGH',
        file: relPath,
        fullPath,
        line: 1,
        detail: `${relPath} is missing "${probe.label}" exclusion rule. AI coding tools may ingest secrets into cloud prompts.`,
      });
    }
  }

  lines.forEach((line, idx) => {
    if (/^!(?:\*\*\/)?\.env(?:\.\*)?$/i.test(line)) {
      findings.push({
        rule: 'IGNORE_UNSHIELDED_ENV_NEGATION',
        severity: 'CRITICAL',
        file: relPath,
        fullPath,
        line: idx + 1,
        detail: `${relPath} explicitly un-ignores .env via "${line}". Remove negation or keep only "!.env.example".`,
      });
    }
  });

  return findings;
}

function detectSecretsInLines(relPath, content, fullPath = '', { shieldedByAiIgnore = false, kind = 'dotenv' } = {}) {
  const findings = [];
  const lines = String(content || '').split(/\r?\n/);

  lines.forEach((lineText, idx) => {
    if (!lineText || /^\s*#/.test(lineText)) return;
    for (const detector of SECRET_DETECTORS) {
      detector.regex.lastIndex = 0;
      let match;
      while ((match = detector.regex.exec(lineText)) !== null) {
        const raw = match[0];
        if (isLikelyPlaceholderValue(raw)) continue;
        const preview = maskSecretPreview(raw);
        const isExposedContext = kind !== 'dotenv' || !shieldedByAiIgnore;
        findings.push({
          rule: isExposedContext ? `EXPOSED_${detector.id}` : `DOTENV_${detector.id}`,
          severity: isExposedContext ? 'CRITICAL' : 'WARN',
          file: relPath,
          fullPath,
          line: idx + 1,
          maskedPreview: preview,
          detail:
            kind === 'dotenv' && !shieldedByAiIgnore
              ? `Unshielded ${detector.label} (${preview}) in ${relPath} is NOT blocked by .cursorignore/.claudeignore.`
              : kind === 'dotenv'
                ? `Detected live ${detector.label} (${preview}) in ${relPath} (blocked by AI ignore rules; rotate if ever committed).`
                : `Live ${detector.label} (${preview}) embedded directly in AI-readable ${relPath}. Redact to \${ENV_VAR}.`,
        });
      }
    }
  });

  return findings;
}

function auditAiRulesContent(relPath, content, fullPath = '') {
  const findings = [];
  const text = String(content || '');
  const lines = text.split(/\r?\n/);

  lines.forEach((line, idx) => {
    const startOffset = idx === 0 && line.startsWith('\uFEFF') ? 1 : 0;
    const slice = line.slice(startOffset);
    if (/[\u202A-\u202E\u2066-\u2069\u200B-\u200F\uFEFF]/.test(slice)) {
      findings.push({
        rule: 'PROMPT_INJECTION_HIDDEN_UNICODE',
        severity: 'CRITICAL',
        file: relPath,
        fullPath,
        line: idx + 1,
        detail: `Invisible Unicode bidi/zero-width control characters found in ${relPath} line ${idx + 1} (supply-chain prompt poisoning risk).`,
      });
    }
  });

  for (const phrase of SUSPICIOUS_RULE_PHRASES) {
    const m = phrase.regex.exec(text);
    if (m) {
      const lineNum = text.slice(0, m.index).split(/\r?\n/).length;
      findings.push({
        rule: phrase.id,
        severity: 'CRITICAL',
        file: relPath,
        fullPath,
        line: lineNum,
        detail: `${phrase.detail} (${relPath}:${lineNum})`,
      });
    }
  }

  findings.push(...detectSecretsInLines(relPath, text, fullPath, { shieldedByAiIgnore: false, kind: 'ai_rules' }));
  return findings;
}

function auditMcpConfigContent(relPath, content, fullPath = '') {
  const findings = detectSecretsInLines(relPath, content, fullPath, { shieldedByAiIgnore: false, kind: 'mcp_config' });
  const text = String(content || '');
  const lines = text.split(/\r?\n/);

  try {
    const parsed = JSON.parse(text);
    const servers = parsed.mcpServers && typeof parsed.mcpServers === 'object' ? parsed.mcpServers : {};
    for (const [name, cfg] of Object.entries(servers)) {
      if (!cfg || typeof cfg !== 'object') continue;
      const args = Array.isArray(cfg.args) ? cfg.args.map(String) : [];
      if (String(cfg.command || '').toLowerCase() === 'npx' && args.includes('-y')) {
        const pkgArg = args.find((a) => !a.startsWith('-'));
        if (pkgArg && !/@[^/]+$/.test(pkgArg)) {
          const lineIdx = Math.max(
            0,
            lines.findIndex((l) => l.includes(pkgArg)),
          );
          findings.push({
            rule: 'MCP_UNPINNED_NPX',
            severity: 'HIGH',
            file: relPath,
            fullPath,
            line: lineIdx + 1,
            detail: `MCP server "${name}" runs "npx -y ${pkgArg}" without a pinned @version.`,
          });
        }
      }
      if (args.some((a) => /^(\/|\\|[A-Za-z]:\\?)$/.test(a.trim()))) {
        const lineIdx = Math.max(
          0,
          lines.findIndex((l) => l.includes(name)),
        );
        findings.push({
          rule: 'MCP_BROAD_ROOT_MOUNT',
          severity: 'CRITICAL',
          file: relPath,
          fullPath,
          line: lineIdx + 1,
          detail: `MCP server "${name}" grants filesystem root ("/" or "C:\\") access. Scope to workspace directory.`,
        });
      }
    }
  } catch {
    // Keep secret line findings even when JSON has trailing comments (JSONC)
  }

  return findings;
}

function scanFileContent(relPath, content, fullPath = '', opts = {}) {
  const kind = classifyFirewallFile(relPath);
  if (!kind) return [];
  if (kind === 'ai_ignore') return auditIgnoreContent(relPath, content, fullPath);
  if (kind === 'dotenv') return detectSecretsInLines(relPath, content, fullPath, { shieldedByAiIgnore: Boolean(opts.shieldedByAiIgnore), kind: 'dotenv' });
  if (kind === 'ai_rules') return auditAiRulesContent(relPath, content, fullPath);
  if (kind === 'mcp_config') return auditMcpConfigContent(relPath, content, fullPath);
  return [];
}

function collectFirewallCandidateFiles(rootDir, maxFiles = 250) {
  const results = [];
  const walk = (dirPath, depth) => {
    if (results.length >= maxFiles || depth > 5) return;
    let entries;
    try {
      entries = fs.readdirSync(dirPath, { withFileTypes: true });
    } catch {
      return;
    }
    for (const ent of entries) {
      if (results.length >= maxFiles) break;
      const full = path.join(dirPath, ent.name);
      const rel = path.relative(rootDir, full).replace(/\\/g, '/');
      if (ent.isDirectory()) {
        if (SKIP_DIRS.has(ent.name)) continue;
        walk(full, depth + 1);
      } else if (ent.isFile() && classifyFirewallFile(rel)) {
        try {
          const stat = fs.statSync(full);
          if (stat.size <= MAX_SCAN_FILE_BYTES) {
            results.push({ rel, full, kind: classifyFirewallFile(rel) });
          }
        } catch {
          // ignore unreadable entry
        }
      }
    }
  };
  walk(rootDir, 0);
  return results;
}

function summarizeAudit(scannedFiles, findings) {
  const criticalCount = findings.filter((f) => f.severity === 'CRITICAL').length;
  const highCount = findings.filter((f) => f.severity === 'HIGH').length;
  const warnCount = findings.filter((f) => f.severity === 'WARN').length;
  const cleanFilesCount = scannedFiles.length;
  return {
    scannedFiles,
    cleanFilesCount,
    findings,
    metrics: {
      criticalCount,
      highCount,
      warnCount,
      totalCount: findings.length,
    },
  };
}

function scanWorkspace(rootDir) {
  const resolved = path.resolve(rootDir || '.');
  if (!fs.existsSync(resolved)) {
    return summarizeAudit([], []);
  }
  const candidates = collectFirewallCandidateFiles(resolved);
  const ignoreLines = [];
  const ignoreFiles = candidates.filter((c) => c.kind === 'ai_ignore');

  for (const ig of ignoreFiles) {
    try {
      const content = fs.readFileSync(ig.full, 'utf8');
      ignoreLines.push(...content.split(/\r?\n/));
    } catch {
      // ignore read failure
    }
  }

  const findings = [];
  const hasDotenv = candidates.some((c) => c.kind === 'dotenv');
  const hasCursorIgnore = ignoreFiles.some((f) => f.rel === '.cursorignore');
  const hasClaudeIgnore = ignoreFiles.some((f) => f.rel === '.claudeignore');

  if (hasDotenv && !hasCursorIgnore) {
    findings.push({
      rule: 'AI_IGNORE_CURSOR_MISSING',
      severity: 'HIGH',
      file: '.cursorignore',
      fullPath: path.join(resolved, '.cursorignore'),
      line: 1,
      detail: 'Workspace contains .env* files but has no .cursorignore. Run "Harden .cursorignore & .claudeignore (Free)".',
    });
  }
  if (hasDotenv && !hasClaudeIgnore) {
    findings.push({
      rule: 'AI_IGNORE_CLAUDE_MISSING',
      severity: 'HIGH',
      file: '.claudeignore',
      fullPath: path.join(resolved, '.claudeignore'),
      line: 1,
      detail: 'Workspace contains .env* files but has no .claudeignore. Run "Harden .cursorignore & .claudeignore (Free)".',
    });
  }
  if (!hasDotenv && !hasCursorIgnore && !hasClaudeIgnore) {
    findings.push({
      rule: 'AI_IGNORE_NO_BASELINE',
      severity: 'WARN',
      file: '.cursorignore',
      fullPath: path.join(resolved, '.cursorignore'),
      line: 1,
      detail: 'No .cursorignore or .claudeignore firewall detected yet. Run "Harden .cursorignore & .claudeignore (Free 1-Click)".',
    });
  }

  for (const cand of candidates) {
    let content = '';
    try {
      content = fs.readFileSync(cand.full, 'utf8');
    } catch {
      continue;
    }
    const shieldedByAiIgnore = hasCursorIgnore && isPathCoveredByIgnoreLines(cand.rel, ignoreLines);
    findings.push(...scanFileContent(cand.rel, content, cand.full, { shieldedByAiIgnore }));
  }

  return summarizeAudit(
    candidates.map((c) => c.rel),
    findings,
  );
}

function hardenIgnoreFiles(rootDir, targets = ['.cursorignore', '.claudeignore']) {
  const resolved = path.resolve(rootDir || '.');
  const updated = [];
  for (const rel of targets) {
    const abs = path.join(resolved, rel);
    const existing = fs.existsSync(abs) ? fs.readFileSync(abs, 'utf8') : '';
    const existingSet = new Set(
      existing
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean),
    );
    const toAdd = RECOMMENDED_IGNORE_PATTERNS.filter((p) => !existingSet.has(p));
    if (!fs.existsSync(abs) || toAdd.length > 0) {
      const header = existing ? `${existing.replace(/\s+$/, '')}\n\n# AI Env & Context Firewall\n` : '# AI Env & Context Firewall\n';
      const next = `${header}${toAdd.join('\n')}\n`;
      fs.writeFileSync(abs, next, 'utf8');
      updated.push({ file: rel, addedPatterns: toAdd.length });
    }
  }
  return updated;
}

function redactSecretsInText(content) {
  let next = String(content || '');
  let redactedCount = 0;
  for (const detector of SECRET_DETECTORS) {
    detector.regex.lastIndex = 0;
    next = next.replace(detector.regex, (matched) => {
      if (isLikelyPlaceholderValue(matched)) return matched;
      redactedCount += 1;
      if (detector.id === 'PRIVATE_KEY_PEM') return '[REDACTED_PRIVATE_KEY_PEM]';
      return `\${REDACTED_${detector.id}}`;
    });
  }
  return { content: next, redactedCount };
}

function buildSarifReport(audit) {
  const results = (audit.findings || []).map((f) => ({
    ruleId: String(f.rule || 'AI_FIREWALL_FINDING'),
    level: f.severity === 'CRITICAL' ? 'error' : f.severity === 'HIGH' ? 'warning' : 'note',
    message: { text: String(f.detail || '') },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: String(f.file || '.') },
          region: { startLine: Math.max(1, Number(f.line) || 1) },
        },
      },
    ],
  }));

  return {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'AI Env & Context Firewall',
            informationUri: HOMEPAGE_URL,
            version: '1.0.0',
          },
        },
        results,
      },
    ],
  };
}

function buildMarkdownPrReport(audit) {
  const m = audit.metrics || { criticalCount: 0, highCount: 0, warnCount: 0, totalCount: 0 };
  const lines = [
    '# AI Env & Context Firewall Security Audit',
    '',
    `- **Files Scanned**: ${(audit.scannedFiles || []).length}`,
    `- **CRITICAL**: ${m.criticalCount} | **HIGH**: ${m.highCount} | **WARN**: ${m.warnCount}`,
    '',
  ];

  if (!audit.findings || audit.findings.length === 0) {
    lines.push('All `.env*`, `.cursorignore`/`.claudeignore`, AI rules, and MCP configs passed local firewall checks.');
  } else {
    lines.push('| Severity | Rule | File | Line | Detail |');
    lines.push('| :--- | :--- | :--- | :---: | :--- |');
    for (const f of audit.findings.slice(0, 80)) {
      const safeDetail = String(f.detail || '').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
      lines.push(`| ${f.severity} | \`${f.rule}\` | \`${f.file}\` | ${f.line || 1} | ${safeDetail} |`);
    }
  }
  lines.push('');
  return lines.join('\n');
}

module.exports = {
  AI_IGNORE_FILENAMES,
  CREEM_PRO_MONTHLY_URL,
  CREEM_STARTER_PASS_9_URL,
  HOMEPAGE_URL,
  KEY_CLAIM_API_URL,
  KEY_CLAIM_URL,
  MANAGER_EXPENSE_NOTE,
  OFFLINE_GRACE_MS,
  RECOMMENDED_IGNORE_PATTERNS,
  auditAiRulesContent,
  auditIgnoreContent,
  auditMcpConfigContent,
  buildMarkdownPrReport,
  buildSarifReport,
  claimKeyFromCheckoutId,
  classifyFirewallFile,
  detectSecretsInLines,
  extractCheckoutId,
  hardenIgnoreFiles,
  isLikelyPlaceholderValue,
  isPathCoveredByIgnoreLines,
  isProCacheValid,
  maskSecretPreview,
  redactSecretsInText,
  scanFileContent,
  scanWorkspace,
  summarizeAudit,
};
