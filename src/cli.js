'use strict';

const fs = require('node:fs');
const path = require('node:path');
const {
  CREEM_PRO_MONTHLY_URL,
  CREEM_STARTER_PASS_9_URL,
  KEY_CLAIM_URL,
  buildMarkdownPrReport,
  buildSarifReport,
  scanWorkspace,
} = require('./firewall');

function parseCliArgs(argv) {
  const opts = {
    dir: '.',
    sarif: '',
    failOnCritical: false,
    json: false,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--dir' && argv[i + 1]) opts.dir = argv[++i];
    else if (arg === '--sarif' && argv[i + 1]) opts.sarif = argv[++i];
    else if (arg === '--fail-on-critical') opts.failOnCritical = true;
    else if (arg === '--json') opts.json = true;
  }
  return opts;
}

function resolveSafeSarifPath(rootDir, rawSarifPath) {
  const clean = String(rawSarifPath || '').trim();
  if (!clean) return '';
  const resolvedRoot = path.resolve(rootDir);
  const candidate = path.resolve(resolvedRoot, clean);
  if (candidate !== resolvedRoot && !candidate.startsWith(resolvedRoot + path.sep)) {
    throw new Error('sarif-output path must stay inside the target workspace directory.');
  }
  return candidate;
}

function writeGithubOutputs(outputPath, values) {
  if (!outputPath) return;
  const lines = Object.entries(values).map(([k, v]) => `${k}=${String(v ?? '').replace(/\r?\n/g, ' ')}`);
  fs.appendFileSync(outputPath, lines.join('\n') + '\n', 'utf8');
}

function buildCiSummary(audit, { sarifPath = '' } = {}) {
  const lines = [buildMarkdownPrReport(audit).trimEnd()];
  if (sarifPath) {
    lines.push(`- **SARIF 2.1.0 Report**: \`${sarifPath}\``);
  }
  lines.push(
    '',
    '### Team IDE Firewall & One-Click Redaction (Creem Direct - Company Card Friendly)',
    `- **30-Day Starter Pass ($9 one-time for 30 days)**: [Get $9 Starter Pass via Creem](${CREEM_STARTER_PASS_9_URL})`,
    `- **Starter Pro ($19/mo, cancel anytime)**: [Subscribe via Creem](${CREEM_PRO_MONTHLY_URL})`,
    `- **Instant Activation**: [Claim Key from Creem Checkout ID](${KEY_CLAIM_URL})`,
    '',
  );
  return lines.join('\n');
}

async function runCli({
  dir = '.',
  sarif = '',
  failOnCritical = false,
  json = false,
  stepSummaryPath = process.env.GITHUB_STEP_SUMMARY || '',
  githubOutputPath = process.env.GITHUB_OUTPUT || '',
} = {}) {
  const rootDir = path.resolve(String(dir || '.'));
  const audit = scanWorkspace(rootDir);
  let resolvedSarif = '';

  if (sarif) {
    resolvedSarif = resolveSafeSarifPath(rootDir, sarif);
    fs.mkdirSync(path.dirname(resolvedSarif), { recursive: true });
    fs.writeFileSync(resolvedSarif, JSON.stringify(buildSarifReport(audit), null, 2), 'utf8');
  }

  const relativeSarif = resolvedSarif ? path.relative(rootDir, resolvedSarif).replace(/\\/g, '/') : '';
  const summaryMd = buildCiSummary(audit, { sarifPath: relativeSarif });

  if (stepSummaryPath) {
    fs.appendFileSync(stepSummaryPath, `${summaryMd}\n`, 'utf8');
  }

  writeGithubOutputs(githubOutputPath, {
    files_scanned: audit.scannedFiles.length,
    critical_count: audit.metrics.criticalCount,
    high_count: audit.metrics.highCount,
    warn_count: audit.metrics.warnCount,
    sarif_path: relativeSarif,
  });

  if (json) {
    console.log(JSON.stringify(audit, null, 2));
  } else {
    console.log(summaryMd);
  }

  if (failOnCritical && audit.metrics.criticalCount > 0) {
    return { exitCode: 1, audit, sarifPath: relativeSarif };
  }
  return { exitCode: 0, audit, sarifPath: relativeSarif };
}

if (require.main === module) {
  const opts = parseCliArgs(process.argv.slice(2));
  runCli(opts)
    .then((res) => {
      process.exitCode = res.exitCode;
    })
    .catch((err) => {
      console.error(`[ai-env-context-firewall] Error: ${err && err.message ? err.message : String(err)}`);
      process.exitCode = 1;
    });
}

module.exports = {
  buildCiSummary,
  parseCliArgs,
  resolveSafeSarifPath,
  runCli,
  writeGithubOutputs,
};
