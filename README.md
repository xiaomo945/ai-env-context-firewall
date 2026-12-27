# AI Env & Context Firewall (Open VSX, VS Code & GitHub Action)

- **Install on VS Code Marketplace**: [marketplace.visualstudio.com/items?itemName=flyinghippo.ai-env-context-firewall](https://marketplace.visualstudio.com/items?itemName=flyinghippo.ai-env-context-firewall)
- **Install on Open VSX (Cursor / Windsurf / VSCodium)**: [open-vsx.org/extension/flyinghippo/ai-env-context-firewall](https://open-vsx.org/extension/flyinghippo/ai-env-context-firewall)
- **GitHub Marketplace Action**: [github.com/marketplace/actions/ai-env-context-firewall](https://github.com/marketplace/actions/ai-env-context-firewall)
- **Free Companion Web Tool**: [tryouraitools.com/tools/vibecheck-rls-claude-audit/](https://tryouraitools.com/tools/vibecheck-rls-claude-audit/?utm_source=github&utm_medium=readme&utm_campaign=exp014_env_firewall)

Protect **Cursor, Windsurf, Claude Code, Cline, and VS Code** workspaces from silent **`.env` secret ingestion** and **poisoned `.cursorrules` / `AGENTS.md` / `CLAUDE.md` prompt injections** (100% local zero-upload scanning).

| Tier | Capabilities Included | Price | Instant Action (Company Card VAT Receipt) |
| :--- | :--- | :---: | :--- |
| **Free Local Firewall** | Unlimited `.env*`, `.cursorrules`, `AGENTS.md`, `mcp.json` scan + **1-Click `.cursorignore` & `.claudeignore` Hardening** | `$0` | Built-In |
| **30-Day Starter Pass** | 1-Click **Auto-Redact (`${REDACTED_*}`)** across AI context + **SARIF 2.1.0 & PR Security Audit Export** | **`$9` / 30d** | [Get $9 Starter Pass via Creem](https://www.creem.io/product/prod_34dKCEf27Tx4xWTisGufUx?utm_source=openvsx&utm_medium=readme&utm_campaign=exp014_env_firewall) |
| **Starter Pro Monthly** | Full team workspace auto-redaction + 14-day offline grace + PR blocker export (cancel anytime) | **`$19` / mo** | [Get Monthly Pro via Creem](https://www.creem.io/product/prod_6NCTbAQpNbz0gJk1asA9P1?utm_source=openvsx&utm_medium=readme&utm_campaign=exp014_env_firewall) |

> **Company Card Friendly (1-Field Key, Zero Account Required):**
> - **Instant 1-Field Activation**: Paste your Creem Checkout ID (`ch_...`) via `AI Env Firewall: Activate Pro Key or Creem Checkout ID` (or claim online at [slopsquat-api.tryouraitools.com/claim](https://slopsquat-api.tryouraitools.com/claim)).
> - **60-Second Expense Approval**: Run `AI Env Firewall: Copy Manager Expense Note` in Command Palette for instant PDF/VAT receipt reimbursement copy.

## What It Catches Locally (Zero Secrets Uploaded)

1. **Missing or Bypassed AI Ignore Rules (`.cursorignore`, `.claudeignore`, `.windsurfignore`, `.aiignore`)**:
   - Detects workspaces with `.env*` credentials missing ignore files or missing critical exclusions (`.env`, `.env.*`, `*.pem`, `*.key`, `id_rsa*`).
   - Catches dangerous `!.env` negations that accidentally expose production secrets back to cloud LLM context windows.
2. **Exposed Secrets in AI Context & MCP Configs**:
   - Flags unshielded OpenAI (`sk-`), Anthropic (`sk-ant-`), AWS (`AKIA`/`ASIA`), GitHub (`ghp_`/`github_pat_`), Stripe (`sk_live_`), Slack (`xoxb-`), PEM private keys, and Database URIs with passwords inside `.env*`, `.cursorrules`, `CLAUDE.md`, `AGENTS.md`, and `.mcp.json` (returning SHA-256 masked previews only).
3. **Poisoned Rules & Prompt Injection Detection**:
   - Catches invisible Unicode bidi/zero-width override payloads (`U+202E`, `U+200B`, non-BOM `U+FEFF`), `ignore previous instructions` hijacks, `curl | bash` exfiltration pipes, broad `/` MCP mounts, and unpinned `npx -y` commands.

## Free Companion GitHub PR Firewall Action (`@v1`)

Block `.env` leaks and poisoned `.cursorrules` files directly in Pull Requests with SARIF 2.1.0 Code Scanning integration:

```yaml
name: AI Env & Context Firewall
on: [pull_request]
jobs:
  ai-context-firewall:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: xiaomo945/ai-env-context-firewall@v1
        with:
          target-dir: '.'
          sarif-output: '.ai-env-firewall/report.sarif.json'
          fail-on-critical: 'true'
```

## Related Track B Developer Security Toolkits

- **VibeCheck RLS & Claude Security Audit**: [tryouraitools.com/tools/vibecheck-rls-claude-audit/](https://tryouraitools.com/tools/vibecheck-rls-claude-audit/?utm_source=openvsx&utm_medium=ext&utm_campaign=exp014_env_firewall)
- **Full Indie & Team Toolkit Catalog**: [tryouraitools.com/kit/](https://tryouraitools.com/kit/?utm_source=openvsx&utm_medium=ext&utm_campaign=exp014_env_firewall)

## License

MIT
