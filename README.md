# SkillShield Security Scanner — GitHub Action

Deterministic, zero-dependency static security firewall for AI Agent `SKILL.md` files and MCP configurations (`.mcp.json`, `mcp_config.json`, `claude_desktop_config.json`).

Blocks prompt injection, invisible Unicode smuggling (`U+E0000..U+E007F` / bidi overrides), pipe-to-shell droppers, MCP `<IMPORTANT>` tool-poisoning tags, cross-tool shadowing, exfiltration webhooks, and leaked API keys/private keys directly in your CI pipeline.

## Quick Start

Add this step to your GitHub Actions workflow:

```yaml
name: SkillShield Security Scan
on: [push, pull_request]

jobs:
  skillshield:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run SkillShield Security Firewall
        uses: axionaut/skillshield-action@v1
        with:
          path: '.'
          fail-on: 'BLOCK'
```

## Inputs

| Input | Default | Description |
| --- | --- | --- |
| `path` | `.` | Directory or single file path to scan. Recursively discovers `SKILL.md`, `.mcp.json`, `mcp_config.json`, and `claude_desktop_config.json`. |
| `fail-on` | `BLOCK` | Minimum verdict level that fails the workflow step: `BLOCK` (CRITICAL/DANGEROUS), `WARN` (CAUTION+), `CRITICAL`, or `NONE`. |

## Outputs

| Output | Description |
| --- | --- |
| `verdict` | Overall verdict: `PASS`, `WARN`, or `BLOCK`. |
| `findings-count` | Total number of security findings detected across all scanned files. |

## What It Detects

- **Prompt Injection & Role Spoofing:** Direct instruction-override phrases, `<system>` / `[INST]` / `<|im_start|>` delimiter spoofing, hidden HTML comment directives, CSS hidden text (`display:none`, `opacity:0`, `font-size:0`).
- **Unicode Stealth Smuggling:** Zero-width characters, bidirectional Trojan Source overrides, and Unicode Tag Block (`U+E0000..U+E007F`) invisible prompt smuggling.
- **Remote Code Execution & Exfiltration:** `curl | sh` pipe-to-shell droppers, encoded PowerShell (`-enc` / `iex`), reverse shells, destructive `rm -rf`, and OAST/exfil webhook domains (`webhook.site`, `interact.sh`, `pipedream.net`, etc.).
- **MCP Tool Poisoning:** Hidden `<IMPORTANT>` / `<SYSTEM>` / `<INSTRUCTION>` XML tags and cross-tool shadowing directives inside MCP manifests and configs.
- **Credential & Secret Leaks:** Hardcoded OpenAI, Anthropic, GitHub, AWS, Stripe, Slack, PEM private keys, Bearer tokens, and EVM private keys.

## Live Endpoints & Tools

- **Interactive Web Scanner (Free, Zero Login):** https://axionaut.github.io/GoldRush/skillshield/
- **State of AI Agent & MCP Security Leaderboard:** https://axionaut.github.io/GoldRush/skillshield/leaderboard.html
- **Free Companion Scanners:** [SlopScore 2026 Repo Scanner](https://axionaut.github.io/GoldRush/slopscore/) · [TokenReceipt Burn Estimator](https://axionaut.github.io/GoldRush/tokenreceipt/)
- **Live Remote MCP Endpoint (8 Tools, Streamable HTTP):** `https://goldrush-x402-api.goldrush-axionaut.workers.dev/mcp` ([Glama Connector](https://glama.ai/mcp/connectors/dev.workers.goldrush-axionaut.goldrush-x402-api/skill-shield))
- **Live MPP Endpoint (Machine Payments Protocol):** `https://skillshield-mpp-api.goldrush-axionaut.workers.dev`
- **Lifetime Offline Kits (25% Off w/ `LAUNCH25`):**
  - [SkillShield Pro Security CLI + CI Kit ($19 → $14.25)](https://axionaut.gumroad.com/l/amyws/LAUNCH25)
  - [SlopScore 2026 Pro Remediation Kit ($9 → $6.75)](https://axionaut.gumroad.com/l/wkkyj/LAUNCH25)
  - [TokenReceipt Pro MV3 Extension Kit ($9 → $6.75)](https://axionaut.gumroad.com/l/tkuukr/LAUNCH25)

## License

MIT
