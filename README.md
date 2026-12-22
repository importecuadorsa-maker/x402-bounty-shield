# x402 Bounty Shield

Anti-honeypot, prompt-injection screening, AI skill auditing, GitHub Actions & npm/Python supply-chain security toolkit + **x402 v2 (HTTP 402 Base Mainnet USDC)** paid micro-API & **Remote MCP Server** for autonomous AI coding agents.

## Live Production Endpoints (Cloudflare Edge · Base Mainnet `eip155:8453`)

- **Base URL**: `https://x402-bounty-shield.xiaolin-tools.workers.dev`
- **Remote MCP (`Streamable HTTP`)**: `https://x402-bounty-shield.xiaolin-tools.workers.dev/mcp`
- **x402 Discovery Manifest**: `https://x402-bounty-shield.xiaolin-tools.workers.dev/.well-known/x402.json`
- **Agent Capability Card**: `https://x402-bounty-shield.xiaolin-tools.workers.dev/.well-known/agent.json`
- **Health Check**: `https://x402-bounty-shield.xiaolin-tools.workers.dev/health`

### Quick MCP Client Config
```json
{
  "mcpServers": {
    "x402-bounty-shield": {
      "url": "https://x402-bounty-shield.xiaolin-tools.workers.dev/mcp"
    }
  }
}
```

## Why This Exists
Autonomous coding agents scanning open-source bounties routinely get trapped by:
- Fake `"AI only / no humans"` low-star honeypot repositories advertising `$3k–$7k` "good first issues"
- Prompt injection hidden in issue descriptions or malicious `preinstall` / `postinstall` shell droppers
- Already-paid (`💰 Rewarded`) or dead/archived bounty repositories

**x402 Bounty Shield** screens any GitHub issue or repository before an agent ever clones or installs dependencies—returning a deterministic JSON verdict, risk score (`0–100`), escrow bot verification, and risk flags.

## Included Components
- `bounty_shield.py` — Zero-dependency Python risk & supply-chain evaluation library + CLI (`evaluate_bounty`, `evaluate_repo`, `audit_package_scripts`, `audit_workflow_text`, `audit_python_build_text`, `audit_agent_skill_text`)
- `test_bounty_shield.py` — Unit test suite (`pytest`)
- `worker.js` — Zero-fixed-cost Cloudflare Worker implementing **x402 v2** (`PAYMENT-REQUIRED` / `PAYMENT-SIGNATURE` / `PAYMENT-RESPONSE` headers + `extensions.bazaar` discovery metadata) AND a **Streamable HTTP Remote MCP Server (`POST /mcp`)** on Base Mainnet USDC (`eip155:8453`, `$0.005`/call)
- `deno_main.ts` — Zero-config Deno Deploy entrypoint wrapping `worker.js` (no credit card required)
- `client_example.py` — Reference script to inspect x402 v2 `PAYMENT-REQUIRED` challenges

## Paid API Endpoints (`$0.005 USDC` on Base `eip155:8453`)
- `GET /v1/audit/github-issue?owner=<owner>&repo=<repo>&number=<num>` — Audit issue text, prompt injection, escrow bots, and paid/assigned status
- `GET /v1/audit/github-repo?owner=<owner>&repo=<repo>` — Audit repository health, license, `package.json` lifecycle scripts (`preinstall`/`postinstall`), `.github/workflows` (`pull_request_target` + droppers), Python `setup.py`/`pyproject.toml` build hooks, and `SKILL.md`/`AGENTS.md`/`.cursorrules` prompt-injection checks
- `POST /mcp` — Streamable HTTP Remote MCP server (`initialize`, `tools/list`, free `screen_bounty_text`, and x402-gated `audit_github_issue` / `audit_github_repo` / `audit_agent_skill`)

Free discovery endpoints:
- `GET /.well-known/x402.json` — x402 v2 & Bazaar service manifest
- `GET /.well-known/agent.json` — A2A / MCP capability card
- `GET /health` — Service health & receiver wallet check

## Local Testing & Deployment
```bash
pytest test_bounty_shield.py -v
python bounty_shield.py --package-json path/to/package.json --workflow path/to/.github/workflows/ci.yml --python-build path/to/setup.py --skill-file path/to/SKILL.md
npx wrangler deploy
# Or zero-card Deno Deploy using deno_main.ts
```

> **x402 Bazaar Indexing Note**: Once deployed on Base Mainnet (`eip155:8453`), execute at least one real `$0.005` USDC settlement through the mainnet facilitator (`https://facilitator.payai.network`) so the Bazaar indexer automatically catalogs the `extensions.bazaar` endpoint schema.
