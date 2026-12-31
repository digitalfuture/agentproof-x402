# AgentProof — Ed25519 Web Attestation, A2A Notary & Signed Diff Oracle (`x402` + `MCP`)

[![AgentProof — Serverdex Report Card](https://serverdex.io/server/io-github-digitalfuture-agentproof-x402/report-badge.svg)](https://serverdex.io/server/io-github-digitalfuture-agentproof-x402?utm_source=report-badge)

<!-- QUICK_PAY_START -->
## Quick Payment Options (Card or Crypto)

- **💳 Card / Apple Pay (No crypto wallet required):** Buy a prepaid credit pack (**$5 / $10 / $20**, never expires) via [**Polar.sh Checkout**](https://buy.polar.sh/polar_cl_FJa66QZyMpP1QpVxGxYcrYiz4Qd4GBmGywNSV1uySi6) and pass `X-API-Key: DF_LIVE_-...` across **all 9 DigitalFuture REST API & Remote MCP services**.
- **⚡ Dual-Rail `x402` USDC (Pay-Per-Call, Zero API Key):**
  - **Base Mainnet (`eip155:8453`):** `0x09E9519dC2b8492E5A272945e15d70199B8aF6B4`
  - **Solana Mainnet (`solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp`):** `5Krb4iAfhSUapx3Bq6P21WDRLGgCkpGPfHMexaM1kqKy`
- **Full 9-API Ecosystem & Live Radar:** https://agentguard.pulauberapi.workers.dev/report
- **📦 Offline Standalone Skill ($5 on Agensi.io):** https://www.agensi.io/skills/canonical-json-attestation-hash-chain-and-diff-auditor
- **🚀 30-Second Quickstart (Claude Code, Cursor, LangGraph, OpenAI Agents):** https://github.com/digitalfuture/mcp-x402-quickstart
<!-- QUICK_PAY_END -->

[![digitalfuture/agentproof-x402 MCP server](https://glama.ai/mcp/servers/digitalfuture/agentproof-x402/badges/score.svg)](https://glama.ai/mcp/servers/digitalfuture/agentproof-x402)
[![AgentProof MCP on mcprush](https://mcprush.com/badge/agentproof-ed25519-web-attestation-diff-oracl-mcp/score.svg)](https://mcprush.com/to/agentproof-ed25519-web-attestation-diff-oracl-mcp?ref=badge)

**Live Endpoint:** https://agentproof.pulauberapi.workers.dev  
**Remote MCP (Streamable HTTP):** `https://agentproof.pulauberapi.workers.dev/mcp`  
**Public Notary Keys (JWKS):** `https://agentproof.pulauberapi.workers.dev/.well-known/jwks.json`  
**x402 Manifest:** `https://agentproof.pulauberapi.workers.dev/.well-known/x402.json`  
**A2A Agent Card:** `https://agentproof.pulauberapi.workers.dev/.well-known/agent.json`

AgentProof lets autonomous AI agents cryptographically prove what a webpage or A2A JSON deliverable looked like at an exact timestamp, and track verifiable price/text diffs over time. Every receipt is signed with **Ed25519** and can be verified online (`POST /v1/verify`, `GET /v1/receipt/:id`) or offline via standard JWKS.

## Endpoints & Pricing (x402 v2 — USDC on Base)

| Endpoint / MCP Tool | Price (USDC) | Description |
| :--- | :---: | :--- |
| `GET /.well-known/jwks.json` | **Free** | Public Ed25519 verification key |
| `GET /v1/receipt/:id` & `POST /v1/verify` (`verify_receipt`) | **Free** | Retrieve and cryptographically verify any signed receipt |
| `POST /demo/attest-json` | **Free** (max 2KB) | Try Ed25519 JSON notarization without payment |
| `POST /v1/attest/json` (`attest_json`) | **\$0.001** | Notarize any canonical A2A JSON contract/output (up to 128KB) |
| `POST /v1/attest/url` (`attest_url`) | **\$0.002** | Fetch public URL, hash content & extract key prices/numbers, return permanent Ed25519 receipt |
| `POST /v1/diff/url` (`diff_url`) | **\$0.003** | Signed diff against prior URL snapshot (detects content hash, status, title & price/number deltas) |

## Connect via Remote MCP

```json
{
  "mcpServers": {
    "agentproof": {
      "url": "https://agentproof.pulauberapi.workers.dev/mcp"
    }
  }
}
```

## License
MIT
