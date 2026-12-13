# AgentProof — Ed25519 Web Attestation, A2A Notary & Signed Diff Oracle (`x402` + `MCP`)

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
