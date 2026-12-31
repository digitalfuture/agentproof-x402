import type { Env } from "../types.js";

export function buildAgentCard(origin: string, env: Env): Record<string, unknown> {
  return {
    name: env.APP_NAME || "AgentProof",
    description:
      "Cryptographic Ed25519 web attestation, signed A2A JSON notary, and verifiable URL diff oracle for autonomous AI agents. Pay-per-call via x402 (USDC on Base).",
    url: origin,
    version: env.APP_VERSION || "0.2.2",
    protocols: {
      mcp: `${origin}/mcp`,
      jwks: `${origin}/.well-known/jwks.json`,
      x402: {
        version: 2,
        discovery: `${origin}/.well-known/x402.json`,
        network: env.X402_NETWORK || "eip155:8453",
        asset: env.X402_ASSET || "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
      },
    },
    skills: [
      { id: "attest-url", name: "Ed25519 Signed Web Page Attestation", endpoint: `${origin}/v1/attest/url`, priceUsd: 0.002 },
      { id: "attest-json", name: "Ed25519 A2A JSON Contract Notary", endpoint: `${origin}/v1/attest/json`, priceUsd: 0.001 },
      { id: "diff-url", name: "Signed URL Change & Price Diff Oracle", endpoint: `${origin}/v1/diff/url`, priceUsd: 0.003 },
    ],
  };
}

export function buildX402DiscoveryJson(origin: string, env: Env): Record<string, unknown> {
  return {
    x402Version: 2,
    provider: {
      name: env.APP_NAME || "AgentProof",
      website: origin,
      repository: "https://github.com/digitalfuture/agentproof-x402",
      mcp: `${origin}/mcp`,
      agentCard: `${origin}/.well-known/agent.json`,
      jwks: `${origin}/.well-known/jwks.json`,
      tags: ["attestation", "ed25519", "notary", "diff", "provenance", "x402", "mcp"],
    },
    facilitator: env.X402_FACILITATOR_URL || "https://facilitator.payai.network",
    payTo: env.PAY_TO_ADDRESS || "0x0000000000000000000000000000000000000000",
    network: env.X402_NETWORK || "eip155:8453",
    asset: env.X402_ASSET || "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    endpoints: [
      {
        url: `${origin}/v1/attest/url`,
        method: "POST",
        priceUsd: "0.002",
        amount: "2000",
        description: "Fetch a public URL, compute SHA-256 content hash & key numbers/prices, and issue a permanent Ed25519-signed receipt.",
      },
      {
        url: `${origin}/v1/attest/json`,
        method: "POST",
        priceUsd: "0.001",
        amount: "1000",
        description: "Notarize any canonical A2A JSON payload or contract with an Ed25519 cryptographic signature and public verification link.",
      },
      {
        url: `${origin}/v1/diff/url`,
        method: "POST",
        priceUsd: "0.003",
        amount: "3000",
        description: "Compare a live URL against its prior attested snapshot and return an Ed25519-signed diff of text, status, and price/number changes.",
      },
    ],
  };
}

export function buildLlmsTxt(origin: string, env: Env): string {
  const network = env.X402_NETWORK || "eip155:8453";
  return `# AgentProof — Cryptographic Ed25519 Web Attestation & Diff Oracle

> Tamper-evident Ed25519 signed receipts for web pages, A2A JSON handoffs, and verifiable URL change diffs. Zero API keys — pay per call via x402 (USDC on Base, ${network}).

## Discovery & Public Verification (Free)
- Public Notary Keys (JWKS): ${origin}/.well-known/jwks.json
- x402 Manifest: ${origin}/.well-known/x402.json
- A2A Agent Card: ${origin}/.well-known/agent.json
- Remote MCP Server: ${origin}/mcp
- Verify Receipt: POST ${origin}/v1/verify (Free)
- Retrieve Stored Receipt: GET ${origin}/v1/receipt/:id (Free)

## Paid Endpoints (x402 v2/v1 or Prepaid Base USDC API Key)
- POST ${origin}/v1/attest/url ($0.002 USDC): Fetch public URL, hash content & extract prices/numbers, return permanent Ed25519-signed receipt.
- POST ${origin}/v1/attest/json ($0.001 USDC): Notarize any canonical JSON contract/output with Ed25519 signature + timestamp.
- POST ${origin}/v1/diff/url ($0.003 USDC): Signed diff against previous URL attestation (detects hash, HTTP status, title, and price/number deltas).

## Self-Serve Prepaid Base USDC API Keys (No x402 wallet required)
- POST ${origin}/v1/keys/claim (or MCP tool claim_usdc_api_key): Submit a Base Mainnet USDC transfer txHash (>= $0.10) to receive an instant X-API-Key (ap_live_...).
- GET ${origin}/v1/keys/balance: Check remaining micro-USDC credit balance.

## Standalone Offline Skill
- Offline Standalone Skill ($5 on Agensi.io): https://www.agensi.io/skills/canonical-json-attestation-hash-chain-and-diff-auditor
`;
}

export function renderLandingHtml(origin: string, env: Env): string {
  const version = env.APP_VERSION || "0.2.2";
  const network = env.X402_NETWORK || "eip155:8453";
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>AgentProof — Ed25519 Web Attestation &amp; Diff Oracle (x402 + MCP)</title>
  <style>
    :root { --bg: #0b0f17; --card: #121826; --border: #232d42; --text: #e6edf7; --muted: #94a3b8; --accent: #a78bfa; --ok: #22c55e; }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: ui-sans-serif, system-ui, sans-serif; background: var(--bg); color: var(--text); line-height: 1.55; }
    .wrap { max-width: 960px; margin: 0 auto; padding: 40px 20px 80px; }
    .badge { display: inline-block; padding: 4px 10px; border-radius: 999px; font-size: 12px; font-weight: 600; background: rgba(167,139,250,0.14); color: var(--accent); border: 1px solid rgba(167,139,250,0.35); }
    h1 { font-size: 2.2rem; margin: 14px 0 8px; }
    .sub { color: var(--muted); font-size: 1.05rem; max-width: 740px; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 14px; margin: 28px 0; }
    .card { background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 18px; }
    .card h3 { margin: 0 0 6px; font-size: 1rem; }
    .price { color: var(--ok); font-weight: 700; font-size: 0.9rem; margin-bottom: 8px; }
    .card p { margin: 0; color: var(--muted); font-size: 0.88rem; }
    code, pre { font-family: ui-monospace, monospace; }
    pre { background: #070a10; border: 1px solid var(--border); border-radius: 10px; padding: 14px; overflow-x: auto; font-size: 0.84rem; color: #cbd5e1; }
    textarea { width: 100%; min-height: 120px; background: #070a10; color: var(--text); border: 1px solid var(--border); border-radius: 10px; padding: 12px; font-family: ui-monospace, monospace; font-size: 0.85rem; }
    button { margin-top: 10px; background: var(--accent); color: #0b0818; border: 0; border-radius: 8px; padding: 10px 18px; font-weight: 700; cursor: pointer; }
    .links { display: flex; flex-wrap: wrap; gap: 10px; margin-top: 18px; }
    .links a { color: var(--accent); text-decoration: none; font-size: 0.9rem; border: 1px solid var(--border); padding: 6px 12px; border-radius: 8px; background: var(--card); }
    #out { margin-top: 14px; display: none; }
  </style>
</head>
<body>
  <div class="wrap">
    <span class="badge">Ed25519 Notary · x402 v2 (${network}) · MCP Ready · v${version}</span>
    <h1>AgentProof</h1>
    <p class="sub">Cryptographic Ed25519 web attestation, A2A JSON contract notary, and verifiable URL diff oracle for autonomous AI agents. Prove what a webpage or agent output looked like at an exact timestamp — verifiable offline via JWKS.</p>

    <div style="margin: 20px 0; padding: 18px 20px; border: 1px solid #334155; border-radius: 12px; background: rgba(15, 23, 42, 0.85); color: #e2e8f0;">
      <div style="display:flex; flex-wrap:wrap; align-items:center; justify-content:space-between; gap:14px;">
        <div style="max-width:560px;">
          <div style="font-size:16px; font-weight:700; color:#f8fafc; margin-bottom:4px;">Buy Prepaid API Credits by Card ($5 / $10 / $20)</div>
          <div style="font-size:13px; color:#94a3b8; line-height:1.45;">No crypto wallet needed. Pay with Visa, Mastercard, or Apple Pay via Polar.sh and get an instant <code style="color:#7dd3fc;">X-API-Key: DF_LIVE_-...</code> key valid across all 9 DigitalFuture API &amp; Remote MCP services (1,000–20,000 calls, never expires).</div>
        </div>
        <a href="https://buy.polar.sh/polar_cl_FJa66QZyMpP1QpVxGxYcrYiz4Qd4GBmGywNSV1uySi6" target="_blank" rel="noopener" style="display:inline-block; padding:10px 18px; border-radius:8px; background:#38bdf8; color:#0f172a; font-weight:700; font-size:14px; text-decoration:none; white-space:nowrap;">Buy Credits by Card →</a>
      </div>
    </div>

    <div class="links">
      <a href="/.well-known/jwks.json">Public Key (JWKS)</a>
      <a href="/.well-known/x402.json">x402.json</a>
      <a href="/.well-known/agent.json">A2A agent.json</a>
      <a href="/llms.txt">llms.txt</a>
      <a href="/health">Health</a>
      <a href="https://github.com/digitalfuture/agentproof-x402">GitHub</a>
      <a href="https://serverdex.io/server/io-github-digitalfuture-agentproof-x402?utm_source=badge">Serverdex</a>
      <a href="https://www.agensi.io/skills/canonical-json-attestation-hash-chain-and-diff-auditor" target="_blank" rel="noopener">Agensi Offline Skill ($5)</a>
    </div>

    <div class="grid">
      <div class="card">
        <h3>POST /v1/attest/url</h3>
        <div class="price">$0.002 USDC / call</div>
        <p>Fetches any public URL, hashes clean text + raw HTML, extracts prices/numbers, signs with Ed25519, and stores a permanent verification receipt.</p>
      </div>
      <div class="card">
        <h3>POST /v1/attest/json</h3>
        <div class="price">$0.001 USDC / call</div>
        <p>Notarizes any canonical A2A JSON contract or agent deliverable with an Ed25519 signature and public receipt URL.</p>
      </div>
      <div class="card">
        <h3>POST /v1/diff/url</h3>
        <div class="price">$0.003 USDC / call</div>
        <p>Compares live URL state against a prior receipt baseline and returns an Ed25519-signed diff of text, HTTP status, and price/number changes.</p>
      </div>
    </div>

    <h2>Live Free Demo — Ed25519 JSON Notary (max 2KB)</h2>
    <textarea id="demoInput">{
  "subject": "a2a-quote-001",
  "data": { "buyer": "agent-a", "seller": "agent-b", "priceUsd": 0.05, "delivered": true }
}</textarea>
    <button onclick="runDemo()">Sign &amp; Notarize (Free Demo)</button>
    <pre id="out"></pre>

    <div style="margin-top:42px;padding-top:20px;border-top:1px solid var(--border);display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:12px;">
      <span style="color:var(--muted);font-size:0.85rem;">Listed in Official MCP Registry (<code>io.github.digitalfuture/agentproof-x402</code>)</span>
      <a href="https://glama.ai/mcp/connectors/io.github.digitalfuture/agentproof-x402"><img src="https://glama.ai/mcp/connectors/io.github.digitalfuture/agentproof-x402/badges/score.svg" alt="AgentProof MCP connector on Glama" loading="lazy" /></a>
    </div>
  </div>
  <script>
    async function runDemo() {
      const out = document.getElementById("out");
      out.style.display = "block";
      out.textContent = "Signing with Ed25519...";
      try {
        const body = JSON.parse(document.getElementById("demoInput").value);
        const res = await fetch("/demo/attest-json", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body)
        });
        out.textContent = JSON.stringify(await res.json(), null, 2);
      } catch (e) {
        out.textContent = "Error: " + e.message;
      }
    }
  </script>
</body>
</html>`;
}
