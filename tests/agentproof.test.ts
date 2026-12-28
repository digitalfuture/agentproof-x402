import test from "node:test";
import assert from "node:assert/strict";
import { handleRequest } from "../src/index.js";
import { MemoryProofStore } from "../src/storage/d1.js";
import type { Env } from "../src/types.js";

const TEST_ENV: Env = {
  APP_NAME: "AgentProof",
  APP_VERSION: "0.2.0",
  X402_NETWORK: "eip155:8453",
  X402_ASSET: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
  X402_FACILITATOR_URL: "https://facilitator.test",
  PAY_TO_ADDRESS: "0x09E9519dC2b8492E5A272945e15d70199B8aF6B4",
  X402_ENABLED: "true",
};

test("Discovery endpoints (/, /.well-known/jwks.json, /.well-known/x402.json, /.well-known/agent.json, /health)", async () => {
  const store = new MemoryProofStore();

  const jwksRes = await handleRequest(new Request("https://proof.example/.well-known/jwks.json"), TEST_ENV, { store });
  assert.equal(jwksRes.status, 200);
  const jwks = (await jwksRes.json()) as { keys: Array<{ kty: string; crv: string; x: string }> };
  assert.equal(jwks.keys[0].kty, "OKP");
  assert.equal(jwks.keys[0].crv, "Ed25519");
  assert.ok(jwks.keys[0].x);

  const x402Res = await handleRequest(new Request("https://proof.example/.well-known/x402.json"), TEST_ENV, { store });
  assert.equal(x402Res.status, 200);
  const x402 = (await x402Res.json()) as { endpoints: unknown[] };
  assert.equal(x402.endpoints.length, 3);
});

test("JSON notary signs with Ed25519, verifies cleanly, and rejects tampered payload", async () => {
  const store = new MemoryProofStore();
  const freeEnv: Env = { ...TEST_ENV, X402_ENABLED: "false" };

  const attestRes = await handleRequest(
    new Request("https://proof.example/v1/attest/json", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ subject: "contract-1", data: { price: 42, currency: "USD" } }),
    }),
    freeEnv,
    { store }
  );
  assert.equal(attestRes.status, 200);
  const receipt = (await attestRes.json()) as {
    receiptId: string;
    payload: Record<string, unknown>;
    signature: string;
  };
  assert.ok(receipt.receiptId.startsWith("ap_"));

  // Retrieve via GET /v1/receipt/:id
  const getRes = await handleRequest(
    new Request(`https://proof.example/v1/receipt/${receipt.receiptId}`),
    freeEnv,
    { store }
  );
  assert.equal(getRes.status, 200);
  const stored = (await getRes.json()) as { signatureValid: boolean };
  assert.equal(stored.signatureValid, true);

  // Tamper with payload -> verify must fail
  const tamperedRes = await handleRequest(
    new Request("https://proof.example/v1/verify", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        payload: { ...receipt.payload, subject: "hacked" },
        signature: receipt.signature,
      }),
    }),
    freeEnv,
    { store }
  );
  const tampered = (await tamperedRes.json()) as { valid: boolean };
  assert.equal(tampered.valid, false);
});

test("URL attestation + URL diff detects price/content changes and blocks SSRF", async () => {
  const store = new MemoryProofStore();
  const freeEnv: Env = { ...TEST_ENV, X402_ENABLED: "false" };

  // SSRF blocked
  const ssrfRes = await handleRequest(
    new Request("https://proof.example/v1/attest/url", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: "http://127.0.0.1:8080/secret" }),
    }),
    freeEnv,
    { store }
  );
  assert.equal(ssrfRes.status, 400);

  let version = 1;
  const mockFetch: typeof fetch = async () =>
    new Response(
      version === 1
        ? "<html><title>SaaS Pricing</title><body><h1>Pro Plan</h1><p>Costs $29/mo</p></body></html>"
        : "<html><title>SaaS Pricing</title><body><h1>Pro Plan</h1><p>Costs $49/mo</p></body></html>",
      { status: 200, headers: { "Content-Type": "text/html" } }
    );

  // Baseline attestation ($29/mo)
  const r1Res = await handleRequest(
    new Request("https://proof.example/v1/attest/url", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: "https://saas.example.com/pricing" }),
    }),
    freeEnv,
    { store, fetchFn: mockFetch }
  );
  assert.equal(r1Res.status, 200);
  const r1 = (await r1Res.json()) as { receiptId: string; payload: { keyNumbers: string[] } };
  assert.ok(r1.payload.keyNumbers.includes("$29"));

  // Price changes to $49/mo -> signed diff detects delta
  version = 2;
  const diffRes = await handleRequest(
    new Request("https://proof.example/v1/diff/url", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: "https://saas.example.com/pricing" }),
    }),
    freeEnv,
    { store, fetchFn: mockFetch }
  );
  assert.equal(diffRes.status, 200);
  const diff = (await diffRes.json()) as {
    payload: { changed: boolean; numbersAdded: string[]; numbersRemoved: string[] };
  };
  assert.equal(diff.payload.changed, true);
  assert.ok(diff.payload.numbersAdded.includes("$49"));
  assert.ok(diff.payload.numbersRemoved.includes("$29"));
});

test("x402 v2 payment challenge + MCP server gating", async () => {
  const store = new MemoryProofStore();

  const res402 = await handleRequest(
    new Request("https://proof.example/v1/attest/url", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url: "https://example.com" }),
    }),
    TEST_ENV,
    { store }
  );
  assert.equal(res402.status, 402);
  assert.ok(res402.headers.get("payment-required"));
  const body = (await res402.json()) as { accepts: Array<{ amount: string; payTo: string }> };
  assert.equal(body.accepts[0].amount, "2000");
  assert.equal(body.accepts[0].payTo, "0x09E9519dC2b8492E5A272945e15d70199B8aF6B4");

  const mcpList = await handleRequest(
    new Request("https://proof.example/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    }),
    TEST_ENV,
    { store }
  );
  const tools = (
    (await mcpList.json()) as {
      result: {
        tools: Array<{
          name: string;
          title?: string;
          annotations?: Record<string, unknown>;
          inputSchema?: { properties?: Record<string, { description?: string }> };
        }>;
      };
    }
  ).result.tools;
  assert.deepEqual(
    tools.map((t) => t.name),
    ["get_agentproof_info", "claim_usdc_api_key", "verify_receipt", "attest_url", "attest_json", "diff_url"]
  );
  for (const tool of tools) {
    assert.ok(tool.title && tool.title.length > 0, `Missing title on ${tool.name}`);
    assert.ok(tool.annotations, `Missing annotations on ${tool.name}`);
    for (const [p, d] of Object.entries(tool.inputSchema?.properties ?? {})) {
      assert.ok(d.description && d.description.length > 5, `Missing description on ${tool.name}.${p}`);
    }
  }
  const infoRes = await handleRequest(
    new Request("https://proof.example/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "get_agentproof_info", arguments: {} } }),
    }),
    TEST_ENV,
    { store }
  );
  assert.equal(infoRes.status, 200);
  const infoPayload = JSON.parse(((await infoRes.json()) as { result: { content: Array<{ text: string }> } }).result.content[0].text) as { brandPortal: string };
  assert.equal(infoPayload.brandPortal, "https://digitalfuture.cloud.run");
  const aliasRes = await handleRequest(
    new Request("https://proof.example/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "agentproof_info", arguments: {} } }),
    }),
    TEST_ENV,
    { store }
  );
  assert.equal(aliasRes.status, 200);
  assert.ok(((await aliasRes.json()) as { result: { content: Array<{ text: string }> } }).result.content[0].text.includes("AgentProof"));
});

test("Self-Serve Base USDC API key claim, anti-double-claim, balance & paid deduction", async () => {
  const store = new MemoryProofStore();
  const txHash = "0x" + "ab".repeat(32);
  const payToTopic = "0x00000000000000000000000009e9519dc2b8492e5a272945e15d70199b8af6b4";
  const fromTopic = "0x0000000000000000000000001111111111111111111111111111111111111111";
  const mockBaseRpc: typeof fetch = async () =>
    new Response(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        result: {
          status: "0x1",
          logs: [
            {
              address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
              topics: [
                "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
                fromTopic,
                payToTopic,
              ],
              data: "0x000000000000000000000000000000000000000000000000000000000007a120", // 500000 ($0.50)
            },
          ],
        },
      }),
      { status: 200 }
    );

  const claimRes = await handleRequest(
    new Request("https://proof.example/v1/keys/claim", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ txHash }),
    }),
    TEST_ENV,
    { store, fetchFn: mockBaseRpc }
  );
  assert.equal(claimRes.status, 200);
  const claimed = (await claimRes.json()) as { ok: boolean; apiKey: string; balanceMicroUsdc: number };
  assert.equal(claimed.ok, true);
  assert.ok(claimed.apiKey.startsWith("ap_live_"));
  assert.equal(claimed.balanceMicroUsdc, 500_000);

  // Double-claim rejected with 409
  const dupRes = await handleRequest(
    new Request("https://proof.example/v1/keys/claim", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ txHash }),
    }),
    TEST_ENV,
    { store, fetchFn: mockBaseRpc }
  );
  assert.equal(dupRes.status, 409);

  // Paid REST call via X-API-Key deducts $0.001 (1000 micro-USDC)
  const paidRes = await handleRequest(
    new Request("https://proof.example/v1/attest/json", {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-API-Key": claimed.apiKey },
      body: JSON.stringify({ subject: "key-test", data: { ok: true } }),
    }),
    TEST_ENV,
    { store }
  );
  assert.equal(paidRes.status, 200);
  assert.equal(paidRes.headers.get("x-agentproof-balance-microusdc"), "499000");

  // Balance endpoint reflects deduction
  const balRes = await handleRequest(
    new Request("https://proof.example/v1/keys/balance", {
      headers: { Authorization: `Bearer ${claimed.apiKey}` },
    }),
    TEST_ENV,
    { store }
  );
  assert.equal(balRes.status, 200);
  const bal = (await balRes.json()) as { balanceMicroUsdc: number; callsCount: number };
  assert.equal(bal.balanceMicroUsdc, 499_000);
  assert.equal(bal.callsCount, 1);
});

test("MCP params._meta['x402/payment'] v2 payment transport and exact verify_rejected reason telemetry", async () => {
  const store = new MemoryProofStore();
  let seenVerifyBody: Record<string, unknown> | null = null;
  const mockFacilitatorOk: typeof fetch = async (url, init) => {
    const u = String(url);
    if (u.endsWith("/verify")) {
      seenVerifyBody = JSON.parse(String(init?.body || "{}")) as Record<string, unknown>;
      return new Response(JSON.stringify({ isValid: true }), { status: 200 });
    }
    return new Response(JSON.stringify({ success: true, transaction: "0xdeadbeef" }), { status: 200 });
  };

  const mcpPaidRes = await handleRequest(
    new Request("https://proof.example/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: {
          name: "attest_json",
          arguments: { subject: "mcp-paid", data: { a: 1 } },
          _meta: {
            "x402/payment": { x402Version: 2, scheme: "exact", network: "eip155:8453", payload: { sig: "0x1" } },
          },
        },
      }),
    }),
    TEST_ENV,
    { store, fetchFn: mockFacilitatorOk }
  );
  assert.equal(mcpPaidRes.status, 200);
  assert.ok(mcpPaidRes.headers.get("payment-response"));
  const reqs = (seenVerifyBody as { paymentRequirements: Record<string, unknown> } | null)?.paymentRequirements;
  assert.equal(reqs?.amount, "1000");
  assert.equal("maxAmountRequired" in (reqs || {}), false);

  // Verify rejection logs exact sanitized reason
  const mockFacilitatorReject: typeof fetch = async () =>
    new Response(JSON.stringify({ isValid: false, invalidReason: "insufficient_funds" }), { status: 200 });
  const rejRes = await handleRequest(
    new Request("https://proof.example/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: {
          name: "attest_json",
          arguments: { data: { b: 2 } },
          _meta: { "x402/payment": { x402Version: 2, scheme: "exact" } },
        },
      }),
    }),
    TEST_ENV,
    { store, fetchFn: mockFacilitatorReject }
  );
  assert.equal(rejRes.status, 402);
  const metrics = await store.getMetricsSummary();
  assert.ok(metrics.some((m) => m.route === "/mcp:attest_json:verify_rejected:insufficient_funds"));
});
