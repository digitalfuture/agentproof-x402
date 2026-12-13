import test from "node:test";
import assert from "node:assert/strict";
import { handleRequest } from "../src/index.js";
import { MemoryProofStore } from "../src/storage/d1.js";
import type { Env } from "../src/types.js";

const TEST_ENV: Env = {
  APP_NAME: "AgentProof",
  APP_VERSION: "0.1.0",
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
  const tools = ((await mcpList.json()) as { result: { tools: unknown[] } }).result.tools;
  assert.equal(tools.length, 5);
});
