import type { Env } from "./types.js";
import { getStore, type ProofStore } from "./storage/d1.js";
import { getNotaryKeys, verifyCanonicalPayload } from "./crypto/notary.js";
import { attestJson, attestUrl, diffUrlAgainstBaseline } from "./notary/engine.js";
import { enforceX402Payment, sanitizeVerifyReason, type X402RouteSpec } from "./x402/middleware.js";
import { claimUsdcApiKey, extractApiKey, lookupApiKeyBalance } from "./keys/usdc-keys.js";
import { D1PolarBillingStore, isPolarApiKey, resolvePolarApiKey } from "./keys/polar-keys.js";
import { handleMcpRequest } from "./mcp/handler.js";
import { buildAgentCard, buildLlmsTxt, buildX402DiscoveryJson, renderLandingHtml } from "./web/landing.js";

const CORS_HEADERS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, X-API-Key, PAYMENT-SIGNATURE, X-PAYMENT, X-AgentProof-Bypass",
  "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-AgentProof-Balance-MicroUsdc",
};

function withCors(res: Response): Response {
  const headers = new Headers(res.headers);
  for (const [k, v] of Object.entries(CORS_HEADERS)) headers.set(k, v);
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers });
}

function jsonResponse(data: unknown, status = 200, extraHeaders?: Record<string, string>): Response {
  return withCors(
    new Response(JSON.stringify(data, null, 2), {
      status,
      headers: { "Content-Type": "application/json; charset=utf-8", ...extraHeaders },
    })
  );
}

const ROUTE_SPECS: Record<string, X402RouteSpec> = {
  "/v1/attest/url": {
    path: "/v1/attest/url",
    method: "POST",
    priceMicroUsdc: 2000,
    description:
      "Fetch a public URL, hash clean text and raw HTML, extract key prices/numbers, and return a permanent Ed25519-signed receipt.",
    inputSchema: {
      type: "object",
      required: ["url"],
      properties: { url: { type: "string" }, note: { type: "string" } },
    },
    outputExample: { receiptId: "ap_1234", algorithm: "Ed25519", signature: "base64url..." },
  },
  "/v1/attest/json": {
    path: "/v1/attest/json",
    method: "POST",
    priceMicroUsdc: 1000,
    description:
      "Notarize any canonical A2A JSON payload or contract with an Ed25519 signature, timestamp, and public verification receipt.",
    inputSchema: {
      type: "object",
      required: ["data"],
      properties: { data: {}, subject: { type: "string" }, note: { type: "string" } },
    },
    outputExample: { receiptId: "ap_5678", algorithm: "Ed25519", signature: "base64url..." },
  },
  "/v1/diff/url": {
    path: "/v1/diff/url",
    method: "POST",
    priceMicroUsdc: 3000,
    description:
      "Fetch a public URL, compare against its prior attested snapshot, and return an Ed25519-signed diff of status, text hash, and price/number changes.",
    inputSchema: {
      type: "object",
      required: ["url"],
      properties: { url: { type: "string" }, previousReceiptId: { type: "string" } },
    },
    outputExample: { receiptId: "ap_9012", kind: "url_diff", algorithm: "Ed25519" },
  },
};

export interface HandlerDeps {
  store?: ProofStore;
  fetchFn?: typeof fetch;
}

export async function handleRequest(
  request: Request,
  env: Env,
  deps: HandlerDeps = {}
): Promise<Response> {
  const url = new URL(request.url);
  const path = url.pathname;
  const store = deps.store ?? getStore(env.DB);
  const fetchFn = deps.fetchFn ?? fetch;

  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }

  if (request.method === "GET" && path === "/") {
    return withCors(
      new Response(renderLandingHtml(url.origin, env), {
        status: 200,
        headers: { "Content-Type": "text/html; charset=utf-8" },
      })
    );
  }

  if (request.method === "GET" && path === "/.well-known/jwks.json") {
    const keys = await getNotaryKeys(env);
    return jsonResponse({ keys: [keys.publicJwk] });
  }

  if (request.method === "GET" && path === "/.well-known/agent.json") {
    return jsonResponse(buildAgentCard(url.origin, env));
  }

  if (request.method === "GET" && path === "/favicon.ico") {
    const bytes = Uint8Array.from(atob("AAABAAEAEBAAAAEAIACKAAAAFgAAAIlQTkcNChoKAAAADUlIRFIAAAAQAAAAEAgGAAAAH/P/YQAAAFFJREFUeNpjUNZ1+k8JZgAR3PziZGHaG2Cx9wcYk2UATDM+Q3AagK4ZlyFYDcCmAZchGAagK3z04gMY4zKE+gZQ7AWqBCJVopEqCYm+eYESDAA40KQwEmzfKgAAAABJRU5ErkJggg=="), (c) => c.charCodeAt(0));
    return withCors(new Response(bytes, { status: 200, headers: { "Content-Type": "image/x-icon", "Cache-Control": "public, max-age=86400" } }));
  }

  if (request.method === "GET" && path === "/.well-known/x402.json") {
    return jsonResponse(buildX402DiscoveryJson(url.origin, env));
  }

  if (request.method === "GET" && path === "/.well-known/paidbybots-claim.txt") {
    return withCors(
      new Response("paidbybots-claim: 2c41502090c8efe9703c6f6009fbf195fb741e39dddc9e37a98a00a46ab5c3c1\n", {
        status: 200,
        headers: { "Content-Type": "text/plain; charset=utf-8" },
      })
    );
  }

  if (request.method === "GET" && path === "/.well-known/x402") {
    return jsonResponse({
      version: 1,
      resources: Object.values(ROUTE_SPECS).map((r) => `${url.origin}${r.path}`),
    });
  }

  if (request.method === "GET" && path === "/openapi.json") {
    const paths: Record<string, Record<string, unknown>> = {};
    for (const r of Object.values(ROUTE_SPECS)) {
      paths[r.path] = {
        [r.method.toLowerCase()]: {
          operationId: r.path.replace(/^\/+|\/+$/g, "").replace(/[^a-zA-Z0-9]+/g, "_"),
          summary: r.description.slice(0, 100),
          description: r.description,
          requestBody: {
            required: true,
            content: { "application/json": { schema: r.inputSchema } },
          },
          responses: {
            "200": {
              description: "Successful execution",
              content: { "application/json": { schema: { type: "object" }, example: r.outputExample } },
            },
            "402": { description: "Payment Required (x402 v2 Base Mainnet USDC)" },
          },
          "x-payment-info": {
            protocols: [{ x402: {} }],
            price: { mode: "fixed", currency: "USD", amount: (r.priceMicroUsdc / 1_000_000).toFixed(3) },
          },
        },
      };
    }
    return jsonResponse({
      openapi: "3.1.0",
      info: {
        title: env.APP_NAME || "AgentProof",
        version: env.APP_VERSION || "0.2.0",
        description: "Ed25519 cryptographic web attestation, A2A JSON notary & signed URL diff oracle.",
        contact: { name: "DigitalFuture", email: "contact@pulauberapi.workers.dev", url: "https://github.com/digitalfuture" },
      },
      servers: [{ url: url.origin }],
      paths,
    });
  }

  if (request.method === "GET" && path === "/llms.txt") {
    return withCors(
      new Response(buildLlmsTxt(url.origin, env), {
        status: 200,
        headers: { "Content-Type": "text/plain; charset=utf-8" },
      })
    );
  }

  if (request.method === "GET" && path === "/health") {
    const [metrics, totalReceipts, keys] = await Promise.all([
      store.getMetricsSummary(),
      store.countReceipts(),
      getNotaryKeys(env),
    ]);
    return jsonResponse({
      status: "ok",
      name: env.APP_NAME || "AgentProof",
      version: env.APP_VERSION || "0.2.0",
      algorithm: "Ed25519",
      keyId: keys.keyId,
      x402Enabled: env.X402_ENABLED !== "false",
      network: env.X402_NETWORK || "eip155:8453",
      storage: env.DB ? "d1" : "memory",
      totalReceipts,
      metrics,
    });
  }

  // Free public receipt lookup
  if (request.method === "GET" && path.startsWith("/v1/receipt/")) {
    const id = path.slice("/v1/receipt/".length).trim();
    const rec = await store.getReceipt(id);
    if (!rec) return jsonResponse({ error: "Receipt not found" }, 404);
    const verified = await verifyCanonicalPayload(rec.payload, rec.signatureB64, env);
    await store.recordMetric("/v1/receipt", "free");
    return jsonResponse({
      receiptId: rec.receiptId,
      kind: rec.kind,
      algorithm: "Ed25519",
      keyId: rec.keyId,
      createdAt: rec.createdAt,
      signatureValid: verified.valid,
      payloadSha256: verified.payloadSha256,
      signature: rec.signatureB64,
      jwksUrl: `${url.origin}/.well-known/jwks.json`,
      payload: rec.payload,
    });
  }

  // Free public cryptographic verification endpoint
  if (request.method === "POST" && path === "/v1/verify") {
    let body: Record<string, unknown>;
    try {
      body = (await request.json()) as Record<string, unknown>;
    } catch {
      return jsonResponse({ error: "Invalid JSON body" }, 400);
    }
    let payload = body.payload as Record<string, unknown> | undefined;
    let signature = typeof body.signature === "string" ? body.signature : undefined;
    if (typeof body.receiptId === "string" && (!payload || !signature)) {
      const stored = await store.getReceipt(body.receiptId);
      if (!stored) return jsonResponse({ valid: false, error: "Receipt not found" }, 404);
      payload = stored.payload;
      signature = stored.signatureB64;
    }
    if (!payload || !signature) {
      return jsonResponse({ error: "Provide receiptId or payload + signature" }, 400);
    }
    const check = await verifyCanonicalPayload(payload, signature, env);
    await store.recordMetric("/v1/verify", "free");
    return jsonResponse(check);
  }

  // Free capped demo JSON notary (max 2KB)
  if (request.method === "POST" && path === "/demo/attest-json") {
    const raw = await request.text();
    if (raw.length > 2048) {
      return jsonResponse({ error: "Free demo is limited to 2KB. Use POST /v1/attest/json ($0.001 USDC) for up to 128KB." }, 400);
    }
    let body: Record<string, unknown>;
    try {
      body = JSON.parse(raw) as Record<string, unknown>;
    } catch {
      return jsonResponse({ error: "Invalid JSON body" }, 400);
    }
    if (!("data" in body)) return jsonResponse({ error: "Field 'data' is required" }, 400);
    const receipt = await attestJson(
      { data: body.data, subject: typeof body.subject === "string" ? body.subject : "demo" },
      url.origin,
      env,
      store
    );
    await store.recordMetric("/demo/attest-json", "free");
    return jsonResponse(receipt);
  }

  // Self-Serve Base USDC Prepaid API Keys
  if (request.method === "POST" && path === "/v1/keys/claim") {
    let body: Record<string, unknown>;
    try {
      body = (await request.json()) as Record<string, unknown>;
    } catch {
      return jsonResponse({ error: "Invalid JSON body" }, 400);
    }
    const res = await claimUsdcApiKey(
      {
        txHash: typeof body.txHash === "string" ? body.txHash : undefined,
        apiKey: typeof body.apiKey === "string" ? body.apiKey : undefined,
      },
      env,
      store,
      fetchFn
    );
    await store.recordMetric("/v1/keys/claim", res.ok ? "free" : "error");
    return jsonResponse(res, res.status);
  }

  if (request.method === "GET" && path === "/v1/keys/balance") {
    const apiKey = extractApiKey(request);
    if (!apiKey) {
      return jsonResponse(
        { error: "Pass X-API-Key: ap_live_... or DF_LIVE_-... (or Authorization: Bearer ap_live_...) header." },
        401
      );
    }
    let rec = null;
    if (isPolarApiKey(apiKey)) {
      const billingStore = env.BILLING_DB ? new D1PolarBillingStore(env.BILLING_DB) : store;
      const resolved = await resolvePolarApiKey(apiKey, billingStore, fetchFn);
      if (!resolved.ok || !resolved.record) {
        return jsonResponse({ error: "API key not found or inactive.", reason: resolved.reason || "api_key_invalid" }, 404);
      }
      rec = resolved.record;
    } else {
      rec = await lookupApiKeyBalance(apiKey, store);
    }
    if (!rec) return jsonResponse({ error: "API key not found." }, 404);
    await store.recordMetric("/v1/keys/balance", "free");
    return jsonResponse({
      keyPrefix: rec.keyPrefix,
      balanceMicroUsdc: rec.balanceMicroUsdc,
      balanceUsd: Number((rec.balanceMicroUsdc / 1e6).toFixed(6)),
      totalDepositedMicroUsdc: rec.totalDepositedMicroUsdc,
      totalSpentMicroUsdc: rec.totalSpentMicroUsdc,
      callsCount: rec.callsCount,
      createdAt: rec.createdAt,
      lastUsedAt: rec.lastUsedAt,
    });
  }

  // Remote MCP Server
  if (request.method === "POST" && path === "/mcp") {
    return withCors(await handleMcpRequest(request, url.origin, env, store, fetchFn));
  }

  // Paid x402 REST endpoints
  const spec = ROUTE_SPECS[path];
  if (request.method === "POST" && spec) {
    const pay = await enforceX402Payment(request, spec, env, fetchFn, { store });
    if (!pay.allowed && pay.response402) {
      await store.recordMetric(
        pay.verifyRejected
          ? `${path}:verify_rejected:${sanitizeVerifyReason(pay.verifyReason)}`
          : path,
        pay.verifyRejected ? "error" : "challenge_402"
      );
      return withCors(pay.response402);
    }

    let body: Record<string, unknown>;
    try {
      body = (await request.json()) as Record<string, unknown>;
    } catch {
      await store.recordMetric(path, "error");
      return jsonResponse({ error: "Invalid JSON body (not charged)" }, 400);
    }

    let result: unknown;
    try {
      if (path === "/v1/attest/url") {
        if (typeof body.url !== "string" || !body.url.trim()) {
          return jsonResponse({ error: "Field 'url' is required (not charged)" }, 400);
        }
        result = await attestUrl(
          { url: body.url, note: typeof body.note === "string" ? body.note : undefined },
          url.origin,
          env,
          store,
          fetchFn
        );
      } else if (path === "/v1/attest/json") {
        if (!("data" in body)) {
          return jsonResponse({ error: "Field 'data' is required (not charged)" }, 400);
        }
        result = await attestJson(
          {
            data: body.data,
            subject: typeof body.subject === "string" ? body.subject : undefined,
            note: typeof body.note === "string" ? body.note : undefined,
          },
          url.origin,
          env,
          store
        );
      } else if (path === "/v1/diff/url") {
        if (typeof body.url !== "string" || !body.url.trim()) {
          return jsonResponse({ error: "Field 'url' is required (not charged)" }, 400);
        }
        result = await diffUrlAgainstBaseline(
          {
            url: body.url,
            previousReceiptId: typeof body.previousReceiptId === "string" ? body.previousReceiptId : undefined,
          },
          url.origin,
          env,
          store,
          fetchFn
        );
      }
    } catch (err) {
      await store.recordMetric(path, "error");
      return jsonResponse({ error: err instanceof Error ? err.message : "Processing failed (not charged)" }, 400);
    }

    const extraHeaders: Record<string, string> = {};
    if (pay.paid && pay.settle) {
      const settled = await pay.settle();
      if (settled.paymentResponseHeader) extraHeaders["PAYMENT-RESPONSE"] = settled.paymentResponseHeader;
      if (typeof settled.remainingBalanceMicroUsdc === "number") {
        extraHeaders["X-AgentProof-Balance-MicroUsdc"] = String(settled.remainingBalanceMicroUsdc);
      }
      const routeLabel = pay.paymentMethod === "api_key" ? `${path}:key` : path;
      await store.recordMetric(routeLabel, "paid", settled.ok ? spec.priceMicroUsdc : 0);
    } else {
      await store.recordMetric(path, "free");
    }

    return jsonResponse(result, 200, extraHeaders);
  }

  return jsonResponse({ error: "Not found", docs: `${url.origin}/llms.txt` }, 404);
}

export default {
  fetch(request: Request, env: Env): Promise<Response> {
    return handleRequest(request, env);
  },
};
