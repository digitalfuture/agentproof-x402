import type { Env } from "../types.js";
import type { ProofStore } from "../storage/d1.js";
import { attestJson, attestUrl, diffUrlAgainstBaseline } from "../notary/engine.js";
import { verifyCanonicalPayload } from "../crypto/notary.js";
import { enforceX402Payment, sanitizeVerifyReason, type X402RouteSpec } from "../x402/middleware.js";
import { claimUsdcApiKey } from "../keys/usdc-keys.js";
import { POLAR_CHECKOUT_URL } from "../keys/polar-keys.js";

interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

const TOOL_ALIASES: Record<string, string> = {
  agentproof_info: "get_agentproof_info",
};

const MCP_TOOLS = [
  {
    name: "get_agentproof_info",
    title: "Get AgentProof Info & Pricing",
    description:
      "Free tool returning AgentProof Ed25519 notary capabilities, JWKS URL, live Base & Solana USDC pricing (x402 or prepaid API keys), Polar.sh card credits, and storefront links. Returns JSON with name, version, algorithm, jwksUrl, paidTools, and paymentMethods; never fails on valid JSON-RPC calls.",
    inputSchema: { type: "object", properties: {} },
    annotations: { title: "Get AgentProof Info & Pricing", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "claim_usdc_api_key",
    title: "Claim Prepaid Base USDC API Key",
    description:
      "Free self-serve tool: verify a Base Mainnet USDC transfer (>= $0.10) to AgentProof's payTo address and issue or top up a prepaid X-API-Key (ap_live_...) for paid tools without x402 signing. Returns JSON with ok, apiKey, and balanceMicroUsdc; returns isError=true if txHash is invalid, already claimed, or below $0.10 USDC.",
    inputSchema: {
      type: "object",
      required: ["txHash"],
      properties: {
        txHash: {
          type: "string",
          description: "Base Mainnet 0x transaction hash (66-char hex) of a confirmed USDC transfer (>= $0.10) to AgentProof PAY_TO_ADDRESS.",
        },
        apiKey: {
          type: "string",
          description: "Optional existing ap_live_... API key to top up instead of issuing a new key.",
        },
      },
    },
    annotations: { title: "Claim Prepaid Base USDC API Key", readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  },
  {
    name: "verify_receipt",
    title: "Verify Ed25519 Signed Receipt",
    description:
      "Free tool to cryptographically verify an AgentProof Ed25519 signed receipt by stored receiptId or explicit payload + signature. Returns JSON with valid (boolean) and verification details; returns JSON-RPC error if receiptId is not found or inputs are missing.",
    inputSchema: {
      type: "object",
      properties: {
        receiptId: { type: "string", description: "Stored AgentProof receipt identifier (e.g. 'ap_...')." },
        payload: { type: "object", description: "Canonical signed receipt payload JSON object (required when receiptId is omitted)." },
        signature: { type: "string", description: "Base64url-encoded Ed25519 signature string matching payload." },
      },
    },
    annotations: { title: "Verify Ed25519 Signed Receipt", readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "attest_url",
    title: "Notarize Webpage URL (Ed25519)",
    description:
      "Paid ($0.002 USDC via x402 or X-API-Key). Fetches a public HTTPS/HTTP webpage, hashes content and extracted numbers/prices, and issues a permanent Ed25519-signed receipt stored for future diffs. Returns JSON with receiptId, payload, signatureB64, and verifyUrl; returns HTTP 402 if unpaid or JSON-RPC error on unreachable/SSRF URL.",
    inputSchema: {
      type: "object",
      required: ["url"],
      properties: {
        url: { type: "string", description: "Public HTTP/HTTPS URL to fetch and cryptographically notarize (private/loopback IPs blocked)." },
        note: { type: "string", description: "Optional human-readable memo or context note attached to the signed receipt." },
      },
    },
    annotations: { title: "Notarize Webpage URL (Ed25519)", readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  },
  {
    name: "attest_json",
    title: "Notarize JSON Contract (Ed25519)",
    description:
      "Paid ($0.001 USDC via x402 or X-API-Key). Canonicalizes and notarizes any A2A JSON contract or agent output with an Ed25519 signature and timestamped receipt. Returns JSON with receiptId, payload, signatureB64, and verifyUrl; returns HTTP 402 if unpaid.",
    inputSchema: {
      type: "object",
      required: ["data"],
      properties: {
        data: { description: "JSON payload (object, array, or primitive) to canonicalize and sign." },
        subject: { type: "string", description: "Optional short label identifying the contract or agreement (e.g. 'deal-2026-01')." },
        note: { type: "string", description: "Optional memo stored in the notarized receipt metadata." },
      },
    },
    annotations: { title: "Notarize JSON Contract (Ed25519)", readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  },
  {
    name: "diff_url",
    title: "Signed URL Diff Against Baseline",
    description:
      "Paid ($0.003 USDC via x402 or X-API-Key). Fetches a public URL, compares it against its prior attested snapshot (or previousReceiptId), and returns a signed Ed25519 diff of text, price, and HTTP status changes. Returns JSON with changed, diff, and signed receipt; returns HTTP 402 if unpaid or JSON-RPC error if fetch fails.",
    inputSchema: {
      type: "object",
      required: ["url"],
      properties: {
        url: { type: "string", description: "Public HTTP/HTTPS URL to re-fetch and compare against a baseline attestation." },
        previousReceiptId: { type: "string", description: "Optional prior AgentProof receiptId to diff against (defaults to latest snapshot for this URL)." },
      },
    },
    annotations: { title: "Signed URL Diff Against Baseline", readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: true },
  },
];

const TOOL_PRICES: Record<string, number> = {
  attest_url: 2000, // $0.002
  attest_json: 1000, // $0.001
  diff_url: 3000, // $0.003
};

function rpcOk(id: string | number | null | undefined, result: unknown, extraHeaders?: Record<string, string>): Response {
  return new Response(JSON.stringify({ jsonrpc: "2.0", id: id ?? null, result }), {
    status: 200,
    headers: { "Content-Type": "application/json; charset=utf-8", ...extraHeaders },
  });
}

function rpcErr(id: string | number | null | undefined, code: number, message: string, status = 200): Response {
  return new Response(JSON.stringify({ jsonrpc: "2.0", id: id ?? null, error: { code, message } }), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8" },
  });
}

export async function handleMcpRequest(
  request: Request,
  origin: string,
  env: Env,
  store: ProofStore,
  fetchFn: typeof fetch = fetch
): Promise<Response> {
  let body: JsonRpcRequest;
  try {
    body = (await request.json()) as JsonRpcRequest;
  } catch {
    return rpcErr(null, -32700, "Parse error: invalid JSON", 400);
  }

  if (body.jsonrpc !== "2.0" || typeof body.method !== "string") {
    return rpcErr(body.id, -32600, "Invalid JSON-RPC 2.0 request", 400);
  }

  if (body.method === "initialize") {
    return rpcOk(body.id, {
      protocolVersion: "2025-03-26",
      capabilities: { tools: {} },
      serverInfo: { name: env.APP_NAME || "AgentProof", version: env.APP_VERSION || "0.2.2" },
    });
  }
  if (body.method === "ping") return rpcOk(body.id, {});
  if (body.method === "tools/list") return rpcOk(body.id, { tools: MCP_TOOLS });

  if (body.method === "tools/call") {
    const params = body.params ?? {};
    const rawToolName = String(params.name ?? "");
    const toolName = TOOL_ALIASES[rawToolName] ?? rawToolName;
    const args = (params.arguments ?? {}) as Record<string, unknown>;
    const rpcMeta =
      params._meta && typeof params._meta === "object"
        ? (params._meta as Record<string, unknown>)
        : undefined;

    if (toolName === "get_agentproof_info") {
      await store.recordMetric("/mcp:get_agentproof_info", "free");
      return rpcOk(body.id, {
        content: [
          {
            type: "text",
            text: JSON.stringify(
              {
                name: env.APP_NAME || "AgentProof",
                version: env.APP_VERSION || "0.2.2",
                brandPortal: "https://digitalfuture.cloud.run",
                algorithm: "Ed25519",
                jwksUrl: `${origin}/.well-known/jwks.json`,
                network: env.X402_NETWORK || "eip155:8453",
                payTo: env.PAY_TO_ADDRESS || null,
                paidTools: { attest_url: "$0.002", attest_json: "$0.001", diff_url: "$0.003" },
                cardPaymentUrl: POLAR_CHECKOUT_URL,
                storefronts: {
                  agensiSkill: {
                    name: "Canonical JSON Attestation, Hash Chain and Diff Auditor",
                    priceUsd: 5,
                    url: "https://www.agensi.io/skills/canonical-json-attestation-hash-chain-and-diff-auditor",
                  },
                  creatorStorefront: "https://www.agensi.io/creators/digitalfuture",
                },
                paymentMethods: [
                  `Card / Apple Pay Prepaid Key (X-API-Key: DF_LIVE_-... via ${POLAR_CHECKOUT_URL} — works across all 9 DigitalFuture services)`,
                  "x402 v2 / v1 (Base USDC eip155:8453 & Solana USDC solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp) via PAYMENT-SIGNATURE / X-PAYMENT or MCP params._meta['x402/payment']",
                  "Prepaid Base USDC API Key (X-API-Key: ap_live_... via claim_usdc_api_key or POST /v1/keys/claim)",
                ],
              },
              null,
              2
            ),
          },
        ],
      });
    }

    if (toolName === "claim_usdc_api_key") {
      const claimed = await claimUsdcApiKey(
        {
          txHash: typeof args.txHash === "string" ? args.txHash : undefined,
          apiKey: typeof args.apiKey === "string" ? args.apiKey : undefined,
        },
        env,
        store,
        fetchFn
      );
      await store.recordMetric("/mcp:claim_usdc_api_key", claimed.ok ? "free" : "error");
      return rpcOk(body.id, {
        isError: !claimed.ok,
        content: [{ type: "text", text: JSON.stringify(claimed, null, 2) }],
      });
    }

    if (toolName === "verify_receipt") {
      await store.recordMetric("/mcp:verify_receipt", "free");
      let payload = args.payload as Record<string, unknown> | undefined;
      let signature = typeof args.signature === "string" ? args.signature : undefined;
      if (typeof args.receiptId === "string" && (!payload || !signature)) {
        const stored = await store.getReceipt(args.receiptId);
        if (!stored) return rpcErr(body.id, -32004, `Receipt not found: ${args.receiptId}`);
        payload = stored.payload;
        signature = stored.signatureB64;
      }
      if (!payload || !signature) return rpcErr(body.id, -32602, "Provide receiptId or payload + signature");
      const check = await verifyCanonicalPayload(payload, signature, env);
      return rpcOk(body.id, { content: [{ type: "text", text: JSON.stringify(check, null, 2) }] });
    }

    const price = TOOL_PRICES[toolName];
    if (!price) return rpcErr(body.id, -32601, `Unknown MCP tool: ${toolName}`);

    const spec: X402RouteSpec = {
      path: `/mcp#${toolName}`,
      method: "POST",
      priceMicroUsdc: price,
      description: `AgentProof MCP tool ${toolName}`,
      inputSchema: MCP_TOOLS.find((t) => t.name === toolName)?.inputSchema ?? {},
      outputExample: { receiptId: "ap_demo", algorithm: "Ed25519" },
    };

    const pay = await enforceX402Payment(request, spec, env, fetchFn, { store, rpcMeta });
    if (!pay.allowed && pay.response402) {
      await store.recordMetric(
        pay.verifyRejected
          ? `/mcp:${toolName}:verify_rejected:${sanitizeVerifyReason(pay.verifyReason)}`
          : `/mcp:${toolName}`,
        pay.verifyRejected ? "error" : "challenge_402"
      );
      return pay.response402;
    }

    let result: unknown;
    try {
      if (toolName === "attest_url") {
        result = await attestUrl({ url: String(args.url || ""), note: typeof args.note === "string" ? args.note : undefined }, origin, env, store, fetchFn);
      } else if (toolName === "attest_json") {
        result = await attestJson({ data: args.data, subject: typeof args.subject === "string" ? args.subject : undefined, note: typeof args.note === "string" ? args.note : undefined }, origin, env, store);
      } else if (toolName === "diff_url") {
        result = await diffUrlAgainstBaseline({ url: String(args.url || ""), previousReceiptId: typeof args.previousReceiptId === "string" ? args.previousReceiptId : undefined }, origin, env, store, fetchFn);
      }
    } catch (err) {
      await store.recordMetric(`/mcp:${toolName}`, "error");
      return rpcErr(body.id, -32000, err instanceof Error ? err.message : "Tool execution failed");
    }

    const extraHeaders: Record<string, string> = {};
    if (pay.paid && pay.settle) {
      const settled = await pay.settle();
      if (settled.paymentResponseHeader) extraHeaders["PAYMENT-RESPONSE"] = settled.paymentResponseHeader;
      if (typeof settled.remainingBalanceMicroUsdc === "number") {
        extraHeaders["X-AgentProof-Balance-MicroUsdc"] = String(settled.remainingBalanceMicroUsdc);
      }
      const routeLabel = pay.paymentMethod === "api_key" ? `/mcp:${toolName}:key` : `/mcp:${toolName}`;
      await store.recordMetric(routeLabel, "paid", settled.ok ? price : 0);
    } else {
      await store.recordMetric(`/mcp:${toolName}`, "free");
    }

    return rpcOk(body.id, { content: [{ type: "text", text: JSON.stringify(result, null, 2) }] }, extraHeaders);
  }

  return rpcErr(body.id, -32601, `Method not found: ${body.method}`);
}
