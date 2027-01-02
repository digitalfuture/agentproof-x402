import {
  buildCdpAuthHeaders,
  CDP_FACILITATOR_URL,
  isFallbackableCdpStatus,
} from "./cdp-auth.js";
import type { Env } from "../types.js";
import type { ProofStore } from "../storage/d1.js";
import { extractApiKey, sha256Hex } from "../keys/usdc-keys.js";
import {
  buildPolarCardCheckoutInfo,
  D1PolarBillingStore,
  isPolarApiKey,
  POLAR_CHECKOUT_URL,
  resolvePolarApiKey,
  type PolarBillingStore,
} from "../keys/polar-keys.js";

export interface X402RouteSpec {
  path: string;
  method: "GET" | "POST";
  priceMicroUsdc: number;
  description: string;
  inputSchema: Record<string, unknown>;
  outputExample: Record<string, unknown>;
}

export interface X402PaymentCheckResult {
  allowed: boolean;
  paid: boolean;
  paymentMethod?: "x402" | "api_key" | "free";
  verifyRejected?: boolean;
  verifyReason?: string;
  response402?: Response;
  settle?: () => Promise<{
    ok: boolean;
    txHash?: string;
    paymentResponseHeader?: string;
    remainingBalanceMicroUsdc?: number;
    error?: string;
  }>;
}

const DEFAULT_NETWORK = "eip155:8453";
const DEFAULT_ASSET = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const DEFAULT_FACILITATOR = "https://facilitator.payai.network";
const DEFAULT_SOLANA_NETWORK = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp";
const DEFAULT_SOLANA_ASSET = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
const DEFAULT_SOLANA_PAY_TO = "5Krb4iAfhSUapx3Bq6P21WDRLGgCkpGPfHMexaM1kqKy";
const DEFAULT_SOLANA_FEE_PAYER = "CjNFTjvBhbJJd2B5ePPMHRLx1ELZpa8dwQgGL727eKww";

function encodeBase64Json(obj: unknown): string {
  const bytes = new TextEncoder().encode(JSON.stringify(obj));
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary);
}

function decodeBase64Json(raw: string): Record<string, unknown> | null {
  try {
    const trimmed = raw.trim();
    if (trimmed.startsWith("{")) return JSON.parse(trimmed) as Record<string, unknown>;
    const binary = atob(trimmed);
    const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0));
    return JSON.parse(new TextDecoder().decode(bytes)) as Record<string, unknown>;
  } catch {
    return null;
  }
}

export function sanitizeVerifyReason(reason?: string): string {
  const clean = String(reason || "unknown")
    .toLowerCase()
    .replace(/[^a-z0-9_]+/g, "_")
    .replace(/^_+|_+$/g, "")
    .slice(0, 32);
  return clean || "unknown";
}

function mapNetworkForVersion(network: string, version: 1 | 2): string {
  if (version === 1) {
    if (network === "eip155:8453") return "base";
    if (network === "eip155:84532") return "base-sepolia";
    if (network === DEFAULT_SOLANA_NETWORK) return "solana";
  } else {
    if (network === "base") return "eip155:8453";
    if (network === "base-sepolia") return "eip155:84532";
    if (network === "solana") return DEFAULT_SOLANA_NETWORK;
  }
  return network;
}

function normalizeObjectSchema(
  raw: Record<string, unknown> | undefined
): Record<string, unknown> {
  const src = raw && typeof raw === "object" && !Array.isArray(raw) ? raw : {};
  const clone: Record<string, unknown> = { ...src };
  delete clone.$schema;
  delete clone.$id;
  if (!clone.type) clone.type = "object";
  if (clone.type === "object" && (!clone.properties || typeof clone.properties !== "object")) {
    clone.properties = {};
  }
  return clone;
}

function synthesizeValueFromSchema(
  schema: unknown,
  keyName = "",
  depth = 0
): unknown {
  if (depth > 5 || !schema || typeof schema !== "object" || Array.isArray(schema)) {
    return "example";
  }
  const s = schema as Record<string, unknown>;
  if ("example" in s && s.example !== undefined) return s.example;
  if (Array.isArray(s.examples) && s.examples.length > 0) return s.examples[0];
  if ("default" in s && s.default !== undefined) return s.default;
  if ("const" in s && s.const !== undefined) return s.const;
  if (Array.isArray(s.enum) && s.enum.length > 0) return s.enum[0];
  if (Array.isArray(s.oneOf) && s.oneOf.length > 0) {
    return synthesizeValueFromSchema(s.oneOf[0], keyName, depth + 1);
  }
  if (Array.isArray(s.anyOf) && s.anyOf.length > 0) {
    return synthesizeValueFromSchema(s.anyOf[0], keyName, depth + 1);
  }

  let t = s.type;
  if (Array.isArray(t)) {
    t = t.find((x) => x !== "null") ?? t[0];
  }
  if (!t) {
    if (s.properties && typeof s.properties === "object") t = "object";
    else if (s.items) t = "array";
    else t = "string";
  }

  if (t === "null") return null;
  if (t === "boolean") return true;
  if (t === "integer" || t === "number") {
    let val = 1;
    if (typeof s.minimum === "number") val = Math.max(val, s.minimum);
    if (typeof s.exclusiveMinimum === "number") val = Math.max(val, s.exclusiveMinimum + 1);
    if (typeof s.maximum === "number") val = Math.min(val, s.maximum);
    if (t === "integer") val = Math.round(val);
    return val;
  }
  if (t === "array") {
    const minItems = typeof s.minItems === "number" && s.minItems > 0 ? Math.min(s.minItems, 3) : 0;
    if (minItems === 0) return [];
    return Array.from({ length: minItems }, () =>
      synthesizeValueFromSchema(s.items, keyName, depth + 1)
    );
  }
  if (t === "object") {
    const props =
      s.properties && typeof s.properties === "object" && !Array.isArray(s.properties)
        ? (s.properties as Record<string, unknown>)
        : {};
    const required = Array.isArray(s.required)
      ? s.required.filter((k): k is string => typeof k === "string")
      : [];
    const keys = required.length > 0 ? required : Object.keys(props).slice(0, 3);
    const obj: Record<string, unknown> = {};
    for (const k of keys) {
      obj[k] = synthesizeValueFromSchema(props[k], k, depth + 1);
    }
    return obj;
  }

  // String
  const lk = keyName.toLowerCase();
  let str = "example";
  if (s.format === "uri" || s.format === "url" || lk === "url" || lk.endsWith("url") || lk.endsWith("uri")) {
    str = "https://example.com";
  } else if (s.format === "email" || lk.includes("email")) {
    str = "agent@example.com";
  } else if (s.format === "date") {
    str = "2027-01-01";
  } else if (s.format === "date-time") {
    str = "2027-01-01T00:00:00Z";
  }
  if (typeof s.minLength === "number" && str.length < s.minLength) {
    str = str + "x".repeat(s.minLength - str.length);
  }
  if (typeof s.maxLength === "number" && str.length > s.maxLength) {
    str = str.slice(0, Math.max(0, s.maxLength));
  }
  return str;
}

function synthesizeExampleFromSchema(
  schema: Record<string, unknown> | undefined
): Record<string, unknown> {
  const val = synthesizeValueFromSchema(normalizeObjectSchema(schema), "", 0);
  return val && typeof val === "object" && !Array.isArray(val)
    ? (val as Record<string, unknown>)
    : {};
}

export function buildBazaarExtension(spec: X402RouteSpec): Record<string, unknown> {
  const inputObjSchema = normalizeObjectSchema(spec.inputSchema);
  const exampleInput = synthesizeExampleFromSchema(inputObjSchema);
  const outputSpec = { type: "json", example: spec.outputExample };

  if (spec.method === "GET") {
    return {
      info: {
        input: { type: "http", method: "GET", queryParams: exampleInput },
        output: outputSpec,
      },
      schema: {
        $schema: "https://json-schema.org/draft/2020-12/schema",
        type: "object",
        properties: {
          input: {
            type: "object",
            properties: {
              type: { type: "string", const: "http" },
              method: { type: "string", enum: ["GET", "HEAD", "DELETE"] },
              queryParams: inputObjSchema,
            },
            required: ["type", "method"],
            additionalProperties: false,
          },
          output: {
            type: "object",
            properties: { type: { type: "string" }, example: { type: "object" } },
            required: ["type"],
          },
        },
        required: ["input"],
      },
    };
  }

  return {
    info: {
      input: { type: "http", method: spec.method, bodyType: "json", body: exampleInput },
      output: outputSpec,
    },
    schema: {
      $schema: "https://json-schema.org/draft/2020-12/schema",
      type: "object",
      properties: {
        input: {
          type: "object",
          properties: {
            type: { type: "string", const: "http" },
            method: { type: "string", enum: ["POST", "PUT", "PATCH"] },
            bodyType: { type: "string", enum: ["json", "form-data", "text"] },
            body: inputObjSchema,
          },
          required: ["type", "method", "bodyType", "body"],
          additionalProperties: false,
        },
        output: {
          type: "object",
          properties: { type: { type: "string" }, example: { type: "object" } },
          required: ["type"],
        },
      },
      required: ["input"],
    },
  };
}

export function buildV1OutputSchema(spec: X402RouteSpec): Record<string, unknown> {
  const inputObjSchema = normalizeObjectSchema(spec.inputSchema);
  if (spec.method === "GET") {
    return {
      input: {
        type: "http",
        method: "GET",
        discoverable: true,
        queryParams: inputObjSchema,
      },
      output: spec.outputExample,
    };
  }
  return {
    input: {
      type: "http",
      method: spec.method,
      discoverable: true,
      bodyType: "json",
      bodyFields: inputObjSchema,
    },
    output: spec.outputExample,
  };
}

export function buildPaymentRequiredPayload(
  requestUrl: string,
  spec: X402RouteSpec,
  env: Env
): Record<string, unknown> {
  const network = env.X402_NETWORK || DEFAULT_NETWORK;
  const asset = env.X402_ASSET || DEFAULT_ASSET;
  const payTo = env.PAY_TO_ADDRESS || "0x0000000000000000000000000000000000000000";
  const amount = String(spec.priceMicroUsdc);
  const origin = new URL(requestUrl).origin;
  const solanaPayTo = (env.SOLANA_PAY_TO_ADDRESS ?? DEFAULT_SOLANA_PAY_TO).trim();
  const solanaFeePayer = (env.SOLANA_FEE_PAYER ?? DEFAULT_SOLANA_FEE_PAYER).trim();
  const accepts: Array<Record<string, unknown>> = [
    {
      scheme: "exact",
      network,
      asset,
      amount,
      payTo,
      maxTimeoutSeconds: 60,
      extra: {
        name: "USD Coin",
        version: "2",
      },
    },
  ];
  if (solanaPayTo && solanaPayTo !== "disabled") {
    accepts.push({
      scheme: "exact",
      network: DEFAULT_SOLANA_NETWORK,
      asset: DEFAULT_SOLANA_ASSET,
      amount,
      payTo: solanaPayTo,
      maxTimeoutSeconds: 60,
      extra: {
        feePayer: solanaFeePayer,
      },
    });
  }

  return {
    x402Version: 2,
    error: "Payment required to access this AgentProof endpoint",
    resource: {
      url: requestUrl,
      description: spec.description,
      mimeType: "application/json",
    },
    accepts,
    alternativePayment: {
      type: "prepaid_usdc_api_key",
      description:
        "No x402 wallet? Send >= $0.10 USDC on Base Mainnet to payTo, claim an instant API key via POST /v1/keys/claim (or MCP tool claim_usdc_api_key), then pass X-API-Key header.",
      network,
      asset,
      payTo,
      minDepositUsd: 0.1,
      claimEndpoint: `${origin}/v1/keys/claim`,
      balanceEndpoint: `${origin}/v1/keys/balance`,
      mcpTool: "claim_usdc_api_key",
      header: "X-API-Key: ap_live_...",
      cardCheckout: buildPolarCardCheckoutInfo(),
      storefronts: {
        agensiSkill: {
          name: "Canonical JSON Attestation, Hash Chain and Diff Auditor",
          priceUsd: 5,
          url: "https://www.agensi.io/skills/canonical-json-attestation-hash-chain-and-diff-auditor",
        },
        creatorStorefront: "https://www.agensi.io/creators/digitalfuture",
      },
    },
    extensions: {
      bazaar: buildBazaarExtension(spec),
    },
  };
}

function build402Response(payload: Record<string, unknown>, errorOverride?: string): Response {
  const body = errorOverride ? { ...payload, error: errorOverride } : payload;
  return new Response(JSON.stringify(body, null, 2), {
    status: 402,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "PAYMENT-REQUIRED": encodeBase64Json(payload),
      "Access-Control-Expose-Headers":
        "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-AgentProof-Balance-MicroUsdc",
    },
  });
}

export async function enforceX402Payment(
  request: Request,
  spec: X402RouteSpec,
  env: Env,
  fetchFn: typeof fetch = fetch,
  options: { store?: ProofStore; rpcMeta?: Record<string, unknown> } = {}
): Promise<X402PaymentCheckResult> {
  if (env.X402_ENABLED === "false") {
    return { allowed: true, paid: false, paymentMethod: "free" };
  }

  const bypassHeader = request.headers.get("x-agentproof-bypass");
  if (env.DEMO_BYPASS_TOKEN && bypassHeader && bypassHeader === env.DEMO_BYPASS_TOKEN) {
    return { allowed: true, paid: false, paymentMethod: "free" };
  }

  const requiredPayload = buildPaymentRequiredPayload(request.url, spec, env);

  const apiKey = extractApiKey(request, options.rpcMeta);
  if (apiKey && isPolarApiKey(apiKey)) {
    const billingStore: PolarBillingStore | undefined = env.BILLING_DB
      ? new D1PolarBillingStore(env.BILLING_DB)
      : options.store;
    if (!billingStore) {
      return {
        allowed: false,
        paid: false,
        verifyRejected: true,
        verifyReason: "billing_store_unavailable",
        response402: build402Response(
          requiredPayload,
          `Billing store unavailable for DF_LIVE_ API keys. Purchase or manage credits at ${POLAR_CHECKOUT_URL}`
        ),
      };
    }
    const resolved = await resolvePolarApiKey(apiKey, billingStore, fetchFn);
    if (!resolved.ok || !resolved.record || !resolved.keyHash) {
      return {
        allowed: false,
        paid: false,
        verifyRejected: true,
        verifyReason: resolved.reason || "api_key_invalid",
        response402: build402Response(
          requiredPayload,
          `Invalid or inactive DF_LIVE_ API key. Purchase a prepaid card pack ($5/$10/$20) at ${POLAR_CHECKOUT_URL}`
        ),
      };
    }
    if (resolved.record.balanceMicroUsdc < spec.priceMicroUsdc) {
      return {
        allowed: false,
        paid: false,
        verifyRejected: true,
        verifyReason: "api_key_insufficient_balance",
        response402: build402Response(
          requiredPayload,
          `Insufficient API key balance (${resolved.record.balanceMicroUsdc} micro-USD < ${spec.priceMicroUsdc} required). Buy a new credit pack at ${POLAR_CHECKOUT_URL}`
        ),
      };
    }
    const polarKeyHash = resolved.keyHash;
    return {
      allowed: true,
      paid: true,
      paymentMethod: "api_key",
      settle: async () => {
        const debited = await billingStore.debitApiKey(polarKeyHash, spec.priceMicroUsdc);
        return {
          ok: debited.ok,
          remainingBalanceMicroUsdc: debited.balanceMicroUsdc,
          error: debited.ok ? undefined : "Concurrent balance depletion",
        };
      },
    };
  }
  if (apiKey && options.store) {
    const keyHash = await sha256Hex(apiKey);
    const keyRecord = await options.store.getApiKey(keyHash);
    if (!keyRecord) {
      return {
        allowed: false,
        paid: false,
        verifyRejected: true,
        verifyReason: "api_key_invalid",
        response402: build402Response(
          requiredPayload,
          "Invalid X-API-Key. Claim a prepaid Base USDC key via POST /v1/keys/claim."
        ),
      };
    }
    if (keyRecord.balanceMicroUsdc < spec.priceMicroUsdc) {
      return {
        allowed: false,
        paid: false,
        verifyRejected: true,
        verifyReason: "api_key_low_balance",
        response402: build402Response(
          requiredPayload,
          `Insufficient API key balance (${keyRecord.balanceMicroUsdc} micro-USDC < ${spec.priceMicroUsdc} required).`
        ),
      };
    }
    const store = options.store;
    return {
      allowed: true,
      paid: true,
      paymentMethod: "api_key",
      settle: async () => {
        const debited = await store.debitApiKey(keyHash, spec.priceMicroUsdc);
        return {
          ok: debited.ok,
          remainingBalanceMicroUsdc: debited.balanceMicroUsdc,
          error: debited.ok ? undefined : "Concurrent balance depletion",
        };
      },
    };
  }

  let paymentHeader =
    request.headers.get("payment-signature") || request.headers.get("x-payment");
  let decodedPayment: Record<string, unknown> | null = null;

  if (!paymentHeader && options.rpcMeta && "x402/payment" in options.rpcMeta) {
    const metaPay = options.rpcMeta["x402/payment"];
    if (typeof metaPay === "string" && metaPay.trim()) {
      paymentHeader = metaPay.trim();
    } else if (metaPay && typeof metaPay === "object") {
      decodedPayment = metaPay as Record<string, unknown>;
      paymentHeader = encodeBase64Json(decodedPayment);
    }
  }

  if (!paymentHeader) {
    return { allowed: false, paid: false, response402: build402Response(requiredPayload) };
  }

  if (!decodedPayment) decodedPayment = decodeBase64Json(paymentHeader);
  if (!decodedPayment) {
    return {
      allowed: false,
      paid: false,
      verifyRejected: true,
      verifyReason: "malformed_header",
      response402: build402Response(requiredPayload, "Malformed PAYMENT-SIGNATURE header"),
    };
  }

  const facilitatorBase = (env.X402_FACILITATOR_URL || DEFAULT_FACILITATOR).replace(/\/+$/, "");
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  if (env.X402_FACILITATOR_AUTH) headers["Authorization"] = env.X402_FACILITATOR_AUTH;

  const clientVersion: 1 | 2 = decodedPayment.x402Version === 1 ? 1 : 2;
  const acceptsList = requiredPayload.accepts as Array<Record<string, unknown>>;
  const acceptedObj = decodedPayment.accepted && typeof decodedPayment.accepted === "object" ? (decodedPayment.accepted as Record<string, unknown>) : undefined;
  const rawClientNet = String(acceptedObj?.network || decodedPayment.network || "");
  const normalizedClientNet = rawClientNet ? mapNetworkForVersion(rawClientNet, 2) : "";
  const baseRequirements =
    (normalizedClientNet ? acceptsList.find((opt) => String(opt.network) === normalizedClientNet) : undefined) ||
    acceptsList[0];
  const paymentRequirements =
    clientVersion === 1
      ? {
          scheme: baseRequirements.scheme,
          network: mapNetworkForVersion(String(baseRequirements.network || DEFAULT_NETWORK), 1),
          maxAmountRequired: String(spec.priceMicroUsdc),
          resource: request.url,
          description: spec.description,
          mimeType: "application/json",
          payTo: baseRequirements.payTo,
          maxTimeoutSeconds: baseRequirements.maxTimeoutSeconds,
          asset: baseRequirements.asset,
          extra: baseRequirements.extra,
          outputSchema: buildV1OutputSchema(spec),
        }
      : {
          scheme: baseRequirements.scheme,
          network: mapNetworkForVersion(String(baseRequirements.network || DEFAULT_NETWORK), 2),
          asset: baseRequirements.asset,
          amount: String(spec.priceMicroUsdc),
          payTo: baseRequirements.payTo,
          maxTimeoutSeconds: baseRequirements.maxTimeoutSeconds,
          extra: baseRequirements.extra,
        };

  const facilitatorPaymentPayload =
    clientVersion === 2
      ? {
          ...decodedPayment,
          resource:
            decodedPayment.resource && typeof decodedPayment.resource === "object"
              ? decodedPayment.resource
              : requiredPayload.resource,
          extensions: {
            ...(requiredPayload.extensions as Record<string, unknown>),
            ...(decodedPayment.extensions && typeof decodedPayment.extensions === "object"
              ? (decodedPayment.extensions as Record<string, unknown>)
              : {}),
          },
        }
      : decodedPayment;

  const verifyBody = JSON.stringify({
    x402Version: clientVersion,
    paymentPayload: facilitatorPaymentPayload,
    paymentRequirements,
  });

  // Dual-facilitator: Base -> Coinbase CDP (with PayAI fallback); Solana -> PayAI
  const isSolana = String(paymentRequirements.network || "").toLowerCase().includes("solana");
  const cdpReady = !isSolana && Boolean(env.CDP_API_KEY_ID && env.CDP_API_KEY_SECRET);
  let activeFacilitator: "cdp" | "payai" = cdpReady ? "cdp" : "payai";
  let verifyOk = false;
  let verifyReason = "facilitator_verify_failed";
  let cdpHandled = false;

  if (cdpReady) {
    try {
      const cdpVerifyUrl = `${CDP_FACILITATOR_URL}/verify`;
      const cdpHeaders = await buildCdpAuthHeaders({
        apiKeyId: env.CDP_API_KEY_ID!,
        apiKeySecret: env.CDP_API_KEY_SECRET!,
        url: cdpVerifyUrl,
        method: "POST",
      });
      const vRes = await fetchFn(cdpVerifyUrl, { method: "POST", headers: cdpHeaders, body: verifyBody });
      if (isFallbackableCdpStatus(vRes.status)) {
        activeFacilitator = "payai";
      } else {
        cdpHandled = true;
        let vJson: Record<string, unknown> | null = null;
        try {
          vJson = (await vRes.json()) as Record<string, unknown>;
        } catch {
          vJson = null;
        }
        if (vRes.ok && vJson) {
          verifyOk = Boolean(vJson.isValid ?? vJson.valid ?? false);
          if (!verifyOk) verifyReason = String(vJson.invalidReason ?? vJson.invalidMessage ?? "invalid_payment");
        } else if (vJson && (typeof vJson.invalidReason === "string" || typeof vJson.error === "string")) {
          verifyReason = String(vJson.invalidReason ?? vJson.error);
        } else {
          verifyReason = `facilitator_http_${vRes.status}`;
        }
      }
    } catch {
      activeFacilitator = "payai";
    }
  }

  if (!cdpHandled) {
    try {
      const vRes = await fetchFn(`${facilitatorBase}/verify`, { method: "POST", headers: headers, body: verifyBody });
      let vJson: Record<string, unknown> | null = null;
      try {
        vJson = (await vRes.json()) as Record<string, unknown>;
      } catch {
        vJson = null;
      }
      if (vRes.ok && vJson) {
        verifyOk = Boolean(vJson.isValid ?? vJson.valid ?? false);
        if (!verifyOk) verifyReason = String(vJson.invalidReason ?? vJson.invalidMessage ?? "invalid_payment");
      } else if (vJson && (typeof vJson.invalidReason === "string" || typeof vJson.error === "string")) {
        verifyReason = String(vJson.invalidReason ?? vJson.error);
      } else {
        verifyReason = `facilitator_http_${vRes.status}`;
      }
    } catch (err) {
      verifyReason = err instanceof Error ? err.message : "facilitator_unreachable";
    }
  }

  if (!verifyOk) {
    return {
      allowed: false,
      paid: false,
      verifyRejected: true,
      verifyReason,
      response402: build402Response(requiredPayload, `Payment verification rejected: ${verifyReason}`),
    };
  }

  const settle = async () => {
    const parseSettle = async (sRes: Response) => {
      const sJson = (await sRes.json()) as Record<string, unknown>;
      const success = Boolean(sRes.ok && (sJson.success ?? sJson.settled ?? false));
      const txHash =
        typeof sJson.transaction === "string"
          ? sJson.transaction
          : typeof sJson.txHash === "string"
          ? sJson.txHash
          : undefined;
      return {
        ok: success,
        txHash,
        paymentResponseHeader: encodeBase64Json({
          success,
          transaction: txHash ?? null,
          network: paymentRequirements.network,
        }),
        error: success ? undefined : String(sJson.errorReason ?? sJson.error ?? "Settlement failed"),
      };
    };

    if (activeFacilitator === "cdp" && env.CDP_API_KEY_ID && env.CDP_API_KEY_SECRET) {
      try {
        const cdpSettleUrl = `${CDP_FACILITATOR_URL}/settle`;
        const cdpHeaders = await buildCdpAuthHeaders({
          apiKeyId: env.CDP_API_KEY_ID,
          apiKeySecret: env.CDP_API_KEY_SECRET,
          url: cdpSettleUrl,
          method: "POST",
        });
        const sRes = await fetchFn(cdpSettleUrl, { method: "POST", headers: cdpHeaders, body: verifyBody });
        if (!isFallbackableCdpStatus(sRes.status)) {
          return await parseSettle(sRes);
        }
      } catch {
        // fall through to PayAI
      }
    }

    try {
      const sRes = await fetchFn(`${facilitatorBase}/settle`, { method: "POST", headers: headers, body: verifyBody });
      return await parseSettle(sRes);
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : "Settlement error" };
    }
  };

  return { allowed: true, paid: true, paymentMethod: "x402", settle };
}
