import type { Env } from "../types.js";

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
  verifyRejected?: boolean;
  verifyReason?: string;
  response402?: Response;
  settle?: () => Promise<{ ok: boolean; txHash?: string; paymentResponseHeader?: string; error?: string }>;
}

const DEFAULT_NETWORK = "eip155:8453";
const DEFAULT_ASSET = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const DEFAULT_FACILITATOR = "https://facilitator.payai.network";

function encodeBase64Json(obj: unknown): string {
  const bytes = new TextEncoder().encode(JSON.stringify(obj));
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary);
}

function decodeBase64Json(raw: string): Record<string, unknown> | null {
  try {
    const binary = atob(raw);
    const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0));
    return JSON.parse(new TextDecoder().decode(bytes)) as Record<string, unknown>;
  } catch {
    return null;
  }
}

function mapNetworkForVersion(network: string, version: 1 | 2): string {
  if (version === 1) {
    if (network === "eip155:8453") return "base";
    if (network === "eip155:84532") return "base-sepolia";
  } else {
    if (network === "base") return "eip155:8453";
    if (network === "base-sepolia") return "eip155:84532";
  }
  return network;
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

  return {
    x402Version: 2,
    error: "Payment required to access this AgentProof endpoint",
    resource: {
      url: requestUrl,
      description: spec.description,
      mimeType: "application/json",
    },
    accepts: [
      {
        scheme: "exact",
        network,
        asset,
        amount,
        payTo,
        maxTimeoutSeconds: 60,
        extra: { name: "USD Coin", version: "2" },
      },
    ],
    extensions: {
      bazaar: {
        info: {
          input: { type: "http", method: spec.method, url: requestUrl, bodyType: "json" },
          output: { example: spec.outputExample },
        },
        schema: { inputSchema: spec.inputSchema },
      },
    },
  };
}

export async function enforceX402Payment(
  request: Request,
  spec: X402RouteSpec,
  env: Env,
  fetchFn: typeof fetch = fetch
): Promise<X402PaymentCheckResult> {
  if (env.X402_ENABLED === "false") {
    return { allowed: true, paid: false };
  }

  const bypassHeader = request.headers.get("x-agentproof-bypass");
  if (env.DEMO_BYPASS_TOKEN && bypassHeader && bypassHeader === env.DEMO_BYPASS_TOKEN) {
    return { allowed: true, paid: false };
  }

  const paymentHeader =
    request.headers.get("payment-signature") || request.headers.get("x-payment");
  const requiredPayload = buildPaymentRequiredPayload(request.url, spec, env);

  if (!paymentHeader) {
    return {
      allowed: false,
      paid: false,
      response402: new Response(JSON.stringify(requiredPayload, null, 2), {
        status: 402,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "PAYMENT-REQUIRED": encodeBase64Json(requiredPayload),
          "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE",
        },
      }),
    };
  }

  const decodedPayment = decodeBase64Json(paymentHeader);
  if (!decodedPayment) {
    return {
      allowed: false,
      paid: false,
      verifyRejected: true,
      verifyReason: "malformed_header",
      response402: new Response(JSON.stringify({ error: "Malformed PAYMENT-SIGNATURE header", ...requiredPayload }), {
        status: 402,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "PAYMENT-REQUIRED": encodeBase64Json(requiredPayload),
        },
      }),
    };
  }

  const facilitatorBase = (env.X402_FACILITATOR_URL || DEFAULT_FACILITATOR).replace(/\/+$/, "");
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  if (env.X402_FACILITATOR_AUTH) headers["Authorization"] = env.X402_FACILITATOR_AUTH;

  const clientVersion: 1 | 2 = decodedPayment.x402Version === 1 ? 1 : 2;
  const baseRequirements = (requiredPayload.accepts as Array<Record<string, unknown>>)[0];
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

  const verifyBody = JSON.stringify({
    x402Version: clientVersion,
    paymentPayload: decodedPayment,
    paymentRequirements,
  });

  let verifyOk = false;
  let verifyReason = "Facilitator verification failed";
  try {
    const vRes = await fetchFn(`${facilitatorBase}/verify`, { method: "POST", headers, body: verifyBody });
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
      verifyReason = `Facilitator returned HTTP ${vRes.status}`;
    }
  } catch (err) {
    verifyReason = err instanceof Error ? err.message : "Facilitator unreachable";
  }

  if (!verifyOk) {
    return {
      allowed: false,
      paid: false,
      verifyRejected: true,
      verifyReason,
      response402: new Response(JSON.stringify({ error: `Payment verification rejected: ${verifyReason}`, ...requiredPayload }), {
        status: 402,
        headers: {
          "Content-Type": "application/json; charset=utf-8",
          "PAYMENT-REQUIRED": encodeBase64Json(requiredPayload),
        },
      }),
    };
  }

  const settle = async () => {
    try {
      const sRes = await fetchFn(`${facilitatorBase}/settle`, { method: "POST", headers, body: verifyBody });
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
          network: env.X402_NETWORK || DEFAULT_NETWORK,
        }),
      };
    } catch (err) {
      return { ok: false, error: err instanceof Error ? err.message : "Settlement error" };
    }
  };

  return { allowed: true, paid: true, settle };
}
