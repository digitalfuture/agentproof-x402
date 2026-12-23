import type { Env } from "../types.js";
import { isPolarApiKey } from "./polar-keys.js";
import type { ApiKeyRecord, ProofStore } from "../storage/d1.js";

const BASE_USDC_CONTRACT = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
const TRANSFER_TOPIC =
  "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
const DEFAULT_BASE_RPC = "https://mainnet.base.org";
const MIN_CLAIM_MICRO_USDC = 100_000; // $0.10 USDC minimum
const KEY_PREFIX_TOKEN = "ap_live_";

export async function sha256Hex(input: string): Promise<string> {
  const bytes = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function generateApiKey(): string {
  const bytes = new Uint8Array(18);
  crypto.getRandomValues(bytes);
  const hex = Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  return `${KEY_PREFIX_TOKEN}${hex}`;
}

export function extractApiKey(
  request: Request,
  rpcMeta?: Record<string, unknown>
): string | null {
  const xApiKey = request.headers.get("x-api-key")?.trim();
  if (xApiKey && (xApiKey.startsWith(KEY_PREFIX_TOKEN) || isPolarApiKey(xApiKey))) return xApiKey;

  const auth = request.headers.get("authorization")?.trim();
  if (auth && /^bearer\s+/i.test(auth)) {
    const token = auth.replace(/^bearer\s+/i, "").trim();
    if (token.startsWith(KEY_PREFIX_TOKEN) || isPolarApiKey(token)) return token;
  }

  if (rpcMeta && typeof rpcMeta === "object") {
    const metaKey = rpcMeta["x-api-key"] ?? rpcMeta["apiKey"] ?? rpcMeta["agentproof/apiKey"];
    if (typeof metaKey === "string" && (metaKey.trim().startsWith(KEY_PREFIX_TOKEN) || isPolarApiKey(metaKey.trim()))) {
      return metaKey.trim();
    }
  }
  return null;
}

function normalizeTopicAddress(topic: string): string {
  const clean = topic.toLowerCase().replace(/^0x/, "");
  if (clean.length < 40) return "";
  return `0x${clean.slice(-40)}`;
}

interface ReceiptLog {
  address?: string;
  topics?: string[];
  data?: string;
}

interface TxReceipt {
  status?: string;
  logs?: ReceiptLog[];
}

export interface ClaimResult {
  ok: boolean;
  status: number;
  error?: string;
  apiKey?: string;
  toppedUpExistingKey?: boolean;
  keyPrefix?: string;
  txHash?: string;
  payer?: string;
  creditedMicroUsdc?: number;
  creditedUsd?: number;
  balanceMicroUsdc?: number;
  balanceUsd?: number;
  usage?: {
    header: string;
    balanceEndpoint: string;
  };
}

export async function claimUsdcApiKey(
  input: { txHash?: string; apiKey?: string },
  env: Env,
  store: ProofStore,
  fetchFn: typeof fetch = fetch
): Promise<ClaimResult> {
  const txHash = String(input.txHash || "").trim().toLowerCase();
  if (!/^0x[0-9a-f]{64}$/.test(txHash)) {
    return { ok: false, status: 400, error: "Invalid Base Mainnet txHash (expected 0x + 64 hex chars)." };
  }

  const payTo = (env.PAY_TO_ADDRESS || "").trim().toLowerCase();
  if (!/^0x[0-9a-f]{40}$/.test(payTo) || payTo === "0x0000000000000000000000000000000000000000") {
    return { ok: false, status: 500, error: "Server PAY_TO_ADDRESS is not configured." };
  }

  const existingClaim = await store.getUsdcClaim(txHash);
  if (existingClaim) {
    return { ok: false, status: 409, error: "This Base USDC transaction hash has already been claimed." };
  }

  const rpcUrl = env.BASE_RPC_URL || DEFAULT_BASE_RPC;
  let receipt: TxReceipt | null = null;
  try {
    const rpcRes = await fetchFn(rpcUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_getTransactionReceipt", params: [txHash] }),
    });
    if (!rpcRes.ok) return { ok: false, status: 502, error: `Base RPC error: HTTP ${rpcRes.status}` };
    const rpcJson = (await rpcRes.json()) as { result?: TxReceipt | null; error?: { message?: string } };
    if (rpcJson.error) return { ok: false, status: 502, error: `Base RPC error: ${rpcJson.error.message || "unknown"}` };
    receipt = rpcJson.result ?? null;
  } catch (err) {
    return { ok: false, status: 502, error: err instanceof Error ? err.message : "Base RPC unreachable" };
  }

  if (!receipt) {
    return { ok: false, status: 404, error: "Transaction receipt not found on Base Mainnet yet." };
  }
  if (receipt.status !== "0x1") {
    return { ok: false, status: 400, error: "Base transaction failed on-chain (status != 0x1)." };
  }

  const usdcContract = (env.X402_ASSET || BASE_USDC_CONTRACT).trim().toLowerCase();
  let totalMicroUsdc = 0n;
  let payer = "";
  for (const log of receipt.logs || []) {
    if (!log.address || log.address.toLowerCase() !== usdcContract) continue;
    if (!Array.isArray(log.topics) || log.topics.length < 3) continue;
    if (log.topics[0].toLowerCase() !== TRANSFER_TOPIC) continue;
    if (normalizeTopicAddress(log.topics[2]) !== payTo) continue;
    const fromAddr = normalizeTopicAddress(log.topics[1]);
    try {
      const val = BigInt(log.data || "0x0");
      if (val > 0n) {
        totalMicroUsdc += val;
        if (!payer) payer = fromAddr;
      }
    } catch {
      // ignore malformed log data
    }
  }

  if (totalMicroUsdc === 0n) {
    return { ok: false, status: 400, error: `No Base Mainnet USDC transfer to ${env.PAY_TO_ADDRESS} found.` };
  }
  if (totalMicroUsdc < BigInt(MIN_CLAIM_MICRO_USDC)) {
    return { ok: false, status: 400, error: "Minimum deposit is $0.10 USDC (100000 micro-USDC)." };
  }
  if (totalMicroUsdc > BigInt(Number.MAX_SAFE_INTEGER)) {
    return { ok: false, status: 400, error: "Deposit amount exceeds safe integer range." };
  }

  const amountMicroUsdc = Number(totalMicroUsdc);
  const existingKeyInput = typeof input.apiKey === "string" ? input.apiKey.trim() : "";
  let rawKey: string;
  let keyHash: string;
  let keyPrefix: string;
  let toppedUpExistingKey = false;

  if (existingKeyInput) {
    if (!existingKeyInput.startsWith(KEY_PREFIX_TOKEN)) {
      return { ok: false, status: 400, error: `Existing apiKey must start with '${KEY_PREFIX_TOKEN}'.` };
    }
    keyHash = await sha256Hex(existingKeyInput);
    const existingRecord = await store.getApiKey(keyHash);
    if (!existingRecord) return { ok: false, status: 404, error: "Provided apiKey was not found." };
    rawKey = existingKeyInput;
    keyPrefix = existingRecord.keyPrefix;
    toppedUpExistingKey = true;
  } else {
    rawKey = generateApiKey();
    keyHash = await sha256Hex(rawKey);
    keyPrefix = `${rawKey.slice(0, 14)}...`;
  }

  const now = new Date().toISOString();
  const { credited, key } = await store.creditApiKeyFromClaim(
    { txHash, keyHash, payerAddress: payer || "unknown", amountMicroUsdc, claimedAt: now },
    keyPrefix
  );

  if (!credited || !key) {
    return { ok: false, status: 409, error: "This Base USDC transaction hash has already been claimed." };
  }

  return {
    ok: true,
    status: 200,
    apiKey: toppedUpExistingKey ? undefined : rawKey,
    toppedUpExistingKey,
    keyPrefix: key.keyPrefix,
    txHash,
    payer,
    creditedMicroUsdc: amountMicroUsdc,
    creditedUsd: Number((amountMicroUsdc / 1e6).toFixed(6)),
    balanceMicroUsdc: key.balanceMicroUsdc,
    balanceUsd: Number((key.balanceMicroUsdc / 1e6).toFixed(6)),
    usage: {
      header: `X-API-Key: <your_${KEY_PREFIX_TOKEN}key> (or Authorization: Bearer <your_${KEY_PREFIX_TOKEN}key>)`,
      balanceEndpoint: "GET /v1/keys/balance",
    },
  };
}

export async function lookupApiKeyBalance(apiKey: string, store: ProofStore): Promise<ApiKeyRecord | null> {
  return store.getApiKey(await sha256Hex(apiKey));
}
