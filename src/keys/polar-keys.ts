import type { D1DatabaseLike } from "../types.js";
import { sha256Hex } from "./usdc-keys.js";

export const POLAR_ORG_ID = "7b94deb2-f8f5-4248-a1f7-4692422053f1";
export const POLAR_CHECKOUT_URL =
  "https://buy.polar.sh/polar_cl_FJa66QZyMpP1QpVxGxYcrYiz4Qd4GBmGywNSV1uySi6";
export const POLAR_VALIDATE_URL =
  "https://api.polar.sh/v1/customer-portal/license-keys/validate";

export const POLAR_BENEFIT_CREDITS: Record<string, number> = {
  "264ca6aa-96c5-4e1b-8a08-b2554665327d": 5_000_000, // $5 Starter
  "a9f6e073-4646-45cd-a264-b42a70c6fadd": 10_000_000, // $10 Builder
  "e37a7037-d592-46d7-84c3-110ea7c2eb12": 20_000_000, // $20 Pro
};

export interface PolarApiKeyRecord {
  keyHash: string;
  keyPrefix: string;
  balanceMicroUsdc: number;
  totalDepositedMicroUsdc: number;
  totalSpentMicroUsdc: number;
  callsCount: number;
  createdAt: string;
  lastUsedAt: string | null;
}

export interface PolarClaimRecord {
  txHash: string;
  keyHash: string;
  payerAddress: string;
  amountMicroUsdc: number;
  claimedAt: string;
}

export interface PolarBillingStore {
  getApiKey(keyHash: string): Promise<PolarApiKeyRecord | null>;
  creditApiKeyFromClaim(
    claim: PolarClaimRecord,
    keyPrefix: string
  ): Promise<{ credited: boolean; key: PolarApiKeyRecord | null }>;
  debitApiKey(
    keyHash: string,
    amountMicroUsdc: number
  ): Promise<{ ok: boolean; balanceMicroUsdc: number }>;
}

export function isPolarApiKey(key: string): boolean {
  return /^DF_LIVE_/i.test(key.trim());
}

export function buildPolarCardCheckoutInfo() {
  return {
    provider: "Polar.sh (Visa / Mastercard / Apple Pay)",
    checkoutUrl: POLAR_CHECKOUT_URL,
    packsUsd: [5, 10, 20],
    sharedAcrossAllServices: true,
    header: "X-API-Key: DF_LIVE_-...",
    description:
      "Pay by card ($5/$10/$20) and receive an instant DF_LIVE_ API key valid across all 8 DigitalFuture API & Remote MCP services.",
  };
}

export class D1PolarBillingStore implements PolarBillingStore {
  constructor(private readonly db: D1DatabaseLike) {}

  async getApiKey(keyHash: string): Promise<PolarApiKeyRecord | null> {
    const row = await this.db
      .prepare(
        "SELECT key_hash, key_prefix, balance_micro_usdc, total_deposited_micro_usdc, total_spent_micro_usdc, calls_count, created_at, last_used_at FROM api_keys WHERE key_hash = ?"
      )
      .bind(keyHash)
      .first<Record<string, unknown>>();
    if (!row) return null;
    return {
      keyHash: String(row.key_hash),
      keyPrefix: String(row.key_prefix),
      balanceMicroUsdc: Number(row.balance_micro_usdc ?? 0),
      totalDepositedMicroUsdc: Number(row.total_deposited_micro_usdc ?? 0),
      totalSpentMicroUsdc: Number(row.total_spent_micro_usdc ?? 0),
      callsCount: Number(row.calls_count ?? 0),
      createdAt: String(row.created_at),
      lastUsedAt: row.last_used_at ? String(row.last_used_at) : null,
    };
  }

  async creditApiKeyFromClaim(
    claim: PolarClaimRecord,
    keyPrefix: string
  ): Promise<{ credited: boolean; key: PolarApiKeyRecord | null }> {
    const normalizedTx = claim.txHash.toLowerCase();
    const ins = await this.db
      .prepare(
        `INSERT OR IGNORE INTO usdc_claims (tx_hash, key_hash, payer_address, amount_micro_usdc, claimed_at)
         VALUES (?, ?, ?, ?, ?)`
      )
      .bind(normalizedTx, claim.keyHash, claim.payerAddress, claim.amountMicroUsdc, claim.claimedAt)
      .run();
    if (!ins.success || (ins.meta && Number(ins.meta.changes ?? 0) === 0)) {
      return { credited: false, key: await this.getApiKey(claim.keyHash) };
    }
    await this.db
      .prepare(
        `INSERT INTO api_keys (key_hash, key_prefix, balance_micro_usdc, total_deposited_micro_usdc, total_spent_micro_usdc, calls_count, created_at, last_used_at)
         VALUES (?, ?, ?, ?, 0, 0, ?, NULL)
         ON CONFLICT(key_hash) DO UPDATE SET
           balance_micro_usdc = api_keys.balance_micro_usdc + excluded.balance_micro_usdc,
           total_deposited_micro_usdc = api_keys.total_deposited_micro_usdc + excluded.total_deposited_micro_usdc`
      )
      .bind(claim.keyHash, keyPrefix, claim.amountMicroUsdc, claim.amountMicroUsdc, claim.claimedAt)
      .run();
    return { credited: true, key: await this.getApiKey(claim.keyHash) };
  }

  async debitApiKey(
    keyHash: string,
    amountMicroUsdc: number
  ): Promise<{ ok: boolean; balanceMicroUsdc: number }> {
    const now = new Date().toISOString();
    const res = await this.db
      .prepare(
        `UPDATE api_keys
         SET balance_micro_usdc = balance_micro_usdc - ?,
             total_spent_micro_usdc = total_spent_micro_usdc + ?,
             calls_count = calls_count + 1,
             last_used_at = ?
         WHERE key_hash = ? AND balance_micro_usdc >= ?`
      )
      .bind(amountMicroUsdc, amountMicroUsdc, now, keyHash, amountMicroUsdc)
      .run();
    const current = await this.getApiKey(keyHash);
    const ok = Boolean(res.success && (!res.meta || Number(res.meta.changes ?? 0) > 0));
    return { ok, balanceMicroUsdc: current?.balanceMicroUsdc ?? 0 };
  }
}

export interface PolarResolveResult {
  ok: boolean;
  reason?: string;
  keyHash?: string;
  record?: PolarApiKeyRecord;
  provisioned?: boolean;
}

export async function resolvePolarApiKey(
  apiKey: string,
  billingStore: PolarBillingStore,
  fetchFn: typeof fetch = fetch
): Promise<PolarResolveResult> {
  const normalizedKey = apiKey.trim();
  const keyHash = await sha256Hex(normalizedKey);

  const existing = await billingStore.getApiKey(keyHash);
  if (existing) {
    return { ok: true, keyHash, record: existing, provisioned: false };
  }

  let res: Response;
  try {
    res = await fetchFn(POLAR_VALIDATE_URL, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ key: normalizedKey, organization_id: POLAR_ORG_ID }),
    });
  } catch {
    return { ok: false, reason: "polar_validate_error" };
  }

  if (!res.ok) {
    return { ok: false, reason: res.status === 404 ? "api_key_invalid" : "polar_validate_error" };
  }

  let data: Record<string, unknown>;
  try {
    data = (await res.json()) as Record<string, unknown>;
  } catch {
    return { ok: false, reason: "polar_validate_error" };
  }

  if (String(data.status || "") !== "granted") {
    return { ok: false, reason: "api_key_revoked" };
  }
  if (data.expires_at) {
    const expMs = Date.parse(String(data.expires_at));
    if (Number.isFinite(expMs) && expMs <= Date.now()) {
      return { ok: false, reason: "api_key_expired" };
    }
  }

  const credits = POLAR_BENEFIT_CREDITS[String(data.benefit_id || "")];
  if (!credits) {
    return { ok: false, reason: "api_key_invalid_tier" };
  }

  const claimTx = `polar:${String(data.id || keyHash)}`.toLowerCase();
  const payer = `polar:${String(data.customer_id || "customer")}`;
  const keyPrefix = String(data.display_key || `${normalizedKey.slice(0, 14)}...`);

  await billingStore.creditApiKeyFromClaim(
    {
      txHash: claimTx,
      keyHash,
      payerAddress: payer,
      amountMicroUsdc: credits,
      claimedAt: new Date().toISOString(),
    },
    keyPrefix
  );

  const record = await billingStore.getApiKey(keyHash);
  if (!record) {
    return { ok: false, reason: "api_key_provision_failed" };
  }
  return { ok: true, keyHash, record, provisioned: true };
}
