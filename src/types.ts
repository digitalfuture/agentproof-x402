export interface D1PreparedStatementLike {
  bind(...values: unknown[]): D1PreparedStatementLike;
  first<T = unknown>(): Promise<T | null>;
  all<T = unknown>(): Promise<{ results: T[] }>;
  run(): Promise<{ success: boolean; meta?: { changes?: number } }>;
}

export interface D1DatabaseLike {
  prepare(query: string): D1PreparedStatementLike;
}

export interface Env {
  DB?: D1DatabaseLike;
  BILLING_DB?: D1DatabaseLike;
  APP_NAME?: string;
  APP_VERSION?: string;
  NOTARY_PRIVATE_JWK?: string;
  NOTARY_KEY_ID?: string;
  X402_NETWORK?: string;
  X402_ASSET?: string;
  X402_FACILITATOR_URL?: string;
  X402_FACILITATOR_AUTH?: string;
  CDP_API_KEY_ID?: string;
  CDP_API_KEY_SECRET?: string;
  PAY_TO_ADDRESS?: string;
  SOLANA_PAY_TO_ADDRESS?: string;
  SOLANA_FEE_PAYER?: string;
  X402_ENABLED?: string;
  DEMO_BYPASS_TOKEN?: string;
  BASE_RPC_URL?: string;
}

export interface SignedReceipt {
  receiptId: string;
  kind: "url_attestation" | "json_attestation" | "url_diff";
  keyId: string;
  algorithm: "Ed25519";
  createdAt: string;
  payload: Record<string, unknown>;
  payloadSha256: string;
  signature: string; // base64url
  verifyUrl: string;
  jwksUrl: string;
}

export interface StoredReceiptRecord {
  receiptId: string;
  kind: string;
  subjectKey: string;
  targetUrl: string | null;
  httpStatus: number | null;
  title: string | null;
  contentSha256: string;
  excerpt: string;
  numbers: string[];
  payload: Record<string, unknown>;
  signatureB64: string;
  keyId: string;
  createdAt: string;
}
