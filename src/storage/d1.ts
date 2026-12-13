import type { D1DatabaseLike, StoredReceiptRecord } from "../types.js";

export interface ProofStore {
  saveReceipt(record: StoredReceiptRecord): Promise<void>;
  getReceipt(receiptId: string): Promise<StoredReceiptRecord | null>;
  getLatestReceiptForSubject(subjectKey: string): Promise<StoredReceiptRecord | null>;
  countReceipts(): Promise<number>;
  recordMetric(
    route: string,
    kind: "paid" | "free" | "challenge_402" | "error",
    revenueMicroUsdc?: number
  ): Promise<void>;
  getMetricsSummary(): Promise<Array<Record<string, unknown>>>;
}

export class MemoryProofStore implements ProofStore {
  private receipts = new Map<string, StoredReceiptRecord>();
  private metrics = new Map<
    string,
    {
      day: string;
      route: string;
      paid_calls: number;
      free_calls: number;
      challenges_402: number;
      errors: number;
      revenue_micro_usdc: number;
    }
  >();

  async saveReceipt(record: StoredReceiptRecord): Promise<void> {
    this.receipts.set(record.receiptId, record);
  }

  async getReceipt(receiptId: string): Promise<StoredReceiptRecord | null> {
    return this.receipts.get(receiptId) ?? null;
  }

  async getLatestReceiptForSubject(subjectKey: string): Promise<StoredReceiptRecord | null> {
    const matches = Array.from(this.receipts.values())
      .filter((r) => r.subjectKey === subjectKey && r.kind === "url_attestation")
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt));
    return matches[0] ?? null;
  }

  async countReceipts(): Promise<number> {
    return this.receipts.size;
  }

  async recordMetric(
    route: string,
    kind: "paid" | "free" | "challenge_402" | "error",
    revenueMicroUsdc = 0
  ): Promise<void> {
    const day = new Date().toISOString().slice(0, 10);
    const key = `${day}|${route}`;
    const existing = this.metrics.get(key) ?? {
      day,
      route,
      paid_calls: 0,
      free_calls: 0,
      challenges_402: 0,
      errors: 0,
      revenue_micro_usdc: 0,
    };
    if (kind === "paid") existing.paid_calls += 1;
    if (kind === "free") existing.free_calls += 1;
    if (kind === "challenge_402") existing.challenges_402 += 1;
    if (kind === "error") existing.errors += 1;
    existing.revenue_micro_usdc += revenueMicroUsdc;
    this.metrics.set(key, existing);
  }

  async getMetricsSummary(): Promise<Array<Record<string, unknown>>> {
    return Array.from(this.metrics.values());
  }
}

export class D1ProofStore implements ProofStore {
  constructor(private readonly db: D1DatabaseLike) {}

  private rowToRecord(row: Record<string, unknown>): StoredReceiptRecord {
    return {
      receiptId: String(row.receipt_id),
      kind: String(row.kind),
      subjectKey: String(row.subject_key),
      targetUrl: row.target_url === null ? null : String(row.target_url),
      httpStatus: row.http_status === null ? null : Number(row.http_status),
      title: row.title === null ? null : String(row.title),
      contentSha256: String(row.content_sha256),
      excerpt: String(row.excerpt || ""),
      numbers: JSON.parse(String(row.numbers_json || "[]")),
      payload: JSON.parse(String(row.payload_json || "{}")),
      signatureB64: String(row.signature_b64),
      keyId: String(row.key_id),
      createdAt: String(row.created_at),
    };
  }

  async saveReceipt(r: StoredReceiptRecord): Promise<void> {
    await this.db
      .prepare(
        `INSERT INTO receipts (receipt_id, kind, subject_key, target_url, http_status, title, content_sha256, excerpt, numbers_json, payload_json, signature_b64, key_id, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .bind(
        r.receiptId,
        r.kind,
        r.subjectKey,
        r.targetUrl,
        r.httpStatus,
        r.title,
        r.contentSha256,
        r.excerpt,
        JSON.stringify(r.numbers),
        JSON.stringify(r.payload),
        r.signatureB64,
        r.keyId,
        r.createdAt
      )
      .run();
  }

  async getReceipt(receiptId: string): Promise<StoredReceiptRecord | null> {
    const row = await this.db
      .prepare("SELECT * FROM receipts WHERE receipt_id = ?")
      .bind(receiptId)
      .first<Record<string, unknown>>();
    return row ? this.rowToRecord(row) : null;
  }

  async getLatestReceiptForSubject(subjectKey: string): Promise<StoredReceiptRecord | null> {
    const row = await this.db
      .prepare(
        "SELECT * FROM receipts WHERE subject_key = ? AND kind = 'url_attestation' ORDER BY created_at DESC LIMIT 1"
      )
      .bind(subjectKey)
      .first<Record<string, unknown>>();
    return row ? this.rowToRecord(row) : null;
  }

  async countReceipts(): Promise<number> {
    const row = await this.db
      .prepare("SELECT COUNT(*) as cnt FROM receipts")
      .first<Record<string, unknown>>();
    return Number(row?.cnt ?? 0);
  }

  async recordMetric(
    route: string,
    kind: "paid" | "free" | "challenge_402" | "error",
    revenueMicroUsdc = 0
  ): Promise<void> {
    const day = new Date().toISOString().slice(0, 10);
    const paid = kind === "paid" ? 1 : 0;
    const free = kind === "free" ? 1 : 0;
    const c402 = kind === "challenge_402" ? 1 : 0;
    const err = kind === "error" ? 1 : 0;
    await this.db
      .prepare(
        `INSERT INTO request_metrics (day, route, paid_calls, free_calls, challenges_402, errors, revenue_micro_usdc)
         VALUES (?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(day, route) DO UPDATE SET
           paid_calls = request_metrics.paid_calls + excluded.paid_calls,
           free_calls = request_metrics.free_calls + excluded.free_calls,
           challenges_402 = request_metrics.challenges_402 + excluded.challenges_402,
           errors = request_metrics.errors + excluded.errors,
           revenue_micro_usdc = request_metrics.revenue_micro_usdc + excluded.revenue_micro_usdc`
      )
      .bind(day, route, paid, free, c402, err, revenueMicroUsdc)
      .run();
  }

  async getMetricsSummary(): Promise<Array<Record<string, unknown>>> {
    const res = await this.db
      .prepare(
        "SELECT day, route, paid_calls, free_calls, challenges_402, errors, revenue_micro_usdc FROM request_metrics ORDER BY day DESC, route ASC LIMIT 60"
      )
      .all<Record<string, unknown>>();
    return res.results;
  }
}

const fallbackStore = new MemoryProofStore();

export function getStore(db?: D1DatabaseLike): ProofStore {
  return db ? new D1ProofStore(db) : fallbackStore;
}
