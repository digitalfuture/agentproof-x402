import type { Env, SignedReceipt } from "../types.js";
import type { ProofStore } from "../storage/d1.js";
import { canonicalJson, sha256Hex, signCanonicalPayload } from "../crypto/notary.js";

function validateExternalUrl(rawUrl: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error("Invalid URL syntax");
  }
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error(`Unsupported protocol: ${parsed.protocol}`);
  }
  const host = parsed.hostname.toLowerCase();
  if (
    host === "localhost" ||
    host === "0.0.0.0" ||
    host === "::1" ||
    host === "[::1]" ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host.endsWith(".localhost")
  ) {
    throw new Error("Blocked local/internal hostname (SSRF protection)");
  }
  const ipv4 = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4) {
    const [, a, b] = ipv4.map(Number);
    if (
      a === 10 ||
      a === 127 ||
      a === 0 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127)
    ) {
      throw new Error("Blocked private/link-local IP (SSRF protection)");
    }
  }
  return parsed;
}

function makeReceiptId(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(10));
  return "ap_" + Array.from(bytes).map((b) => b.toString(16).padStart(2, "0")).join("");
}

function extractCleanText(raw: string, contentType: string): { title: string | null; text: string } {
  if (contentType.includes("application/json")) {
    try {
      const parsed = JSON.parse(raw);
      return { title: null, text: canonicalJson(parsed) };
    } catch {
      return { title: null, text: raw.trim() };
    }
  }
  const titleMatch = raw.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const title = titleMatch ? titleMatch[1].replace(/\s+/g, " ").trim() : null;
  const text = raw
    .replace(/<(script|style|noscript|svg|template)\b[^>]*>[\s\S]*?<\/\1>/gi, " ")
    .replace(/<!--[\s\S]*?-->/g, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  return { title, text };
}

function extractKeyNumbers(text: string): string[] {
  const matches = text.match(/(?:[$€£¥]\s?\d[\d,]*(?:\.\d+)?|\b\d[\d,]*(?:\.\d+)?\s?(?:%|USD|USDC|EUR|GBP|mo|yr|year|month)\b)/gi);
  if (!matches) return [];
  return Array.from(new Set(matches.map((m) => m.replace(/\s+/g, " ").trim()))).slice(0, 40);
}

async function fetchSnapshot(url: URL, fetchFn: typeof fetch) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 6000);
  try {
    const res = await fetchFn(url.toString(), {
      method: "GET",
      signal: controller.signal,
      headers: {
        "User-Agent": "AgentProof-Notary/0.1 (+ed25519-attestation)",
        Accept: "application/json, text/html, text/plain",
      },
    });
    const contentType = res.headers.get("content-type") || "text/plain";
    const raw = (await res.text()).slice(0, 512_000);
    const { title, text } = extractCleanText(raw, contentType);
    const contentSha256 = await sha256Hex(text);
    const rawSha256 = await sha256Hex(raw);
    const numbers = extractKeyNumbers(text);
    return {
      finalUrl: res.url || url.toString(),
      httpStatus: res.status,
      contentType,
      title,
      text,
      excerpt: text.slice(0, 1200),
      contentSha256,
      rawSha256,
      numbers,
      byteLength: raw.length,
    };
  } finally {
    clearTimeout(timer);
  }
}

export async function attestUrl(
  input: { url: string; note?: string },
  origin: string,
  env: Env,
  store: ProofStore,
  fetchFn: typeof fetch = fetch
): Promise<SignedReceipt> {
  const parsed = validateExternalUrl(input.url);
  const snap = await fetchSnapshot(parsed, fetchFn);
  const receiptId = makeReceiptId();
  const createdAt = new Date().toISOString();

  const payload: Record<string, unknown> = {
    receiptId,
    kind: "url_attestation",
    attestedAt: createdAt,
    targetUrl: parsed.toString(),
    finalUrl: snap.finalUrl,
    httpStatus: snap.httpStatus,
    contentType: snap.contentType,
    title: snap.title,
    contentSha256: snap.contentSha256,
    rawSha256: snap.rawSha256,
    byteLength: snap.byteLength,
    keyNumbers: snap.numbers,
    excerpt: snap.excerpt,
    note: input.note?.slice(0, 240) ?? null,
  };

  const signed = await signCanonicalPayload(payload, env);
  await store.saveReceipt({
    receiptId,
    kind: "url_attestation",
    subjectKey: `${parsed.origin}${parsed.pathname}`,
    targetUrl: parsed.toString(),
    httpStatus: snap.httpStatus,
    title: snap.title,
    contentSha256: snap.contentSha256,
    excerpt: snap.excerpt,
    numbers: snap.numbers,
    payload,
    signatureB64: signed.signature,
    keyId: signed.keyId,
    createdAt,
  });

  return {
    receiptId,
    kind: "url_attestation",
    keyId: signed.keyId,
    algorithm: "Ed25519",
    createdAt,
    payload,
    payloadSha256: signed.payloadSha256,
    signature: signed.signature,
    verifyUrl: `${origin}/v1/receipt/${receiptId}`,
    jwksUrl: `${origin}/.well-known/jwks.json`,
  };
}

export async function attestJson(
  input: { data: unknown; subject?: string; note?: string },
  origin: string,
  env: Env,
  store: ProofStore
): Promise<SignedReceipt> {
  const canonicalData = canonicalJson(input.data);
  if (canonicalData.length > 128_000) {
    throw new Error("Payload exceeds 128KB maximum size");
  }
  const dataSha256 = await sha256Hex(canonicalData);
  const receiptId = makeReceiptId();
  const createdAt = new Date().toISOString();
  const subjectKey = (input.subject || `json:${dataSha256.slice(0, 16)}`).slice(0, 120);

  const payload: Record<string, unknown> = {
    receiptId,
    kind: "json_attestation",
    attestedAt: createdAt,
    subject: subjectKey,
    dataSha256,
    byteLength: canonicalData.length,
    note: input.note?.slice(0, 240) ?? null,
  };

  const signed = await signCanonicalPayload(payload, env);
  await store.saveReceipt({
    receiptId,
    kind: "json_attestation",
    subjectKey,
    targetUrl: null,
    httpStatus: null,
    title: subjectKey,
    contentSha256: dataSha256,
    excerpt: canonicalData.slice(0, 600),
    numbers: [],
    payload,
    signatureB64: signed.signature,
    keyId: signed.keyId,
    createdAt,
  });

  return {
    receiptId,
    kind: "json_attestation",
    keyId: signed.keyId,
    algorithm: "Ed25519",
    createdAt,
    payload,
    payloadSha256: signed.payloadSha256,
    signature: signed.signature,
    verifyUrl: `${origin}/v1/receipt/${receiptId}`,
    jwksUrl: `${origin}/.well-known/jwks.json`,
  };
}

export async function diffUrlAgainstBaseline(
  input: { url: string; previousReceiptId?: string },
  origin: string,
  env: Env,
  store: ProofStore,
  fetchFn: typeof fetch = fetch
): Promise<SignedReceipt> {
  const parsed = validateExternalUrl(input.url);
  const subjectKey = `${parsed.origin}${parsed.pathname}`;

  const previous = input.previousReceiptId
    ? await store.getReceipt(input.previousReceiptId)
    : await store.getLatestReceiptForSubject(subjectKey);

  const current = await fetchSnapshot(parsed, fetchFn);
  const receiptId = makeReceiptId();
  const createdAt = new Date().toISOString();

  const changed = previous ? previous.contentSha256 !== current.contentSha256 : null;
  const prevNums = new Set(previous?.numbers ?? []);
  const currNums = new Set(current.numbers);
  const numbersAdded = current.numbers.filter((n) => !prevNums.has(n));
  const numbersRemoved = (previous?.numbers ?? []).filter((n) => !currNums.has(n));

  const payload: Record<string, unknown> = {
    receiptId,
    kind: "url_diff",
    checkedAt: createdAt,
    targetUrl: parsed.toString(),
    baselineFound: Boolean(previous),
    baselineReceiptId: previous?.receiptId ?? null,
    baselineAt: previous?.createdAt ?? null,
    changed,
    statusChanged: previous ? previous.httpStatus !== current.httpStatus : null,
    previousStatus: previous?.httpStatus ?? null,
    currentStatus: current.httpStatus,
    previousSha256: previous?.contentSha256 ?? null,
    currentSha256: current.contentSha256,
    titleChanged: previous ? previous.title !== current.title : null,
    numbersAdded,
    numbersRemoved,
  };

  const signed = await signCanonicalPayload(payload, env);

  // Also persist new url_attestation baseline if none existed or content changed
  await store.saveReceipt({
    receiptId,
    kind: "url_attestation",
    subjectKey,
    targetUrl: parsed.toString(),
    httpStatus: current.httpStatus,
    title: current.title,
    contentSha256: current.contentSha256,
    excerpt: current.excerpt,
    numbers: current.numbers,
    payload,
    signatureB64: signed.signature,
    keyId: signed.keyId,
    createdAt,
  });

  return {
    receiptId,
    kind: "url_diff",
    keyId: signed.keyId,
    algorithm: "Ed25519",
    createdAt,
    payload,
    payloadSha256: signed.payloadSha256,
    signature: signed.signature,
    verifyUrl: `${origin}/v1/receipt/${receiptId}`,
    jwksUrl: `${origin}/.well-known/jwks.json`,
  };
}
