export const CDP_FACILITATOR_URL = "https://api.cdp.coinbase.com/platform/v2/x402";

export interface CdpJwtOptions {
  apiKeyId: string;
  apiKeySecret: string;
  requestMethod: "GET" | "POST";
  requestHost: string;
  requestPath: string;
  expiresIn?: number;
}

export interface CdpAuthHeadersOptions {
  apiKeyId: string;
  apiKeySecret: string;
  url: string;
  method: "GET" | "POST";
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function bytesToBase64Url(bytes: Uint8Array): string {
  return bytesToBase64(bytes).replace(/=+$/g, "").replace(/\+/g, "-").replace(/\//g, "_");
}

function strToBase64Url(str: string): string {
  return bytesToBase64Url(new TextEncoder().encode(str));
}

function base64ToBytes(b64: string): Uint8Array {
  const clean = b64.trim();
  const binary = atob(clean);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function randomHexNonce(byteLength = 16): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  let hex = "";
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

export async function generateCdpJwt(opts: CdpJwtOptions): Promise<string> {
  if (!opts.apiKeyId) {
    throw new Error("CDP apiKeyId is required");
  }
  if (!opts.apiKeySecret) {
    throw new Error("CDP apiKeySecret is required");
  }

  const raw = base64ToBytes(opts.apiKeySecret);
  if (raw.length !== 64) {
    throw new Error(`Invalid Ed25519 CDP apiKeySecret length: expected 64 bytes, got ${raw.length}`);
  }

  const seed = raw.subarray(0, 32);
  const publicKey = raw.subarray(32, 64);

  const key = await crypto.subtle.importKey(
    "jwk",
    {
      kty: "OKP",
      crv: "Ed25519",
      d: bytesToBase64Url(seed),
      x: bytesToBase64Url(publicKey),
    },
    { name: "Ed25519" },
    false,
    ["sign"]
  );

  const now = Math.floor(Date.now() / 1000);
  const expiresIn = opts.expiresIn ?? 120;

  const header = {
    alg: "EdDSA",
    kid: opts.apiKeyId,
    typ: "JWT",
    nonce: randomHexNonce(16),
  };
  const payload = {
    sub: opts.apiKeyId,
    iss: "cdp",
    iat: now,
    nbf: now,
    exp: now + expiresIn,
    uris: [`${opts.requestMethod} ${opts.requestHost}${opts.requestPath}`],
  };

  const signingInput = `${strToBase64Url(JSON.stringify(header))}.${strToBase64Url(JSON.stringify(payload))}`;
  const sigBuffer = await crypto.subtle.sign(
    { name: "Ed25519" },
    key,
    new TextEncoder().encode(signingInput)
  );
  return `${signingInput}.${bytesToBase64Url(new Uint8Array(sigBuffer))}`;
}

export async function buildCdpAuthHeaders(
  opts: CdpAuthHeadersOptions
): Promise<Record<string, string>> {
  const parsed = new URL(opts.url);
  const jwt = await generateCdpJwt({
    apiKeyId: opts.apiKeyId,
    apiKeySecret: opts.apiKeySecret,
    requestMethod: opts.method,
    requestHost: parsed.host,
    requestPath: parsed.pathname,
  });
  return {
    "Content-Type": "application/json",
    Authorization: `Bearer ${jwt}`,
  };
}

export function isFallbackableCdpStatus(status: number): boolean {
  return status === 401 || status === 403 || status === 429 || status >= 500;
}
