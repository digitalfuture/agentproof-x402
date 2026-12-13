import type { Env } from "../types.js";

export interface NotaryKeyMaterial {
  keyId: string;
  privateKey: CryptoKey;
  publicKey: CryptoKey;
  publicJwk: Record<string, unknown>;
}

let cachedKey: { source: string; material: NotaryKeyMaterial } | null = null;

export function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map(canonicalJson).join(",") + "]";
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return (
    "{" +
    keys
      .filter((k) => obj[k] !== undefined)
      .map((k) => JSON.stringify(k) + ":" + canonicalJson(obj[k]))
      .join(",") +
    "}"
  );
}

export async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const b of bytes) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function base64UrlToBytes(b64url: string): Uint8Array<ArrayBuffer> {
  const padded = b64url.replace(/-/g, "+").replace(/_/g, "/") + "===".slice((b64url.length + 3) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(new ArrayBuffer(binary.length));
  for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
  return out;
}

export async function getNotaryKeys(env: Env): Promise<NotaryKeyMaterial> {
  const rawJwk = env.NOTARY_PRIVATE_JWK?.trim() || "ephemeral";
  if (cachedKey && cachedKey.source === rawJwk) {
    return cachedKey.material;
  }

  let privateKey: CryptoKey;
  let publicKey: CryptoKey;
  let publicJwk: Record<string, unknown>;
  const keyId = env.NOTARY_KEY_ID || "agentproof-ed25519-v1";

  if (env.NOTARY_PRIVATE_JWK?.trim()) {
    const privJwk = JSON.parse(env.NOTARY_PRIVATE_JWK) as JsonWebKey;
    privateKey = await crypto.subtle.importKey("jwk", privJwk, { name: "Ed25519" }, true, ["sign"]);
    const pubJwkClean: JsonWebKey = {
      kty: privJwk.kty,
      crv: privJwk.crv,
      x: privJwk.x,
      ext: true,
    };
    publicKey = await crypto.subtle.importKey("jwk", pubJwkClean, { name: "Ed25519" }, true, ["verify"]);
    publicJwk = { ...pubJwkClean, kid: keyId, alg: "EdDSA", use: "sig" };
  } else {
    const pair = (await crypto.subtle.generateKey(
      { name: "Ed25519" },
      true,
      ["sign", "verify"]
    )) as CryptoKeyPair;
    privateKey = pair.privateKey;
    publicKey = pair.publicKey;
    const exported = (await crypto.subtle.exportKey("jwk", publicKey)) as JsonWebKey;
    publicJwk = { kty: exported.kty, crv: exported.crv, x: exported.x, kid: keyId, alg: "EdDSA", use: "sig" };
  }

  const material: NotaryKeyMaterial = { keyId, privateKey, publicKey, publicJwk };
  cachedKey = { source: rawJwk, material };
  return material;
}

export async function signCanonicalPayload(
  payload: Record<string, unknown>,
  env: Env
): Promise<{ payloadSha256: string; signature: string; keyId: string }> {
  const keys = await getNotaryKeys(env);
  const canonical = canonicalJson(payload);
  const payloadSha256 = await sha256Hex(canonical);
  const sigBuf = await crypto.subtle.sign("Ed25519", keys.privateKey, new TextEncoder().encode(canonical));
  return {
    payloadSha256,
    signature: bytesToBase64Url(new Uint8Array(sigBuf)),
    keyId: keys.keyId,
  };
}

export async function verifyCanonicalPayload(
  payload: Record<string, unknown>,
  signatureB64Url: string,
  env: Env
): Promise<{ valid: boolean; payloadSha256: string; keyId: string }> {
  const keys = await getNotaryKeys(env);
  const canonical = canonicalJson(payload);
  const payloadSha256 = await sha256Hex(canonical);
  let valid = false;
  try {
    const sigBytes = base64UrlToBytes(signatureB64Url);
    valid = await crypto.subtle.verify(
      "Ed25519",
      keys.publicKey,
      sigBytes,
      new TextEncoder().encode(canonical)
    );
  } catch {
    valid = false;
  }
  return { valid, payloadSha256, keyId: keys.keyId };
}
