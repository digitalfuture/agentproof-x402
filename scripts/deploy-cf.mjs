import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");

function loadEnvFile(filePath) {
  const env = {};
  if (!fs.existsSync(filePath)) return env;
  for (const line of fs.readFileSync(filePath, "utf8").split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const eq = trimmed.indexOf("=");
    if (eq === -1) continue;
    env[trimmed.slice(0, eq).trim()] = trimmed.slice(eq + 1).trim();
  }
  return env;
}

const localEnvPath = path.join(rootDir, ".env.local");
const guardEnvPath = path.resolve(rootDir, "..", "agentguard", ".env.local");
const sharedEnv = loadEnvFile(guardEnvPath);
const fileEnv = { ...sharedEnv, ...loadEnvFile(localEnvPath) };

const token = process.env.CLOUDFLARE_API_TOKEN || fileEnv.CLOUDFLARE_API_TOKEN;
const accountId = process.env.CLOUDFLARE_ACCOUNT_ID || fileEnv.CLOUDFLARE_ACCOUNT_ID;
const scriptName = "agentproof";
const dbName = "agentproof-db";

if (!token || !accountId) {
  console.error("Missing CLOUDFLARE_API_TOKEN or CLOUDFLARE_ACCOUNT_ID");
  process.exit(1);
}

const API = `https://api.cloudflare.com/client/v4/accounts/${accountId}`;
const authHeaders = { Authorization: `Bearer ${token}` };

async function cfJson(urlPath, init = {}) {
  const res = await fetch(`${API}${urlPath}`, {
    ...init,
    headers: { ...authHeaders, ...(init.headers || {}) },
  });
  const text = await res.text();
  const data = JSON.parse(text);
  if (!res.ok || data.success === false) {
    throw new Error(`Cloudflare API error (${res.status}) ${urlPath}: ${JSON.stringify(data.errors || data)}`);
  }
  return data.result;
}

async function ensureNotaryKeyJwk() {
  if (fileEnv.NOTARY_PRIVATE_JWK) return fileEnv.NOTARY_PRIVATE_JWK;
  const pair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const jwk = await crypto.subtle.exportKey("jwk", pair.privateKey);
  const serialized = JSON.stringify(jwk);
  fs.appendFileSync(localEnvPath, `\nNOTARY_PRIVATE_JWK=${serialized}\n`, "utf8");
  console.log("Generated and saved persistent Ed25519 notary key to .env.local");
  return serialized;
}

async function ensureD1Database() {
  const list = await cfJson(`/d1/database?name=${encodeURIComponent(dbName)}`);
  let db = Array.isArray(list) ? list.find((d) => d.name === dbName) : null;
  if (!db) {
    console.log(`Creating D1 database '${dbName}'...`);
    db = await cfJson("/d1/database", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: dbName }),
    });
  } else {
    console.log(`Found existing D1 database '${dbName}' (${db.uuid})`);
  }
  return db.uuid;
}

async function applyMigrations(dbId) {
  const migDir = path.join(rootDir, "migrations");
  const files = fs.readdirSync(migDir).filter((f) => f.endsWith(".sql")).sort();
  let count = 0;
  for (const file of files) {
    const sql = fs
      .readFileSync(path.join(migDir, file), "utf8")
      .split(/\r?\n/)
      .filter((l) => !l.trim().startsWith("--"))
      .join("\n");
    for (const stmt of sql.split(/;\s*(?:\r?\n|$)/).map((s) => s.trim()).filter(Boolean)) {
      await cfJson(`/d1/database/${dbId}/query`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ sql: stmt }),
      });
      count += 1;
    }
  }
  console.log(`Applied ${count} D1 statements.`);
}

async function main() {
  const notaryJwk = await ensureNotaryKeyJwk();
  const dbId = await ensureD1Database();
  await applyMigrations(dbId);

  const sub = await cfJson("/workers/subdomain");
  const workerCode = fs.readFileSync(path.join(rootDir, "dist", "worker.js"), "utf8");

  const billingList = await cfJson("/d1/database?name=agentguard-db");
  const billingDb = Array.isArray(billingList) ? billingList.find((d) => d.name === "agentguard-db") : null;
  if (!billingDb || !billingDb.uuid) {
    throw new Error("Shared BILLING_DB 'agentguard-db' not found in Cloudflare account.");
  }
  const billingDbId = billingDb.uuid;
  const metadata = {
    main_module: "worker.js",
    compatibility_date: "2026-01-15",
    bindings: [
      ...((fileEnv.CDP_API_KEY_ID || fileEnv.COINBASE_API_KEY) && (fileEnv.CDP_API_KEY_SECRET || fileEnv.COINBASE_API_SECRET)
        ? [
            { type: "secret_text", name: "CDP_API_KEY_ID", text: fileEnv.CDP_API_KEY_ID || fileEnv.COINBASE_API_KEY },
            { type: "secret_text", name: "CDP_API_KEY_SECRET", text: fileEnv.CDP_API_KEY_SECRET || fileEnv.COINBASE_API_SECRET },
          ]
        : []),
      { type: "d1", name: "DB", id: dbId },
      { type: "d1", name: "BILLING_DB", id: billingDbId },
      { type: "plain_text", name: "APP_NAME", text: "AgentProof" },
      { type: "plain_text", name: "APP_VERSION", text: "0.2.2" },
      { type: "plain_text", name: "NOTARY_KEY_ID", text: "agentproof-ed25519-v1" },
      { type: "secret_text", name: "NOTARY_PRIVATE_JWK", text: notaryJwk },
      { type: "plain_text", name: "X402_NETWORK", text: fileEnv.X402_NETWORK || "eip155:8453" },
      { type: "plain_text", name: "X402_ASSET", text: fileEnv.X402_ASSET || "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" },
      { type: "plain_text", name: "X402_FACILITATOR_URL", text: fileEnv.X402_FACILITATOR_URL || "https://facilitator.payai.network" },
      { type: "plain_text", name: "PAY_TO_ADDRESS", text: fileEnv.PAY_TO_ADDRESS },
      { type: "plain_text", name: "X402_ENABLED", text: "true" },
    ],
  };

  const form = new FormData();
  form.append("metadata", new Blob([JSON.stringify(metadata)], { type: "application/json" }));
  form.append("worker.js", new Blob([workerCode], { type: "application/javascript+module" }), "worker.js");

  await cfJson(`/workers/scripts/${scriptName}`, { method: "PUT", body: form });
  await cfJson(`/workers/scripts/${scriptName}/subdomain`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ enabled: true }),
  });

  const publicUrl = `https://${scriptName}.${sub.subdomain}.workers.dev`;
  console.log(`DEPLOY_SUCCESS_URL=${publicUrl}`);
  console.log(`D1_DATABASE_ID=${dbId}`);

  // Wait 3s for edge propagation on first deploy
  await new Promise((r) => setTimeout(r, 3000));

  const health = await fetch(`${publicUrl}/health`);
  console.log(`LIVE_HEALTH_STATUS=${health.status}`, await health.text());

  const jwks = await fetch(`${publicUrl}/.well-known/jwks.json`);
  console.log(`LIVE_JWKS_STATUS=${jwks.status}`);

  const demo = await fetch(`${publicUrl}/demo/attest-json`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ subject: "live-smoke", data: { hello: "agent-economy" } }),
  });
  const demoJson = await demo.json();
  console.log(`LIVE_DEMO_ATTEST_STATUS=${demo.status} RECEIPT=${demoJson.receiptId}`);

  if (demoJson.receiptId) {
    const verify = await fetch(`${publicUrl}/v1/receipt/${demoJson.receiptId}`);
    const vJson = await verify.json();
    console.log(`LIVE_RECEIPT_VERIFY_STATUS=${verify.status} VALID=${vJson.signatureValid}`);
  }

  const paid402 = await fetch(`${publicUrl}/v1/attest/url`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url: "https://example.com" }),
  });
  const p402 = await paid402.json();
  console.log(`LIVE_402_STATUS=${paid402.status} PAY_TO=${p402.accepts?.[0]?.payTo} AMT=${p402.accepts?.[0]?.amount} ALT_KEY=${p402.alternativePayment?.header}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
