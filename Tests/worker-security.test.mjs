import { readFileSync, writeFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { generateKeyPairSync, sign as nodeSign, webcrypto } from "node:crypto";
import test from "node:test";
import assert from "node:assert/strict";

globalThis.crypto = webcrypto;

const source = readFileSync(new URL("../worker.txt", import.meta.url), "utf8");
const temp = mkdtempSync(join(tmpdir(), "ipaproxy-worker-test-"));
const modulePath = join(temp, "worker-under-test.mjs");
writeFileSync(modulePath, source + "\nexport { consumeAndVerifyChallenge, body };\n");
const worker = await import(pathToFileURL(modulePath).href);

function makeKeys() {
  const pair = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const der = pair.publicKey.export({ format: "der", type: "spki" });
  const raw = der.subarray(der.length - 65);
  return {
    privateKey: pair.privateKey,
    publicKey: raw.toString("base64"),
    sign(message) {
      return nodeSign("sha256", Buffer.from(message), {
        key: pair.privateKey,
        dsaEncoding: "ieee-p1363"
      }).toString("base64");
    }
  };
}

async function sha256Hex(value) {
  const digest = await webcrypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return Buffer.from(digest).toString("hex");
}

function makeDB({ action = "patch_apply", deviceId = "device-123456789", expiresAt = Math.floor(Date.now() / 1000) + 120 } = {}) {
  const rows = new Map();
  const row = {
    id: "challenge-row-1",
    challenge_hash: null,
    device_id: deviceId,
    action,
    expires_at: expiresAt,
    consumed_at: null
  };
  rows.set("challenge", row);
  let updateAttempts = 0;
  return {
    rows,
    get updateAttempts() { return updateAttempts; },
    prepare(sql) {
      return {
        bind(...args) {
          return {
            async first() {
              if (sql.includes("official_ipa_builds")) {
                return { id: "official-ipa-1", mode: "normal" };
              }
              if (sql.includes("FROM license_challenges")) {
                const [hash, requestedDevice, requestedAction] = args;
                const current = rows.get("challenge");
                if (current && current.challenge_hash === hash &&
                    current.device_id === requestedDevice && current.action === requestedAction) {
                  return { ...current };
                }
                return null;
              }
              throw new Error("Unexpected D1 first query: " + sql);
            },
            async run() {
              if (sql.includes("UPDATE license_challenges")) {
                updateAttempts += 1;
                const [consumedAt, id, timestamp] = args;
                const current = rows.get("challenge");
                if (current && current.id === id && current.consumed_at == null &&
                    current.expires_at >= timestamp) {
                  current.consumed_at = consumedAt;
                  return { meta: { changes: 1 } };
                }
                return { meta: { changes: 0 } };
              }
              throw new Error("Unexpected D1 run query: " + sql);
            }
          };
        }
      };
    }
  };
}

async function signedBody(keys, challenge, overrides = {}) {
  const body = {
    challenge,
    deviceId: "device-123456789",
    licenseKey: "TEST-LICENSE-KEY-0001",
    buildHash: "a".repeat(64),
    patchId: "patch-allowed",
    ...overrides
  };
  const message = body.challenge + "\npatch_apply\n" + body.deviceId + "\n" +
    body.licenseKey + "\n" + body.buildHash + "\n" + body.patchId;
  body.signature = keys.sign(message);
  return body;
}

async function prepareEnv(challenge, options = {}) {
  const db = makeDB(options);
  db.rows.get("challenge").challenge_hash = await sha256Hex(challenge);
  return { env: { DB: db }, db };
}

test("valid P-256 authorization succeeds exactly once; replay is rejected", async () => {
  const keys = makeKeys();
  const challenge = "fresh-one-time-challenge";
  const { env, db } = await prepareEnv(challenge);
  const body = await signedBody(keys, challenge);
  assert.equal(await worker.consumeAndVerifyChallenge(env, body, "patch_apply", keys.publicKey), null);
  assert.notEqual(db.rows.get("challenge").consumed_at, null);
  assert.equal(await worker.consumeAndVerifyChallenge(env, body, "patch_apply", keys.publicKey), "challenge_already_used");
  assert.equal(db.updateAttempts, 1);
});

test("forged signature is rejected without consuming the legitimate challenge", async () => {
  const trusted = makeKeys();
  const attacker = makeKeys();
  const challenge = "forgery-challenge";
  const { env, db } = await prepareEnv(challenge);
  const body = await signedBody(attacker, challenge);
  assert.equal(await worker.consumeAndVerifyChallenge(env, body, "patch_apply", trusted.publicKey), "signature_invalid");
  assert.equal(db.rows.get("challenge").consumed_at, null);
});

test("signature cannot be reused for a different Patch ID", async () => {
  const keys = makeKeys();
  const challenge = "patch-binding-challenge";
  const { env, db } = await prepareEnv(challenge);
  const signed = await signedBody(keys, challenge, { patchId: "patch-original" });
  signed.patchId = "patch-tampered";
  assert.equal(await worker.consumeAndVerifyChallenge(env, signed, "patch_apply", keys.publicKey), "signature_invalid");
  assert.equal(db.rows.get("challenge").consumed_at, null);
});

test("expired, wrong-device and wrong-action challenges fail closed", async () => {
  const keys = makeKeys();
  const expiredChallenge = "expired-challenge";
  const expired = await prepareEnv(expiredChallenge, { expiresAt: Math.floor(Date.now() / 1000) - 1 });
  const expiredBody = await signedBody(keys, expiredChallenge);
  assert.equal(await worker.consumeAndVerifyChallenge(expired.env, expiredBody, "patch_apply", keys.publicKey), "challenge_expired");

  const challenge = "bound-challenge";
  const { env } = await prepareEnv(challenge);
  const body = await signedBody(keys, challenge);
  body.deviceId = "different-device-987654";
  assert.equal(await worker.consumeAndVerifyChallenge(env, body, "patch_apply", keys.publicKey), "challenge_not_found_or_wrong_device_action");
  body.deviceId = "device-123456789";
  assert.equal(await worker.consumeAndVerifyChallenge(env, body, "replacement_apply", keys.publicKey), "challenge_not_found_or_wrong_device_action");
});

test("concurrent replay has one winner because challenge consumption is conditional", async () => {
  const keys = makeKeys();
  const challenge = "concurrent-challenge";
  const { env, db } = await prepareEnv(challenge);
  const body = await signedBody(keys, challenge);
  const results = await Promise.all([
    worker.consumeAndVerifyChallenge(env, body, "patch_apply", keys.publicKey),
    worker.consumeAndVerifyChallenge(env, body, "patch_apply", keys.publicKey)
  ]);
  assert.equal(results.filter(value => value === null).length, 1);
  assert.equal(results.filter(value => value === "challenge_consumption_failed").length, 1);
  assert.equal(db.updateAttempts, 2);
});

test("JSON API bodies are streamed with a hard one-MiB ceiling", async () => {
  const small = new Request("https://worker.example/v2/challenge", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ action: "verify" })
  });
  assert.deepEqual(await worker.body(small), { action: "verify" });

  const oversized = new Request("https://worker.example/v2/challenge", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ payload: "x".repeat(1024 * 1024 + 32) })
  });
  assert.equal(await worker.body(oversized), null);
});

test("Worker source retains rate limits, strict CORS, upload bounds and legacy shutdown", () => {
  assert.match(source, /challenge_ip_rate_limits/);
  assert.match(source, /rate_limited/);
  assert.match(source, /Access-Control-Allow-Origin/);
  assert.match(source, /MAX_JSON_BODY_BYTES\\s*=\\s*1024\\s*\\*\\s*1024/);
  assert.match(source, /MAX_PATCH_BYTES\\s*=\\s*95\\s*\\*\\s*1024\\s*\\*\\s*1024/);
  assert.match(source, /legacy_api_disabled/);
});

test.after(() => rmSync(temp, { recursive: true, force: true }));
