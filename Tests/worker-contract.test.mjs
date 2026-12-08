import { readFileSync } from "node:fs";
import test from "node:test";
import assert from "node:assert/strict";

const source = readFileSync(new URL("../worker.txt", import.meta.url), "utf8");

test("Worker keeps required production bindings and cryptographic primitives", () => {
  for (const token of [
    "PATCH_MANIFEST_PRIVATE_KEY",
    "GITHUB_TOKEN",
    "crypto.subtle.digest",
    "AES-GCM",
    "license_challenges",
    "consumed_at"
  ]) {
    assert.ok(source.includes(token), `missing required Worker contract: ${token}`);
  }
});

test("Admin authentication retains durable failed-attempt throttling", () => {
  assert.match(source, /admin_auth_attempts/);
  assert.match(source, /timestamp\s*-\s*900/);
  assert.match(source, /recent\?\.n\s*\|\|\s*0/);
});

test("Patch and Replacement APIs remain present", () => {
  for (const route of [
    "/v2/patches",
    "/v2/patch/authorize-download",
    "/v2/patch/authorize-apply",
    "/v2/replacement-files",
    "/v2/replacement/authorize-download",
    "/v2/replacement/authorize-apply"
  ]) {
    assert.ok(source.includes(route), `missing API route: ${route}`);
  }
});

test("Worker retains bounded upload limits and server mode controls", () => {
  assert.match(source, /MAX_PATCH_BYTES\s*=\s*95\s*\*\s*1024\s*\*\s*1024/);
  assert.match(source, /maintenance/);
  assert.match(source, /locked/);
});
