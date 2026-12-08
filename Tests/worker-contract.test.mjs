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

function section(start, end) {
  const from = source.indexOf(start);
  assert.notEqual(from, -1, `missing source section: ${start}`);
  const to = end ? source.indexOf(end, from + start.length) : -1;
  assert.ok(!end || to > from, `missing end marker: ${end}`);
  return source.slice(from, to > from ? to : undefined);
}

test("Challenge signatures bind the action, device, license, build and resource ID", () => {
  const verify = section("async function consumeAndVerifyChallenge", "// ---------- Device register / verify ----------");
  assert.match(verify, /\$\{b\.challenge\}\\n\$\{action\}\\n\$\{b\.deviceId\}\\n\$\{b\.licenseKey\}\\n\$\{b\.buildHash\}/);
  assert.match(verify, /patchAction.*patchId/s);
  assert.match(verify, /replacementAction.*replacementFileId/s);
  assert.match(verify, /UPDATE license_challenges SET consumed_at=\? WHERE id=\? AND consumed_at IS NULL AND expires_at>=\?/);
  assert.match(verify, /consumed\.meta\?\.changes.*!== 1/);
});

test("Patch manifest is Ed25519-signed and contains only active IPA-assigned metadata", () => {
  const signer = section("async function signPayload", "async function signPatchManifest");
  assert.ok(signer.includes("crypto.subtle.importKey"));
  assert.ok(signer.includes("crypto.subtle.sign"));
  assert.ok(signer.includes("signedPayload"));
  assert.ok(signer.includes("signature"));
  assert.ok(section("async function signPatchManifest", "async function signLicenseResponse").includes("signPayload(env, payload)"));

  const listing = section("async function listPatches", "async function authorizeDownload");
  assert.match(listing, /WHERE active=1 AND target=\? AND channel=\?/);
  assert.match(listing, /official_ipa_id IS NULL/);
  assert.match(listing, /signPatchManifest\(env,\s*\{\s*ok:\s*true,\s*patches:\s*manifestPatches\s*\}\)/);
});

test("Patch download authorization checks IPA assignment before consuming its challenge", () => {
  const authorize = section("async function authorizeDownload", "async function downloadPatch");
  assert.ok(authorize.indexOf("officialBuildForHash") < authorize.indexOf("consumeAndVerifyChallenge"));
  assert.ok(authorize.indexOf("patch_ipa_targets") < authorize.indexOf("consumeAndVerifyChallenge"));
  assert.match(authorize, /mintDownloadTicket/);
});

test("Patch download rolls back a claimed ticket on upstream body-read or hash failures", () => {
  const download = section("async function downloadPatch", "// ---------- Admin: patch manager ----------");
  assert.match(download, /consumeDownloadTicketAtomic/);
  assert.match(download, /await gh\.arrayBuffer\(\)/);
  assert.match(download, /patch-download-body-read-failed/);
  assert.match(download, /patch-download-hash-failed/);
  assert.ok((download.match(/rollbackDownloadTicket\(env, peek\.id\)/g) || []).length >= 4);
  assert.match(download, /actualHash !== patch\.sha256/);
});

test("Replacement authorization binds the active file to one approved IPA", () => {
  const authorizeDownload = section("async function authorizeReplacementDownload", "async function authorizeReplacementApply");
  const authorizeApply = section("async function authorizeReplacementApply", "async function downloadReplacementFile");
  for (const handler of [authorizeDownload, authorizeApply]) {
    assert.match(handler, /officialBuildForHash/);
    assert.match(handler, /officialIPAModeError/);
    assert.match(handler, /official_ipa_id = \?/);
    assert.match(handler, /replacementFileId/);
    assert.match(handler, /consumeAndVerifyChallenge/);
  }
  assert.equal((authorizeDownload.match(/officialBuildForHash/g) || []).length, 1);
  assert.equal((authorizeApply.match(/officialBuildForHash/g) || []).length, 1);
});

test("Replacement download rolls back tickets when reading or hashing the asset fails", () => {
  const download = section("async function downloadReplacementFile", "async function adminGetOfficialIPA");
  assert.match(download, /consumeDownloadTicketAtomic/);
  assert.match(download, /await gh\.arrayBuffer\(\)/);
  assert.match(download, /replacement-download-read-or-hash-failed/);
  assert.match(download, /rollbackDownloadTicket\(env, peek\.id\)/);
  assert.match(download, /actualHash !== file\.sha256/);
});

test("License metadata encryption supports dedicated v2 key and safe legacy migration", () => {
  assert.match(source, /const CIPHER_V2 = ["']v2:/);
  assert.match(source, /env\.LICENSE_ENCRYPTION_KEY/);
  assert.match(source, /crypto\.getRandomValues\(new Uint8Array\(12\)\)/);
  assert.match(source, /name: ["']AES-GCM["']/);
  assert.match(source, /async function adminReencryptAll/);
  assert.match(source, /license_encryption_key_not_configured/);
});

test("Admin Control Center keeps its License, device, Patch, Replacement and server controls", () => {
  for (const route of [
    "/admin/api/licenses",
    "/admin/api/licenses/reencrypt",
    "/admin/api/devices",
    "/admin/api/official-ipa",
    "/admin/api/official-ipa/disable",
    "/admin/api/official-ipa/upload",
    "/admin/api/patches",
    "/admin/api/patches/upload",
    "/admin/api/replacement-files",
    "/admin/api/replacement-files/upload",
    "/admin/api/server-mode"
  ]) {
    assert.ok(source.includes(route), `missing Admin control: ${route}`);
  }
});

test("Public theme media proxy cannot read arbitrary private release assets", () => {
  const media = section('if (path === "/v2/theme/media" && method === "GET")', 'if (path === "/v1/ui-config"');
  assert.match(media, /theme-bg-/);
  assert.match(media, /theme_media_asset_not_allowed/);
  assert.match(media, /mediaURL\.username\s*\|\|\s*mediaURL\.password/);
  assert.match(media, /90 \* 1024 \* 1024/);
  assert.match(media, /responseHeaders\.set\("Content-Type",mediaType\)/);
});

test("Device registration enforces max_devices atomically in one INSERT", () => {
  const register = section("async function registerDevice", "async function verifyDevice");
  assert.match(register, /INSERT INTO devices[\s\S]*SELECT \?,\?,'active'[\s\S]*SELECT COUNT\(\*\) FROM devices WHERE license_id=\? AND status='active'[\s\S]*< \?/);
  assert.doesNotMatch(register, /SELECT COUNT\(\*\) AS n FROM devices/);
  assert.match(register, /inserted\.meta\?\.changes.*!== 1/);
});


test("JSON request bodies are streamed and capped at one MiB", () => {
  assert.ok(source.includes("MAX_JSON_BODY_BYTES = 1024 * 1024"));
  assert.ok(source.includes("req.body.getReader()"));
  assert.ok(source.includes("total > MAX_JSON_BODY_BYTES"));
});

test("CORS uses exact configured origins and does not reflect arbitrary origins", () => {
  const cors = section("function cors(req, env)", "function withCors");
  assert.ok(cors.includes('.split(",")'));
  assert.ok(cors.includes("allowedOrigins.includes(origin)"));
  assert.ok(!cors.includes('allowed === "*"'));
});

test("Admin mutations are audited without storing request bodies or credentials", () => {
  assert.ok(source.includes("CREATE TABLE IF NOT EXISTS admin_audit_log"));
  assert.ok(source.includes("INSERT INTO admin_audit_log(id,action,resource,status,created_at)"));
  assert.ok(source.includes("/admin/api/audit-log"));
  assert.ok(source.includes("DELETE FROM admin_audit_log WHERE created_at < ?"));
});

test("Scheduled cleanup removes expired challenges, tickets and old auth/audit rows", () => {
  assert.ok(source.includes("async scheduled(controller, env, ctx)"));
  assert.ok(source.includes("DELETE FROM license_challenges WHERE expires_at < ?"));
  assert.ok(source.includes("DELETE FROM download_tickets WHERE expires_at < ?"));
  assert.ok(source.includes("DELETE FROM admin_auth_attempts WHERE created_at < ?"));
  assert.ok(source.includes("ctx.waitUntil(cleanup)"));
});

test("D1 backup workflow encrypts the SQL export before artifact upload", () => {
  const workflow = readFileSync(new URL("../.github/workflows/d1-backup.yml", import.meta.url), "utf8");
  assert.ok(workflow.includes("D1_BACKUP_ENCRYPTION_KEY"));
  assert.ok(workflow.includes("aes-256-gcm"));
  assert.ok(workflow.includes("ipa-device-db-backup.sql.enc"));
  const artifactPath = workflow.split("\n").find(line => line.trim().startsWith("path:"));
  assert.equal(artifactPath?.trim(), "path: ipa-device-db-backup.sql.enc");
});


test("Cloudflare Cron Trigger is configured for scheduled cleanup", () => {
  const config = JSON.parse(readFileSync(new URL("../wrangler.jsonc", import.meta.url), "utf8"));
  assert.ok(config.triggers?.crons?.includes("17 * * * *"));
});


test("License registration and verification return signed, device/build-bound responses", () => {
  const signer = section("async function signPayload", "async function signPatchManifest");
  assert.ok(signer.includes("crypto.subtle.importKey"));
  assert.ok(signer.includes("crypto.subtle.sign"));
  assert.ok(signer.includes("signedPayload"));
  assert.ok(signer.includes("signature"));
  const register = section("async function registerDevice", "async function verifyDevice");
  const verify = section("async function verifyDevice", "// ---------- GitHub Release Store ----------");
  for (const handler of [register, verify]) {
    assert.ok(handler.includes("signLicenseResponse(env"));
    assert.ok(handler.includes("deviceId: b.deviceId"));
    assert.ok(handler.includes("buildHash: String(b.buildHash"));
    assert.ok(handler.includes("issuedAt: now()"));
  }
});


test("Signed License response preserves legacy top-level fields during rollout", () => {
  const signer = section("async function signPayload", "async function signPatchManifest");
  assert.ok(signer.includes("return json({ ...payload, signedPayload:"));
  assert.ok(signer.includes("signature: b64url(signature)"));
});

test("Per-Patch iOS and hardware compatibility metadata is migrated, validated, signed and editable", () => {
  const schema = section("async function ensurePatchSchema", "async function ensureOfficialIPASchema");
  for (const column of ["min_ios_version", "max_ios_version", "hardware_families"]) {
    assert.ok(schema.includes(column), "missing Patch compatibility column: " + column);
  }

  const compatibility = section("function parsePatchIOSVersion", "async function adminAssignPatchToIPA");
  assert.match(compatibility, /normalizePatchCompatibility/);
  assert.match(compatibility, /comparePatchIOSVersions/);
  assert.match(compatibility, /invalid_patch_compatibility/);
  assert.match(compatibility, /hardware_families/);

  const upload = section("async function adminUploadPatch", "async function adminListReplacementFiles");
  assert.match(upload, /minIOSVersion/);
  assert.match(upload, /maxIOSVersion/);
  assert.match(upload, /hardwareFamilies/);
  assert.match(upload, /min_ios_version/);
  assert.match(upload, /max_ios_version/);
  assert.match(upload, /hardware_families/);

  const manifest = section("async function listPatches", "async function authorizeDownload");
  assert.match(manifest, /min_ios_version/);
  assert.match(manifest, /max_ios_version/);
  assert.match(manifest, /hardware_families/);

  assert.ok(source.includes("/compatibility"));
  assert.ok(source.includes("id=\"pMinIOS\""));
  assert.ok(source.includes("id=\"pMaxIOS\""));
  assert.ok(source.includes("id=\"pHardwareFamilies\""));
  assert.ok(source.includes("Sửa tương thích"));
});
