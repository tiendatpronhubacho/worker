const JSON_HEADERS = {
  "content-type": "application/json; charset=utf-8",
  "cache-control": "no-store"
};

const json = (data, status = 200) =>
  new Response(JSON.stringify(data), { status, headers: JSON_HEADERS });

const now = () => Math.floor(Date.now() / 1000);
const uuid = () => crypto.randomUUID();
const encoder = new TextEncoder();

const MAX_PATCH_BYTES = 95 * 1024 * 1024;
const MAX_OFFICIAL_IPA_BYTES = 95 * 1024 * 1024;

// Bumped when schema shapes change. Forces the memoized bootstrap to re-run
// (PRAGMA table_info, ALTER TABLE) even on a warm isolate.
const SCHEMA_VERSION = 14;

async function sha256(value) {
  const bytes = typeof value === "string" ? encoder.encode(value) : value;
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)]
    .map(x => x.toString(16).padStart(2, "0"))
    .join("");

}

// Extracts raw Info.plist bytes from the IPA ZIP. Info.plist remains stable
// when an IPA is re-signed, unlike the Mach-O code-signature region.
async function extractIPAInfoPlist(ipaBytes) {
  const view = new DataView(ipaBytes.buffer, ipaBytes.byteOffset, ipaBytes.byteLength);
  const minEOCD = Math.max(0, ipaBytes.byteLength - 65557);
  let eocd = -1;
  for (let i = ipaBytes.byteLength - 22; i >= minEOCD; i--) {
    if (view.getUint32(i, true) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error("ipa_zip_eocd_not_found");
  const entries = view.getUint16(eocd + 10, true);
  const centralOffset = view.getUint32(eocd + 16, true);
  const decoder = new TextDecoder();
  let cursor = centralOffset;
  let match = null;
  for (let i = 0; i < entries; i++) {
    if (cursor + 46 > ipaBytes.byteLength || view.getUint32(cursor, true) !== 0x02014b50) throw new Error("ipa_zip_central_directory_invalid");
    const method = view.getUint16(cursor + 10, true);
    const compressedSize = view.getUint32(cursor + 20, true);
    const uncompressedSize = view.getUint32(cursor + 24, true);
    const nameLength = view.getUint16(cursor + 28, true);
    const extraLength = view.getUint16(cursor + 30, true);
    const commentLength = view.getUint16(cursor + 32, true);
    const localOffset = view.getUint32(cursor + 42, true);
    const nameStart = cursor + 46;
    const name = decoder.decode(ipaBytes.subarray(nameStart, nameStart + nameLength));
    if (/^Payload\/[^/]+\.app\/Info\.plist$/.test(name)) {
      match = { name, method, compressedSize, uncompressedSize, localOffset };
      break;
    }
    cursor = nameStart + nameLength + extraLength + commentLength;
  }
  if (!match) throw new Error("ipa_app_info_plist_not_found");
  if (match.uncompressedSize > 4 * 1024 * 1024) throw new Error("ipa_info_plist_too_large");
  if (match.localOffset + 30 > ipaBytes.byteLength || view.getUint32(match.localOffset, true) !== 0x04034b50) throw new Error("ipa_zip_local_header_invalid");
  const localNameLength = view.getUint16(match.localOffset + 26, true);
  const localExtraLength = view.getUint16(match.localOffset + 28, true);
  const dataStart = match.localOffset + 30 + localNameLength + localExtraLength;
  const dataEnd = dataStart + match.compressedSize;
  if (dataEnd > ipaBytes.byteLength) throw new Error("ipa_zip_entry_truncated");
  const compressed = ipaBytes.subarray(dataStart, dataEnd);
  let plistBytes;
  if (match.method === 0) plistBytes = compressed;
  else if (match.method === 8) {
    if (typeof DecompressionStream !== "function") throw new Error("ipa_deflate_unsupported");
    const stream = new Blob([compressed]).stream().pipeThrough(new DecompressionStream("deflate-raw"));
    plistBytes = new Uint8Array(await new Response(stream).arrayBuffer());
  } else throw new Error("ipa_info_plist_compression_unsupported");
  if (plistBytes.byteLength !== match.uncompressedSize || plistBytes.byteLength < 8) throw new Error("ipa_info_plist_size_invalid");
  return { path: match.name, bytes: plistBytes };
}

// ---------- License key encryption at rest (versioned) ----------

//
// FIX #1 (Cao): derive AES key from LICENSE_ENCRYPTION_KEY (v2) instead of ADMIN_TOKEN.
// Legacy ciphertext (unprefixed or "v1:") remains decryptable with ADMIN_TOKEN
// so existing rows survive the migration. New writes use "v2:" when the
// dedicated secret is configured; otherwise they fall back to v1 with a warning
// so nothing breaks on a slow rollout.
//
// FIX A (Cao): lazy re-encrypt. When a v1 row is read while v2 is configured,
// the plaintext is transparently re-encrypted under v2 and stored back. An
// explicit /admin/api/licenses/reencrypt endpoint forces a bulk pass.

const CIPHER_V1 = "v1:";
const CIPHER_V2 = "v2:";

async function _importAesKey(secret) {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(secret));
  return crypto.subtle.importKey("raw", digest, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

async function _v2Key(env) {
  if (!env.LICENSE_ENCRYPTION_KEY) throw new Error("license_encryption_key_missing");
  return _importAesKey("IPA-LICENSE-AT-REST-v2:" + env.LICENSE_ENCRYPTION_KEY);
}
async function _v1Key(env) {
  if (!env.ADMIN_TOKEN) throw new Error("admin_token_missing");
  return _importAesKey("IPA-LICENSE-AT-REST:" + env.ADMIN_TOKEN);
}

async function _encryptWith(value, key, prefix) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encrypted = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, encoder.encode(value)));
  const joined = new Uint8Array(iv.length + encrypted.length);
  joined.set(iv); joined.set(encrypted, iv.length);
  return prefix + b64url(joined);
}

async function encryptLicenseKey(value, env) {
  const useV2 = !!env.LICENSE_ENCRYPTION_KEY;
  if (!useV2) console.warn("license-encryption-v1-fallback: set LICENSE_ENCRYPTION_KEY");
  const key = useV2 ? await _v2Key(env) : await _v1Key(env);
  return _encryptWith(value, key, useV2 ? CIPHER_V2 : CIPHER_V1);
}

async function _decryptInternal(value, env) {
  let version = CIPHER_V1;
  let payload = value;
  if (value.startsWith(CIPHER_V2)) { version = CIPHER_V2; payload = value.slice(CIPHER_V2.length); }
  else if (value.startsWith(CIPHER_V1)) { version = CIPHER_V1; payload = value.slice(CIPHER_V1.length); }
  const bytes = fromB64(payload);
  const iv = bytes.slice(0, 12), ciphertext = bytes.slice(12);
  const key = version === CIPHER_V2 ? await _v2Key(env) : await _v1Key(env);
  const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, ciphertext);
  return { plain: new TextDecoder().decode(plain), version };
}

async function decryptLicenseKey(value, env) {
  if (!value) return null;
  try {
    const { plain } = await _decryptInternal(value, env);
    return plain;
  } catch (e) {
    console.error("license-key-decrypt-failed", String(e));
    return null;
  }
}

// Reads + decrypts a ciphertext row. If it's v1 and v2 is configured, returns
// the re-encrypted v2 payload so the caller can persist it. Returns
// { plain, reencrypted } where reencrypted is null if no upgrade was needed.
async function decryptAndMaybeUpgrade(value, env) {
  if (!value) return { plain: null, reencrypted: null };
  try {
    const { plain, version } = await _decryptInternal(value, env);
    if (version === CIPHER_V1 && env.LICENSE_ENCRYPTION_KEY) {
      const upgraded = await _encryptWith(plain, await _v2Key(env), CIPHER_V2);
      return { plain, reencrypted: upgraded };
    }
    return { plain, reencrypted: null };
  } catch (e) {
    console.error("license-key-decrypt-failed", String(e));
    return { plain: null, reencrypted: null };
  }
}

function b64url(bytes) {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/g, "");
}

function fromB64(value) {
  if (typeof value !== "string" || !value.length) throw new Error("empty_base64");
  const normalized = value.replaceAll("-", "+").replaceAll("_", "/");
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(normalized)) throw new Error("invalid_base64_characters");
  const withoutPadding = normalized.replace(/=+$/g, "");
  const padded = withoutPadding + "=".repeat((4 - withoutPadding.length % 4) % 4);
  const raw = atob(padded);
  return Uint8Array.from(raw, c => c.charCodeAt(0));
}

function validDeviceId(v) {
  return typeof v === "string" && /^[A-Za-z0-9._:-]{12,128}$/.test(v);
}

function validLicenseKey(v) {
  return typeof v === "string" && v.length >= 12 && v.length <= 160;
}


function validBuildHash(v) {
  return typeof v === "string" && /^[a-f0-9]{64}$/.test(v);
}

async function officialBuildForHash(env, hash) {
  if (!validBuildHash(hash)) return null;
  return env.DB.prepare(
    "SELECT id,file_name,info_plist_sha256,build_id_sha256,mode,mode_message FROM official_ipa_builds WHERE (info_plist_sha256=? OR build_id_sha256=?) AND active=1 ORDER BY created_at DESC LIMIT 1"
  ).bind(hash, hash).first();
}

async function isOfficialBuild(env, hash) {
  return !!(await officialBuildForHash(env, hash));
}

function officialIPAModeError(ipa) {
  if (!ipa || !["locked", "maintenance"].includes(ipa.mode || "normal")) return null;
  const mode = ipa.mode;
  const error = mode === "locked" ? "ipa_locked" : "ipa_maintenance";
  const fallback = mode === "locked"
    ? "Phiên bản IPA này đã bị khóa. Vui lòng liên hệ quản trị viên."
    : "Phiên bản IPA này đang bảo trì. Vui lòng thử lại sau.";
  return { ok: false, error, code: error, status: mode, ipaId: ipa.id, ipaName: ipa.file_name, message: ipa.mode_message || fallback };
}

function cors(req, env) {

  const origin = req.headers.get("Origin") || "";
  const requestOrigin = new URL(req.url).origin;
  // Exact-origin allowlist only. If ALLOWED_ORIGIN is unset, allow same-origin
  // requests to this Worker; never reflect an arbitrary caller-supplied Origin.
  const allowedOrigins = String(env.ALLOWED_ORIGIN || requestOrigin)
    .split(",").map(value => value.trim()).filter(Boolean);
  const h = new Headers();
  if (origin && allowedOrigins.includes(origin)) {
    h.set("Access-Control-Allow-Origin", origin);
  }
  h.set("Access-Control-Allow-Methods", "GET,POST,OPTIONS");
  h.set("Access-Control-Allow-Headers", "Content-Type,Authorization,X-Download-Ticket,X-Device-Id");
  h.set("Access-Control-Expose-Headers", "X-Patch-SHA256,X-Patch-Version,X-Patch-Size,X-Patch-Id,Content-Disposition");
  h.set("Vary", "Origin");
  return h;
}

function withCors(response, req, env) {
  const h = new Headers(response.headers);
  cors(req, env).forEach((v, k) => h.set(k, v));
  return new Response(response.body, { status: response.status, headers: h });
}

let adminAuthSchemaPromise;

async function ensureAdminAuthSchema(env) {
  if (!adminAuthSchemaPromise) {
    adminAuthSchemaPromise = env.DB.prepare(`
      CREATE TABLE IF NOT EXISTS admin_auth_attempts (
        ip_hash TEXT NOT NULL,
        created_at INTEGER NOT NULL
      )
    `).run().catch(error => {
      adminAuthSchemaPromise = null;
      throw error;
    });
  }
  await adminAuthSchemaPromise;
}

async function admin(req, env) {
  if (typeof env.ADMIN_TOKEN !== "string" || !env.ADMIN_TOKEN) return false;

  // Durable per-IP throttling: at most 8 failed Admin API attempts per 15 minutes.
  // Store only a SHA-256 digest of the source IP, never the raw address.
  await ensureAdminAuthSchema(env);
  const sourceIP = req.headers.get("CF-Connecting-IP") || "unknown";
  const ipHash = await sha256("admin-auth-ip:" + sourceIP);
  const timestamp = now();
  const recent = await env.DB.prepare(
    "SELECT COUNT(*) AS n FROM admin_auth_attempts WHERE ip_hash=? AND created_at>?"
  ).bind(ipHash, timestamp - 900).first();

  if (Number(recent?.n || 0) >= 8) return false;

  const header = req.headers.get("Authorization") || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";
  const expected = env.ADMIN_TOKEN;
  if (token.length > 4096 || expected.length > 4096) return false;

  // Constant-time comparison over the longer length; length mismatch is folded
  // into diff rather than returning before the character comparison.
  const length = Math.max(token.length, expected.length);
  let diff = token.length ^ expected.length;
  for (let i = 0; i < length; i++) {
    diff |= (token.charCodeAt(i) || 0) ^ (expected.charCodeAt(i) || 0);
  }

  if (diff !== 0) {
    await env.DB.prepare(
      "INSERT INTO admin_auth_attempts(ip_hash,created_at) VALUES(?,?)"
    ).bind(ipHash, timestamp).run();
    return false;
  }

  // Successful authentication clears this IP's failed-attempt counter.
  await env.DB.prepare("DELETE FROM admin_auth_attempts WHERE ip_hash=?").bind(ipHash).run();
  return true;
}

const MAX_JSON_BODY_BYTES = 1024 * 1024;

async function body(req) {
  const declared = Number(req.headers.get("content-length") || 0);
  if (declared > MAX_JSON_BODY_BYTES || !req.body) return null;
  const reader = req.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > MAX_JSON_BODY_BYTES) {
        await reader.cancel();
        return null;
      }
      chunks.push(value);
    }
    const bytes = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    try { await reader.cancel(); } catch {}
    return null;
  }
}

function repairMojibake(input) {
  const cp1252 = {
    "€": 0x80, "‚": 0x82, "ƒ": 0x83, "„": 0x84, "…": 0x85,
    "†": 0x86, "‡": 0x87, "ˆ": 0x88, "‰": 0x89, "Š": 0x8A,
    "‹": 0x8B, "Œ": 0x8C, "Ž": 0x8E, "‘": 0x91, "’": 0x92,
    "“": 0x93, "”": 0x94, "•": 0x95, "–": 0x96, "—": 0x97,
    "˜": 0x98, "™": 0x99, "š": 0x9A, "›": 0x9B, "œ": 0x9C,
    "ž": 0x9E, "Ÿ": 0x9F
  };
  const decoder = new TextDecoder("utf-8", { fatal: false, ignoreBOM: false });
  return input.replace(/[^\u0000-\u007F\u00A0-\u00FF€‚ƒ„…†‡ˆ‰Š‹ŒŽ‘’“”•–—˜™š›œžŸ]+|[\u0000-\u00FF€‚ƒ„…†‡ˆ‰Š‹ŒŽ‘’“”•–—˜™š›œžŸ]+/g, segment => {
    const bytes = [];
    for (const ch of segment) {
      const code = cp1252[ch] ?? ch.charCodeAt(0);
      if (code > 255) return segment;
      bytes.push(code);
    }
    const decoded = decoder.decode(new Uint8Array(bytes));
    if (decoded.includes("\uFFFD")) return segment;
    return decoded;
  });
}

// ---------- Schema bootstrap ----------
//
// FIX #2 (Cao): create base tables (licenses, devices, license_challenges) that
// the worker has always assumed exist. Fresh D1 deployments now boot without a
// manual migration step.
//
// FIX #3 (Trung bình): one-shot init per isolate via a memoized promise.
//
// FIX B (Trung bình): cache is keyed by SCHEMA_VERSION + DB identity. When
// SCHEMA_VERSION is bumped in code, the memoized promise is discarded and
// PRAGMA / ALTER re-run — hot deploy picks up new schema work.
//
// FIX D (Thấp): cache is also keyed per-env via a sentinel row in server_settings
// (`schema_version`). Prod + staging on the same isolate won't cross-contaminate.

async function ensureLicensesSchema(env) {
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS licenses (
      id           TEXT PRIMARY KEY,
      key_hash     TEXT NOT NULL UNIQUE,
      label        TEXT,
      status       TEXT NOT NULL DEFAULT 'active',
      expires_at   INTEGER,
      max_devices  INTEGER NOT NULL DEFAULT 1,
      created_at   INTEGER NOT NULL
    )
  `).run();
  await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_licenses_status ON licenses(status, expires_at)").run();
}

async function ensureDevicesSchema(env) {
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS devices (
      id           TEXT PRIMARY KEY,
      license_id   TEXT NOT NULL,
      status       TEXT NOT NULL DEFAULT 'active',
      app_version  TEXT,
      first_seen   INTEGER NOT NULL,
      last_seen    INTEGER NOT NULL,
      public_key   TEXT,
      FOREIGN KEY(license_id) REFERENCES licenses(id) ON DELETE CASCADE
    )
  `).run();
  await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_devices_license ON devices(license_id, status)").run();
}

async function ensureChallengesSchema(env) {
  // Create the table on fresh installations. Existing installations may have
  // an older CHECK constraint that only permits register/verify. The current
  // API also issues patch_download and patch_apply challenges, so migrate that
  // constraint without discarding any existing challenge rows.
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS license_challenges (
      id             TEXT PRIMARY KEY,
      challenge_hash TEXT NOT NULL UNIQUE,
      device_id      TEXT NOT NULL,
      action         TEXT NOT NULL CHECK(action IN ('register','verify','patch_download','patch_apply','replacement_download','replacement_apply')),
      created_at     INTEGER NOT NULL,
      expires_at     INTEGER NOT NULL,
      consumed_at    INTEGER
    )
  `).run();

  const table = await env.DB.prepare(
    "SELECT sql FROM sqlite_master WHERE type='table' AND name='license_challenges'"
  ).first();
  const tableSQL = String(table?.sql || "");
  const hasActionCheck = /CHECK\s*\(\s*action\s+IN\s*\(/i.test(tableSQL);
  const supportsPatchDownload = /'patch_download'/i.test(tableSQL);
  const supportsPatchApply = /'patch_apply'/i.test(tableSQL);
  const supportsReplacementDownload = /'replacement_download'/i.test(tableSQL);
  const supportsReplacementApply = /'replacement_apply'/i.test(tableSQL);

  if (hasActionCheck && (!supportsPatchDownload || !supportsPatchApply || !supportsReplacementDownload || !supportsReplacementApply)) {
    console.warn("challenge-schema-migration-start", JSON.stringify({
      oldSchemaHasPatchDownload: supportsPatchDownload,
      oldSchemaHasPatchApply: supportsPatchApply,
      oldSchemaHasReplacementDownload: supportsReplacementDownload,
      oldSchemaHasReplacementApply: supportsReplacementApply
    }));

    // D1 batch is transactional. Copy all rows, replace the constrained table,
    // and recreate its indexes. No license/device/patch tables are touched.
    await env.DB.batch([
      env.DB.prepare("DROP TABLE IF EXISTS license_challenges_new"),
      env.DB.prepare(`
        CREATE TABLE license_challenges_new (
          id             TEXT PRIMARY KEY,
          challenge_hash TEXT NOT NULL UNIQUE,
          device_id      TEXT NOT NULL,
          action         TEXT NOT NULL CHECK(action IN ('register','verify','patch_download','patch_apply','replacement_download','replacement_apply')),
          created_at     INTEGER NOT NULL,
          expires_at     INTEGER NOT NULL,
          consumed_at    INTEGER
        )
      `),
      env.DB.prepare(`
        INSERT INTO license_challenges_new
          (id, challenge_hash, device_id, action, created_at, expires_at, consumed_at)
        SELECT id, challenge_hash, device_id, action, created_at, expires_at, consumed_at
        FROM license_challenges
      `),
      env.DB.prepare("DROP TABLE license_challenges"),
      env.DB.prepare("ALTER TABLE license_challenges_new RENAME TO license_challenges"),
      env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_challenges_hash ON license_challenges(challenge_hash, device_id, action)"),
      env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_challenges_device ON license_challenges(device_id, created_at)")
    ]);

    console.log("challenge-schema-migration-complete");
  } else {
    await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_challenges_hash ON license_challenges(challenge_hash, device_id, action)").run();
    await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_challenges_device ON license_challenges(device_id, created_at)").run();
  }
}

async function ensureLicenseMetadata(env) {
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS license_metadata (
      license_id TEXT PRIMARY KEY,
      key_hint TEXT NOT NULL,
      key_ciphertext TEXT,
      created_at INTEGER NOT NULL,
      FOREIGN KEY(license_id) REFERENCES licenses(id) ON DELETE CASCADE
    )
  `).run();
  const columns = await env.DB.prepare("PRAGMA table_info(license_metadata)").all();
  if (!(columns.results || []).some(c => c.name === "key_ciphertext")) {
    await env.DB.prepare("ALTER TABLE license_metadata ADD COLUMN key_ciphertext TEXT").run();
  }
}

async function ensureServerSettings(env) {
  await env.DB.prepare(`CREATE TABLE IF NOT EXISTS server_settings (
    setting_key TEXT PRIMARY KEY, setting_value TEXT NOT NULL, updated_at INTEGER NOT NULL
  )`).run();
  await env.DB.prepare("INSERT OR IGNORE INTO server_settings(setting_key,setting_value,updated_at) VALUES('mode','normal',?)").bind(now()).run();
  await env.DB.prepare("INSERT OR IGNORE INTO server_settings(setting_key,setting_value,updated_at) VALUES('message','Máy chủ hoạt động bình thường.',?)").bind(now()).run();
}

async function ensurePatchSchema(env) {
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS patches (
      id            TEXT PRIMARY KEY,
      name          TEXT NOT NULL,
      version       TEXT NOT NULL,
      channel       TEXT NOT NULL DEFAULT 'stable',
      target        TEXT NOT NULL DEFAULT '3106',
      release_tag   TEXT NOT NULL,
      asset_id      INTEGER NOT NULL,
      asset_name    TEXT NOT NULL,
      size_bytes    INTEGER NOT NULL,
      sha256        TEXT NOT NULL,
      notes         TEXT,
      active        INTEGER NOT NULL DEFAULT 1,
      created_at    INTEGER NOT NULL
    )
  `).run();
  const patchColumns = await env.DB.prepare("PRAGMA table_info(patches)").all();
  if (!(patchColumns.results || []).some(c => c.name === "official_ipa_id")) {
    await env.DB.prepare("ALTER TABLE patches ADD COLUMN official_ipa_id TEXT").run();
  }
  if (!(patchColumns.results || []).some(c => c.name === "category")) {
    await env.DB.prepare("ALTER TABLE patches ADD COLUMN category TEXT NOT NULL DEFAULT 'legacy'").run();
  }
  if (!(patchColumns.results || []).some(c => c.name === "min_ios_version")) {
    await env.DB.prepare("ALTER TABLE patches ADD COLUMN min_ios_version TEXT NOT NULL DEFAULT '16.0'").run();
  }
  if (!(patchColumns.results || []).some(c => c.name === "max_ios_version")) {
    await env.DB.prepare("ALTER TABLE patches ADD COLUMN max_ios_version TEXT").run();
  }
  if (!(patchColumns.results || []).some(c => c.name === "hardware_families")) {
    await env.DB.prepare("ALTER TABLE patches ADD COLUMN hardware_families TEXT NOT NULL DEFAULT '[\"all\"]'").run();
  }
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS idx_patches_active ON patches(active, target, channel)"
  ).run();
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS patch_ipa_targets (
      patch_id TEXT NOT NULL,
      official_ipa_id TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      PRIMARY KEY(patch_id, official_ipa_id),
      FOREIGN KEY(patch_id) REFERENCES patches(id) ON DELETE CASCADE
    )
  `).run();
  await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_patch_ipa_targets_ipa ON patch_ipa_targets(official_ipa_id, patch_id)").run();
  await env.DB.prepare("INSERT OR IGNORE INTO patch_ipa_targets(patch_id,official_ipa_id,created_at) SELECT id,official_ipa_id,created_at FROM patches WHERE official_ipa_id IS NOT NULL AND official_ipa_id<>''").run();

  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS download_tickets (
      id           TEXT PRIMARY KEY,
      ticket_hash  TEXT NOT NULL,
      device_id    TEXT NOT NULL,
      license_id   TEXT NOT NULL,
      patch_id     TEXT NOT NULL,
      expires_at   INTEGER NOT NULL,
      consumed_at  INTEGER,
      created_at   INTEGER NOT NULL
    )
  `).run();
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS idx_tickets_hash ON download_tickets(ticket_hash, consumed_at)"
  ).run();
}


async function ensureOfficialIPASchema(env) {
  await env.DB.prepare("CREATE TABLE IF NOT EXISTS official_ipa_builds (id TEXT PRIMARY KEY, file_name TEXT NOT NULL, info_plist_path TEXT NOT NULL, info_plist_sha256 TEXT NOT NULL, build_id_sha256 TEXT, info_plist_size INTEGER NOT NULL, ipa_size INTEGER NOT NULL, active INTEGER NOT NULL DEFAULT 1, mode TEXT NOT NULL DEFAULT 'normal', mode_message TEXT, created_at INTEGER NOT NULL)").run();
  const columns = await env.DB.prepare("PRAGMA table_info(official_ipa_builds)").all();
  const names = new Set((columns.results || []).map(c => c.name));
  if (!names.has("build_id_sha256")) await env.DB.prepare("ALTER TABLE official_ipa_builds ADD COLUMN build_id_sha256 TEXT").run();
  if (!names.has("mode")) await env.DB.prepare("ALTER TABLE official_ipa_builds ADD COLUMN mode TEXT NOT NULL DEFAULT 'normal'").run();
  if (!names.has("mode_message")) await env.DB.prepare("ALTER TABLE official_ipa_builds ADD COLUMN mode_message TEXT").run();
  await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_official_ipa_active ON official_ipa_builds(active, created_at)").run();
  await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_official_ipa_build_id ON official_ipa_builds(build_id_sha256, active)").run();
}


async function ensureReplacementFilesSchema(env) {
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS replacement_files (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      bundle_id TEXT NOT NULL,
      relative_path TEXT NOT NULL,
      release_tag TEXT NOT NULL,
      asset_id INTEGER NOT NULL,
      asset_name TEXT NOT NULL,
      size_bytes INTEGER NOT NULL,
      sha256 TEXT NOT NULL,
      official_ipa_id TEXT,
      active INTEGER NOT NULL DEFAULT 1,
      created_at INTEGER NOT NULL
    )
  `).run();
  const columns = await env.DB.prepare("PRAGMA table_info(replacement_files)").all();
  const names = new Set((columns.results || []).map(c => c.name));
  if (!names.has("official_ipa_id")) await env.DB.prepare("ALTER TABLE replacement_files ADD COLUMN official_ipa_id TEXT").run();
  await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_replacement_files_active ON replacement_files(active, bundle_id, official_ipa_id, created_at)").run();
}

async function ensureLicenseUISchema(env) {
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS ui_config (
      id TEXT PRIMARY KEY,
      config_json TEXT NOT NULL,
      updated_at INTEGER NOT NULL
    )
  `).run();
}

let adminAuditSchemaPromise;

async function ensureAdminAuditSchema(env) {
  if (!adminAuditSchemaPromise) {
    adminAuditSchemaPromise = (async () => {
      await env.DB.prepare(`CREATE TABLE IF NOT EXISTS admin_audit_log (
        id TEXT PRIMARY KEY,
        action TEXT NOT NULL,
        resource TEXT NOT NULL,
        status INTEGER NOT NULL,
        created_at INTEGER NOT NULL
      )`).run();
      await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_admin_audit_created ON admin_audit_log(created_at DESC)").run();
    })().catch(error => { adminAuditSchemaPromise = null; throw error; });
  }
  await adminAuditSchemaPromise;
}

async function recordAdminAudit(env, req, response) {
  const url = new URL(req.url);
  if (!url.pathname.startsWith("/admin/api/") || !["POST", "PUT", "PATCH", "DELETE"].includes(req.method)) return;
  if (response.status < 200 || response.status >= 400) return;
  try {
    await env.DB.prepare(
      "INSERT INTO admin_audit_log(id,action,resource,status,created_at) VALUES(?,?,?,?,?)"
    ).bind(uuid(), req.method, url.pathname.slice(0, 200), response.status, now()).run();
  } catch (error) {
    console.error("admin-audit-write-failed", String(error));
  }
}

async function ensureAllSchemas(env) {

  try {
    await ensureAdminAuthSchema(env);
    await ensureAdminAuditSchema(env);
    await ensureLicensesSchema(env);
    await ensureLicenseMetadata(env);
    await ensureDevicesSchema(env);
    await ensureChallengesSchema(env);
    await ensureServerSettings(env);
    await ensureLicenseUISchema(env);
    await ensurePatchSchema(env);
    await ensureOfficialIPASchema(env);
    await ensureReplacementFilesSchema(env);
  } catch (e) {
    console.error("schema-bootstrap-failed", String(e));
    throw e;
  }
}

// Per-isolate memoization, keyed by `${DB-marker}:${SCHEMA_VERSION}` where the
// DB-marker is a short stable identifier we stash in server_settings. Ensures
// prod/staging sharing one isolate don't collide, and version bumps invalidate.
const _schemaCache = new Map();

async function _dbFingerprint(env) {
  try {
    const row = await env.DB.prepare(
      "SELECT setting_value FROM server_settings WHERE setting_key='schema_version'"
    ).first();
    if (row?.setting_value) return row.setting_value;
  } catch { /* server_settings may not exist yet */ }
  // Fall back to a per-env marker we can write after boot.
  return "boot";
}

async function _recordSchemaVersion(env) {
  await env.DB.prepare(
    "INSERT INTO server_settings(setting_key,setting_value,updated_at) VALUES('schema_version',?,?) " +
    "ON CONFLICT(setting_key) DO UPDATE SET setting_value=excluded.setting_value, updated_at=excluded.updated_at"
  ).bind(String(SCHEMA_VERSION), now()).run();
}

function schemasReady(env) {
  // Resolve a cheap fingerprint without awaiting: use env.DB object identity as
  // a scope key. This is process-local and safe: different env bindings in the
  // same isolate have different DB objects, so their promise keys differ.
  const scope = env.DB;
  if (!scope) return ensureAllSchemas(env);
  let entry = _schemaCache.get(scope);
  if (entry && entry.version === SCHEMA_VERSION) return entry.promise;
  const promise = (async () => {
    // Best-effort per-env guard: if the sentinel says a different version is
    // recorded, re-run bootstrap. This covers B/D.
    let recorded = null;
    try {
      const row = await env.DB.prepare(
        "SELECT setting_value FROM server_settings WHERE setting_key='schema_version'"
      ).first();
      recorded = row?.setting_value ?? null;
    } catch { /* table may not exist */ }
    await ensureAllSchemas(env);
    await _recordSchemaVersion(env);
    if (recorded !== null && recorded !== String(SCHEMA_VERSION)) {
      // Version mismatch — schemas just refreshed above, nothing else to do.
      console.log("schema-refreshed", JSON.stringify({ from: recorded, to: SCHEMA_VERSION }));
    }
  })().catch(e => {
    _schemaCache.delete(scope);
    throw e;
  });
  _schemaCache.set(scope, { version: SCHEMA_VERSION, promise });
  return promise;
}

// ---------- Server mode ----------

async function getServerMode(env) {
  const rows = await env.DB.prepare(
    "SELECT setting_key,setting_value FROM server_settings WHERE setting_key IN ('mode','message')"
  ).all();
  const values = Object.fromEntries((rows.results || []).map(x => [x.setting_key, x.setting_value]));
  return {
    mode: ['normal', 'maintenance', 'locked'].includes(values.mode) ? values.mode : 'locked',
    message: values.message || 'Máy chủ đang tạm thời không khả dụng.'
  };
}

async function setServerMode(env, mode, message) {
  const safeMessage = String(message || '').trim().slice(0, 240) ||
    (mode === 'locked'
      ? 'Máy chủ đã bị khóa. Vui lòng liên hệ quản trị viên.'
      : mode === 'maintenance'
        ? 'Máy chủ đang bảo trì. Vui lòng thử lại sau.'
        : 'Máy chủ hoạt động bình thường.');
  await env.DB.prepare("UPDATE server_settings SET setting_value=?,updated_at=? WHERE setting_key='mode'").bind(mode, now()).run();
  await env.DB.prepare("UPDATE server_settings SET setting_value=?,updated_at=? WHERE setting_key='message'").bind(safeMessage, now()).run();
  return { mode, message: safeMessage };
}

function serverUnavailable(mode, message) {
  if (mode === 'normal') return null;
  const error = mode === 'locked' ? 'server_locked' : 'server_maintenance';
  return json({ ok: false, error, code: error, status: mode, message }, 503);
}

// ---------- License challenge ----------

// Per-source-IP challenge throttling. The existing per-device limit remains
// in place; this second bucket prevents an attacker from rotating arbitrary
// device IDs to exhaust challenge issuance. Cloudflare supplies CF-Connecting-IP.
let challengeIPRateSchemaPromise;

async function ensureChallengeIPRateSchema(env) {
  if (!challengeIPRateSchemaPromise) {
    challengeIPRateSchemaPromise = env.DB.prepare(`
      CREATE TABLE IF NOT EXISTS challenge_ip_rate_limits (
        ip_hash TEXT PRIMARY KEY,
        window_start INTEGER NOT NULL,
        request_count INTEGER NOT NULL
      )
    `).run().catch(error => {
      challengeIPRateSchemaPromise = null;
      throw error;
    });
  }
  await challengeIPRateSchemaPromise;
}

async function enforceChallengeIPRateLimit(req, env) {
  await ensureChallengeIPRateSchema(env);

  const sourceIP = req.headers.get("CF-Connecting-IP") || "unknown";
  const ipHash = await sha256("license-challenge-ip:" + sourceIP);
  const timestamp = now();
  const windowStart = Math.floor(timestamp / 60) * 60;

  await env.DB.prepare(`
    INSERT INTO challenge_ip_rate_limits(ip_hash, window_start, request_count)
    VALUES(?,?,1)
    ON CONFLICT(ip_hash) DO UPDATE SET
      request_count = CASE
        WHEN challenge_ip_rate_limits.window_start = excluded.window_start
          THEN challenge_ip_rate_limits.request_count + 1
        ELSE 1
      END,
      window_start = excluded.window_start
  `).bind(ipHash, windowStart).run();

  const row = await env.DB.prepare(
    "SELECT request_count FROM challenge_ip_rate_limits WHERE ip_hash=?"
  ).bind(ipHash).first();

  // 60 challenges per source IP per rolling minute bucket. The per-device
  // limiter below is stricter for normal single-device use (12/minute).
  if (Number(row?.request_count || 0) > 60) {
    return json({ ok: false, error: "rate_limited", retryAfter: 60 - (timestamp - windowStart) }, 429);
  }

  // Opportunistic cleanup keeps the small rate-limit table bounded.
  if (timestamp % 97 === 0) {
    await env.DB.prepare(
      "DELETE FROM challenge_ip_rate_limits WHERE window_start < ?"
    ).bind(timestamp - 3600).run();
  }
  return null;
}

async function issueChallenge(req, env) {
  const ipLimitResponse = await enforceChallengeIPRateLimit(req, env);
  if (ipLimitResponse) return ipLimitResponse;

  const b = await body(req);
  if (!b || !validDeviceId(b.deviceId) ||
      !["register", "verify", "patch_download", "patch_apply", "replacement_download", "replacement_apply"].includes(b.action)) {
    return json({ ok: false, error: "invalid_request" }, 400);
  }
  const officialIPA = await officialBuildForHash(env, b.buildHash);
  if (!officialIPA) return json({ ok: false, error: "official_ipa_required" }, 403);
  const ipaUnavailable = officialIPAModeError(officialIPA);
  if (ipaUnavailable) return json(ipaUnavailable, 503);
  const t = now();
  let recent;
  try {
    recent = await env.DB.prepare(
      "SELECT COUNT(*) AS n FROM license_challenges WHERE device_id=? AND created_at>?"
    ).bind(b.deviceId, t - 60).first();
  } catch (e) {
    console.error("challenge-db-select-failed", JSON.stringify({
      action: b.action,
      error: String(e?.message || e),
      stack: e?.stack || null
    }));
    throw e;
  }
  if ((recent?.n || 0) >= 12) return json({ ok: false, error: "rate_limited" }, 429);

  const challenge = b64url(crypto.getRandomValues(new Uint8Array(32)));
  try {
    await env.DB.prepare(
      "INSERT INTO license_challenges(id,challenge_hash,device_id,action,created_at,expires_at,consumed_at) VALUES(?,?,?,?,?,?,NULL)"
    ).bind(uuid(), await sha256(challenge), b.deviceId, b.action, t, t + 180).run();
  } catch (e) {
    console.error("challenge-db-insert-failed", JSON.stringify({
      action: b.action,
      error: String(e?.message || e),
      stack: e?.stack || null
    }));
    throw e;
  }
  return json({ ok: true, challenge, expiresAt: t + 180 });
}

async function consumeAndVerifyChallenge(env, b, action, publicKeyB64) {
  const officialIPA = await officialBuildForHash(env, b.buildHash);
  if (!officialIPA) return "official_ipa_required";
  const ipaUnavailable = officialIPAModeError(officialIPA);
  if (ipaUnavailable) return ipaUnavailable.error;
  if (typeof b.challenge !== "string" || !b.challenge ||
      typeof b.signature !== "string" || !b.signature) return "missing_challenge_or_signature";
  if (typeof publicKeyB64 !== "string" || !publicKeyB64) return "missing_public_key";

  let keyBytes; let signature;
  try { keyBytes = fromB64(publicKeyB64); } catch { return "invalid_public_key_base64"; }
  try { signature = fromB64(b.signature); } catch { return "invalid_signature_base64"; }

  if (keyBytes.length === 64) {
    const u = new Uint8Array(65);
    u[0] = 0x04; u.set(keyBytes, 1);
    keyBytes = u;
  } else if (keyBytes.length === 65) {
    if (keyBytes[0] !== 0x04) return `invalid_public_key_prefix_${keyBytes[0]}`;
  } else {
    return `invalid_public_key_length_${keyBytes.length}`;
  }
  if (signature.length !== 64) return `invalid_signature_length_${signature.length}`;

  const challengeHash = await sha256(b.challenge);
  const row = await env.DB.prepare(
    "SELECT * FROM license_challenges WHERE challenge_hash=? AND device_id=? AND action=?"
  ).bind(challengeHash, b.deviceId, action).first();
  if (!row) return "challenge_not_found_or_wrong_device_action";
  if (row.consumed_at !== null && row.consumed_at !== undefined) return "challenge_already_used";
  if (Number(row.expires_at) < now()) return "challenge_expired";

  const patchAction = action === "patch_download" || action === "patch_apply";
  const replacementAction = action === "replacement_download" || action === "replacement_apply";
  if (patchAction && (typeof b.patchId !== "string" || !b.patchId.trim() || b.patchId.length > 128)) return "patch_id_required";
  if (replacementAction && (typeof b.replacementFileId !== "string" || !b.replacementFileId.trim() || b.replacementFileId.length > 128)) return "replacement_file_id_required";
  const binding = patchAction ? `\n${b.patchId}` : (replacementAction ? `\n${b.replacementFileId}` : "");
  const message = `${b.challenge}\n${action}\n${b.deviceId}\n${b.licenseKey}\n${b.buildHash}${binding}`;
  let verified = false;
  try {
    const key = await crypto.subtle.importKey("raw", keyBytes, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    verified = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, signature, encoder.encode(message));
  } catch (e) {
    console.error("license-signature-import-or-verify-error", String(e));
    return "signature_verification_error";
  }
  if (!verified) return "signature_invalid";

  const consumed = await env.DB.prepare(
    "UPDATE license_challenges SET consumed_at=? WHERE id=? AND consumed_at IS NULL AND expires_at>=?"
  ).bind(now(), row.id, now()).run();
  if ((consumed.meta?.changes || 0) !== 1) return "challenge_consumption_failed";
  return null;
}

// ---------- Device register / verify ----------

async function registerDevice(req, env) {
  const b = await body(req);
  if (!b || !validDeviceId(b.deviceId) || !validLicenseKey(b.licenseKey) || typeof b.publicKey !== "string") {
    return json({ ok: false, error: "invalid_request" }, 400);
  }
  const keyHash = await sha256(b.licenseKey);
  const license = await env.DB.prepare("SELECT * FROM licenses WHERE key_hash=?").bind(keyHash).first();
  if (!license || license.status !== "active") return json({ ok: false, error: "license_invalid" }, 403);
  if (license.expires_at && license.expires_at < now()) return json({ ok: false, error: "license_expired" }, 403);

  const challengeError = await consumeAndVerifyChallenge(env, b, "register", b.publicKey);
  if (challengeError) return json({ ok: false, error: challengeError }, 403);

  const existing = await env.DB.prepare("SELECT * FROM devices WHERE id=?").bind(b.deviceId).first();
  if (existing && existing.license_id !== license.id) return json({ ok: false, error: "device_already_bound" }, 403);
  if (existing?.status === "blocked") return json({ ok: false, error: "device_blocked" }, 403);
  if (existing?.public_key && existing.public_key !== b.publicKey) return json({ ok: false, error: "device_key_mismatch" }, 403);

  const t = now();
  if (!existing) {
    // Enforce the cap in the INSERT statement itself. A separate COUNT then
    // INSERT permits two concurrent registrations to both pass the old limit.
    const inserted = await env.DB.prepare(
      "INSERT INTO devices(id,license_id,status,app_version,first_seen,last_seen,public_key) " +
      "SELECT ?,?,'active',?,?,?,? WHERE " +
      "(SELECT COUNT(*) FROM devices WHERE license_id=? AND status='active') < ?"
    ).bind(b.deviceId, license.id, String(b.appVersion || "").slice(0, 40), t, t, b.publicKey, license.id, Math.max(1, Number(license.max_devices) || 1)).run();
    if ((inserted.meta?.changes || 0) !== 1) {
      return json({ ok: false, error: "device_limit_reached" }, 403);
    }
  } else {
    await env.DB.prepare(
      "UPDATE devices SET last_seen=?,app_version=?,public_key=COALESCE(public_key,?) WHERE id=? AND license_id=?"
    ).bind(t, String(b.appVersion || "").slice(0, 40), b.publicKey, b.deviceId, license.id).run();
  }

  return signLicenseResponse(env, { ok: true, status: "active", expiresAt: license.expires_at, label: license.label, deviceId: b.deviceId, buildHash: String(b.buildHash || "").toLowerCase(), issuedAt: now() });
}

async function verifyDevice(req, env) {
  const b = await body(req);
  if (!b || !validDeviceId(b.deviceId) || !validLicenseKey(b.licenseKey)) {
    return json({ ok: false, error: "invalid_request" }, 400);
  }
  const keyHash = await sha256(b.licenseKey);
  const row = await env.DB.prepare(`
    SELECT l.id AS license_id, l.status AS license_status, l.label, l.expires_at,
           d.status AS device_status, d.public_key
    FROM licenses l JOIN devices d ON d.license_id=l.id
    WHERE l.key_hash=? AND d.id=?
  `).bind(keyHash, b.deviceId).first();
  if (!row) return json({ ok: false, error: "device_not_registered" }, 403);
  if (row.license_status !== "active") return json({ ok: false, error: "license_invalid" }, 403);
  if (row.expires_at && row.expires_at < now()) return json({ ok: false, error: "license_expired" }, 403);
  if (row.device_status !== "active") return json({ ok: false, error: "device_blocked" }, 403);
  if (!row.public_key) return json({ ok: false, error: "device_key_missing_reactivate" }, 403);

  const challengeError = await consumeAndVerifyChallenge(env, b, "verify", row.public_key);
  if (challengeError) return json({ ok: false, error: challengeError }, 403);

  await env.DB.prepare("UPDATE devices SET last_seen=?,app_version=? WHERE id=?")
    .bind(now(), String(b.appVersion || "").slice(0, 40), b.deviceId).run();
  return signLicenseResponse(env, { ok: true, status: "active", expiresAt: row.expires_at, label: row.label, deviceId: b.deviceId, buildHash: String(b.buildHash || "").toLowerCase(), issuedAt: now() });
}

// ---------- GitHub Release Store ----------

function ghRepo(env) {
  const repo = env.GITHUB_REPO || "tiendatpronhubacho/Top1-Make";
  if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repo)) throw new Error("invalid_github_repo");
  return repo;
}

async function ghHeaders(env, accept = "application/vnd.github+json") {
  if (!env.GITHUB_TOKEN) throw new Error("github_token_missing");
  return {
    "Authorization": `Bearer ${env.GITHUB_TOKEN}`,
    "Accept": accept,
    "X-GitHub-Api-Version": "2022-11-28",
    "User-Agent": "IPA-License-Worker"
  };
}

async function ghCreateRelease(env, tag, name, bodyText) {
  const r = await fetch(`https://api.github.com/repos/${ghRepo(env)}/releases`, {
    method: "POST",
    headers: { ...(await ghHeaders(env)), "Content-Type": "application/json" },
    body: JSON.stringify({ tag_name: tag, name, body: bodyText || name, draft: false, prerelease: false })
  });
  if (!r.ok) throw new Error(`gh_create_release_${r.status}:${await r.text()}`);
  return r.json();
}

async function ghUploadAsset(env, uploadUrlTemplate, filename, bytes, contentType) {
  const base = uploadUrlTemplate.split("{")[0];
  const url = `${base}?name=${encodeURIComponent(filename)}`;
  const r = await fetch(url, {
    method: "POST",
    headers: {
      ...(await ghHeaders(env)),
      "Content-Type": contentType || "application/octet-stream",
      "Content-Length": String(bytes.byteLength)
    },
    body: bytes
  });
  if (!r.ok) throw new Error(`gh_upload_${r.status}:${await r.text()}`);
  return r.json();
}

async function ghDownloadAsset(env, assetId) {
  const r = await fetch(`https://api.github.com/repos/${ghRepo(env)}/releases/assets/${assetId}`, {
    method: "GET",
    headers: await ghHeaders(env, "application/octet-stream"),
    redirect: "follow"
  });
  if (!r.ok) throw new Error(`gh_download_${r.status}`);
  return r;
}

async function ghDeleteAsset(env, assetId) {
  try {
    const r = await fetch(`https://api.github.com/repos/${ghRepo(env)}/releases/assets/${assetId}`, {
      method: "DELETE",
      headers: await ghHeaders(env)
    });
    return r.ok || r.status === 404;
  } catch {
    return false;
  }
}

async function ghDeleteRelease(env, releaseId) {
  try {
    const r = await fetch(`https://api.github.com/repos/${ghRepo(env)}/releases/${releaseId}`, {
      method: "DELETE",
      headers: await ghHeaders(env)
    });
    return r.ok || r.status === 404;
  } catch {
    return false;
  }
}

// ---------- Download tickets ----------

async function mintDownloadTicket(env, deviceId, licenseId, patchId) {
  const ticket = b64url(crypto.getRandomValues(new Uint8Array(32)));
  const t = now();
  await env.DB.prepare(
    "INSERT INTO download_tickets(id,ticket_hash,device_id,license_id,patch_id,expires_at,consumed_at,created_at) VALUES(?,?,?,?,?,?,NULL,?)"
  ).bind(uuid(), await sha256(ticket), deviceId, licenseId, patchId, t + 120, t).run();
  return { ticket, expiresAt: t + 120 };
}

async function consumeDownloadTicketAtomic(env, ticketId) {
  const consumed = await env.DB.prepare(
    "UPDATE download_tickets SET consumed_at=? WHERE id=? AND consumed_at IS NULL AND expires_at>=?"
  ).bind(now(), ticketId, now()).run();
  return (consumed.meta?.changes || 0) === 1;
}

async function rollbackDownloadTicket(env, ticketId) {
  await env.DB.prepare(
    "UPDATE download_tickets SET consumed_at=NULL WHERE id=? AND expires_at>=?"
  ).bind(ticketId, now()).run();
}

// ---------- Public patch API ----------

let patchManifestSigningKeyPromise;

async function signPayload(env, payload) {
  if (typeof env.PATCH_MANIFEST_PRIVATE_KEY !== "string" || !env.PATCH_MANIFEST_PRIVATE_KEY) {
    throw new Error("response_signing_key_missing");
  }
  if (!patchManifestSigningKeyPromise) {
    patchManifestSigningKeyPromise = crypto.subtle.importKey(
      "pkcs8",
      fromB64(env.PATCH_MANIFEST_PRIVATE_KEY),
      { name: "Ed25519" },
      false,
      ["sign"]
    ).catch(error => {
      patchManifestSigningKeyPromise = null;
      throw error;
    });
  }
  const key = await patchManifestSigningKeyPromise;
  const signedPayload = encoder.encode(JSON.stringify(payload));
  const signature = new Uint8Array(await crypto.subtle.sign("Ed25519", key, signedPayload));
  return json({ ...payload, signedPayload: b64url(signedPayload), signature: b64url(signature) });
}

async function signPatchManifest(env, payload) {
  return signPayload(env, payload);
}

async function signLicenseResponse(env, payload) {
  return signPayload(env, payload);
}

async function listPatches(req, env) {
  const url = new URL(req.url);
  const target = url.searchParams.get("target") || "3106";
  const channel = url.searchParams.get("channel") || "stable";
  if (!["3105", "3106"].includes(target)) return json({ ok: false, error: "invalid_target" }, 400);
  if (!["stable", "beta", "dev"].includes(channel)) return json({ ok: false, error: "invalid_channel" }, 400);
  const buildHash = (url.searchParams.get("buildHash") || "").toLowerCase();
  const official = await officialBuildForHash(env, buildHash);
  if (!official) return json({ ok: false, error: "official_ipa_required" }, 403);
  const { results } = await env.DB.prepare(
    "SELECT id,name,version,channel,target,category,min_ios_version,max_ios_version,hardware_families,size_bytes,sha256,notes,created_at FROM patches WHERE active=1 AND target=? AND channel=? AND (EXISTS (SELECT 1 FROM patch_ipa_targets t WHERE t.patch_id=patches.id AND t.official_ipa_id=?) OR (NOT EXISTS (SELECT 1 FROM patch_ipa_targets t WHERE t.patch_id=patches.id) AND official_ipa_id IS NULL)) ORDER BY created_at DESC LIMIT 50"
  ).bind(target, channel, official.id).all();

  const manifestPatches = (results || []).map(row => {
    let families = ["all"];
    try {
      const parsed = JSON.parse(row.hardware_families || '["all"]');
      if (Array.isArray(parsed) && parsed.every(value => typeof value === "string")) families = parsed;
    } catch {}
    return { ...row, min_ios_version: row.min_ios_version || "16.0", max_ios_version: row.max_ios_version || null, hardware_families: families };
  });

  try {
    return await signPatchManifest(env, { ok: true, patches: manifestPatches });
  } catch (error) {
    console.error("patch-manifest-signing-failed", String(error));
    return json({ ok: false, error: "manifest_signing_unavailable" }, 503);
  }
}

async function authorizeDownload(req, env) {
  const b = await body(req);
  if (!b || !validDeviceId(b.deviceId) || !validLicenseKey(b.licenseKey) ||
      typeof b.patchId !== "string" || !b.patchId.trim() || b.patchId.length > 128) {
    return json({ ok: false, error: "invalid_request" }, 400);
  }
  const keyHash = await sha256(b.licenseKey);
  const row = await env.DB.prepare(`
    SELECT l.id AS license_id, l.status AS license_status, l.expires_at,
           d.status AS device_status, d.public_key
    FROM licenses l JOIN devices d ON d.license_id=l.id
    WHERE l.key_hash=? AND d.id=?
  `).bind(keyHash, b.deviceId).first();
  if (!row) return json({ ok: false, error: "device_not_registered" }, 403);
  if (row.license_status !== "active") return json({ ok: false, error: "license_invalid" }, 403);
  if (row.expires_at && Number(row.expires_at) < now()) return json({ ok: false, error: "license_expired" }, 403);
  if (row.device_status !== "active") return json({ ok: false, error: "device_blocked" }, 403);
  if (!row.public_key) return json({ ok: false, error: "device_key_missing" }, 403);

  const patch = await env.DB.prepare("SELECT * FROM patches WHERE id=? AND active=1").bind(b.patchId).first();
  if (!patch) return json({ ok: false, error: "patch_not_found" }, 404);

  const official = await officialBuildForHash(env, b.buildHash);
  if (!official) {
    return json({ ok: false, error: "patch_not_for_this_ipa" }, 403);
  }
  const assignment = await env.DB.prepare(`
    SELECT 1 AS assigned FROM patches
    WHERE id=? AND active=1 AND (
      EXISTS (SELECT 1 FROM patch_ipa_targets t WHERE t.patch_id=patches.id AND t.official_ipa_id=?)
      OR (NOT EXISTS (SELECT 1 FROM patch_ipa_targets t WHERE t.patch_id=patches.id) AND official_ipa_id IS NULL)
    )
    LIMIT 1
  `).bind(patch.id, official.id).first();
  if (!assignment) {
    return json({ ok: false, error: "patch_not_for_this_ipa" }, 403);
  }

  // Consume the one-time challenge only after all non-cryptographic eligibility
  // checks pass, so a disabled or misassigned Patch does not waste a valid challenge.
  const challengeError = await consumeAndVerifyChallenge(env, b, "patch_download", row.public_key);
  if (challengeError) return json({ ok: false, error: challengeError }, 403);

  const { ticket, expiresAt } = await mintDownloadTicket(env, b.deviceId, row.license_id, patch.id);
  return json({
    ok: true,
    ticket,
    ticketExpiresAt: expiresAt,
    patch: {
      id: patch.id,
      name: patch.name,
      version: patch.version,
      size: patch.size_bytes,
      sha256: patch.sha256
    }
  });
}

async function downloadPatch(req, env) {
  const url = new URL(req.url);
  const ticket = req.headers.get("X-Download-Ticket") || url.searchParams.get("ticket") || "";
  const deviceId = req.headers.get("X-Device-Id") || url.searchParams.get("deviceId") || "";

  if (!validDeviceId(deviceId)) return json({ ok: false, error: "invalid_device" }, 400);
  if (typeof ticket !== "string" || ticket.length < 20) return json({ ok: false, error: "invalid_ticket" }, 400);

  const ticketHash = await sha256(ticket);
  const peek = await env.DB.prepare(
    "SELECT * FROM download_tickets WHERE ticket_hash=? AND device_id=?"
  ).bind(ticketHash, deviceId).first();
  if (!peek) return json({ ok: false, error: "ticket_not_found" }, 403);
  if (peek.consumed_at) return json({ ok: false, error: "ticket_already_used" }, 403);
  if (Number(peek.expires_at) < now()) return json({ ok: false, error: "ticket_expired" }, 403);

  const live = await env.DB.prepare(`
    SELECT l.status AS license_status, l.expires_at, d.status AS device_status
    FROM licenses l JOIN devices d ON d.license_id = l.id
    WHERE l.id=? AND d.id=?
  `).bind(peek.license_id, deviceId).first();
  if (!live) return json({ ok: false, error: "license_or_device_missing" }, 403);
  if (live.license_status !== "active") return json({ ok: false, error: "license_revoked" }, 403);
  if (live.expires_at && Number(live.expires_at) < now()) return json({ ok: false, error: "license_expired" }, 403);
  if (live.device_status !== "active") return json({ ok: false, error: "device_blocked" }, 403);

  const patch = await env.DB.prepare("SELECT * FROM patches WHERE id=? AND active=1").bind(peek.patch_id).first();
  if (!patch) return json({ ok: false, error: "patch_not_found" }, 404);

  // FIX #4 (Trung bình): claim the ticket atomically (prevents double-download
  // races), but roll the claim back if any step of the actual download+verify
  // fails, so a transient GitHub / integrity failure doesn't burn the ticket.
  const consumed = await consumeDownloadTicketAtomic(env, peek.id);
  if (!consumed) return json({ ok: false, error: "ticket_consume_failed" }, 403);

  let gh;
  try {
    gh = await ghDownloadAsset(env, patch.asset_id);
  } catch (e) {
    await rollbackDownloadTicket(env, peek.id);
    return json({ ok: false, error: "github_download_failed", detail: String(e) }, 502);
  }

  let bytes;
  try {
    bytes = new Uint8Array(await gh.arrayBuffer());
  } catch (e) {
    await rollbackDownloadTicket(env, peek.id);
    console.error("patch-download-body-read-failed", String(e?.message || e));
    return json({ ok: false, error: "github_download_read_failed" }, 502);
  }

  if (bytes.byteLength !== Number(patch.size_bytes)) {
    console.error("patch-size-mismatch", JSON.stringify({
      patchId: patch.id, expected: patch.size_bytes, actual: bytes.byteLength
    }));
    await rollbackDownloadTicket(env, peek.id);
    return json({
      ok: false, error: "patch_integrity_size_mismatch",
      expected: patch.size_bytes, actual: bytes.byteLength
    }, 502);
  }

  let actualHash;
  try {
    actualHash = await sha256(bytes);
  } catch (e) {
    await rollbackDownloadTicket(env, peek.id);
    console.error("patch-download-hash-failed", String(e?.message || e));
    return json({ ok: false, error: "patch_integrity_check_failed" }, 502);
  }
  if (actualHash !== patch.sha256) {
    console.error("patch-sha256-mismatch", JSON.stringify({
      patchId: patch.id, expected: patch.sha256, actual: actualHash
    }));
    await rollbackDownloadTicket(env, peek.id);
    return json({
      ok: false, error: "patch_integrity_sha256_mismatch",
      expected: patch.sha256, actual: actualHash
    }, 502);
  }

  await env.DB.prepare("UPDATE devices SET last_seen=? WHERE id=?").bind(now(), deviceId).run();

  const h = new Headers();
  h.set("content-type", "application/octet-stream");
  h.set("content-length", String(bytes.byteLength));
  h.set("content-disposition", `attachment; filename="${String(patch.asset_name).replace(/"/g, "")}"`);
  h.set("x-patch-id", patch.id);
  h.set("x-patch-sha256", patch.sha256);
  h.set("x-patch-version", patch.version);
  h.set("x-patch-size", String(bytes.byteLength));
  h.set("cache-control", "no-store");
  h.set("referrer-policy", "no-referrer");
  return new Response(bytes, { status: 200, headers: h });
}

// ---------- Admin: patch manager ----------


async function listReplacementFiles(req, env) {
  const url = new URL(req.url);
  const bundleId = String(url.searchParams.get('bundleId') || '').trim();
  const buildHash = String(url.searchParams.get('buildHash') || '').toLowerCase();
  if (!/^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$/.test(bundleId)) return json({ ok:false,error:'invalid_bundle_id' },400);
  const official = await officialBuildForHash(env,buildHash);
  if (!official) return json({ ok:false,error:'official_ipa_required' },403);
  const { results } = await env.DB.prepare("SELECT id,name,bundle_id,relative_path,asset_name,size_bytes,sha256,created_at FROM replacement_files WHERE active=1 AND bundle_id=? AND official_ipa_id=? ORDER BY created_at DESC LIMIT 100").bind(bundleId,official.id).all();
  return json({ ok:true,files:results || [] });
}
async function authorizeReplacementDownload(req, env) {
  const b = await body(req);
  if (!b || !validDeviceId(b.deviceId) || !validLicenseKey(b.licenseKey) ||
      typeof b.replacementFileId !== "string" || !b.replacementFileId.trim() ||
      b.replacementFileId.length > 128 || typeof b.bundleId !== "string" ||
      !b.bundleId.trim() || b.bundleId.length > 180) {
    return json({ ok: false, error: "invalid_request" }, 400);
  }

  const keyHash = await sha256(b.licenseKey);
  const row = await env.DB.prepare(`
    SELECT l.id AS license_id, l.status AS license_status, l.expires_at,
           d.status AS device_status, d.public_key
    FROM licenses l JOIN devices d ON d.license_id = l.id
    WHERE l.key_hash = ? AND d.id = ?
  `).bind(keyHash, b.deviceId).first();
  if (!row) return json({ ok: false, error: "device_not_registered" }, 403);
  if (row.license_status !== "active") return json({ ok: false, error: "license_invalid" }, 403);
  if (row.expires_at && Number(row.expires_at) < now()) return json({ ok: false, error: "license_expired" }, 403);
  if (row.device_status !== "active") return json({ ok: false, error: "device_blocked" }, 403);
  if (!row.public_key) return json({ ok: false, error: "device_key_missing" }, 403);

  const official = await officialBuildForHash(env, b.buildHash);
  if (!official) return json({ ok: false, error: "official_ipa_required" }, 403);
  const unavailable = officialIPAModeError(official);
  if (unavailable) return json(unavailable, 503);

  const file = await env.DB.prepare(`
    SELECT * FROM replacement_files
    WHERE id = ? AND active = 1 AND bundle_id = ? AND official_ipa_id = ?
  `).bind(b.replacementFileId, b.bundleId, official.id).first();
  if (!file) return json({ ok: false, error: "replacement_file_not_found" }, 404);

  const challengeError = await consumeAndVerifyChallenge(env, b, "replacement_download", row.public_key);
  if (challengeError) return json({ ok: false, error: challengeError }, 403);

  const minted = await mintDownloadTicket(env, b.deviceId, row.license_id, file.id);
  return json({
    ok: true,
    ticket: minted.ticket,
    ticketExpiresAt: minted.expiresAt,
    file: {
      id: file.id, name: file.name, bundleId: file.bundle_id,
      relativePath: file.relative_path, size: file.size_bytes, sha256: file.sha256
    }
  });
}
async function authorizeReplacementApply(req, env) {
  const b = await body(req);
  if (!b || !validDeviceId(b.deviceId) || !validLicenseKey(b.licenseKey) ||
      typeof b.replacementFileId !== "string" || !b.replacementFileId.trim() ||
      b.replacementFileId.length > 128 || typeof b.bundleId !== "string" ||
      !b.bundleId.trim() || b.bundleId.length > 180) {
    return json({ ok: false, error: "invalid_request" }, 400);
  }

  const keyHash = await sha256(b.licenseKey);
  const row = await env.DB.prepare(`
    SELECT l.id AS license_id, l.status AS license_status, l.expires_at,
           d.status AS device_status, d.public_key
    FROM licenses l JOIN devices d ON d.license_id = l.id
    WHERE l.key_hash = ? AND d.id = ?
  `).bind(keyHash, b.deviceId).first();
  if (!row) return json({ ok: false, error: "device_not_registered" }, 403);
  if (row.license_status !== "active") return json({ ok: false, error: "license_invalid" }, 403);
  if (row.expires_at && Number(row.expires_at) < now()) return json({ ok: false, error: "license_expired" }, 403);
  if (row.device_status !== "active") return json({ ok: false, error: "device_blocked" }, 403);
  if (!row.public_key) return json({ ok: false, error: "device_key_missing" }, 403);

  const official = await officialBuildForHash(env, b.buildHash);
  if (!official) return json({ ok: false, error: "official_ipa_required" }, 403);
  const unavailable = officialIPAModeError(official);
  if (unavailable) return json(unavailable, 503);

  const file = await env.DB.prepare(`
    SELECT id FROM replacement_files
    WHERE id = ? AND active = 1 AND bundle_id = ? AND official_ipa_id = ?
  `).bind(b.replacementFileId, b.bundleId, official.id).first();
  if (!file) return json({ ok: false, error: "replacement_file_not_found" }, 403);

  const challengeError = await consumeAndVerifyChallenge(env, b, "replacement_apply", row.public_key);
  if (challengeError) return json({ ok: false, error: challengeError }, 403);

  await env.DB.prepare("UPDATE devices SET last_seen=? WHERE id=?").bind(now(), b.deviceId).run();
  return json({
    ok: true, status: "active", action: "replacement_apply",
    replacementFileId: file.id, expiresAt: row.expires_at
  });
}
async function downloadReplacementFile(req,env) {
  const url=new URL(req.url);
  const ticket=req.headers.get('X-Download-Ticket') || url.searchParams.get('ticket') || '';
  const deviceId=req.headers.get('X-Device-Id') || url.searchParams.get('deviceId') || '';
  if(!validDeviceId(deviceId)) return json({ok:false,error:'invalid_device'},400);
  if(typeof ticket!=='string' || ticket.length<20) return json({ok:false,error:'invalid_ticket'},400);
  const ticketHash=await sha256(ticket);
  const peek=await env.DB.prepare('SELECT * FROM download_tickets WHERE ticket_hash=? AND device_id=?').bind(ticketHash,deviceId).first();
  if(!peek || peek.consumed_at || Number(peek.expires_at)<now()) return json({ok:false,error:'invalid_or_expired_ticket'},403);
  const live=await env.DB.prepare("SELECT l.status AS license_status,l.expires_at,d.status AS device_status FROM licenses l JOIN devices d ON d.license_id=l.id WHERE l.id=? AND d.id=?").bind(peek.license_id,deviceId).first();
  if(!live || live.license_status!=='active' || (live.expires_at && Number(live.expires_at)<now()) || live.device_status!=='active') return json({ok:false,error:'license_or_device_invalid'},403);
  const file=await env.DB.prepare('SELECT * FROM replacement_files WHERE id=? AND active=1').bind(peek.patch_id).first();
  if(!file) return json({ok:false,error:'replacement_file_not_found'},404);
  if(!await consumeDownloadTicketAtomic(env,peek.id)) return json({ok:false,error:'ticket_consume_failed'},403);
  let gh; try { gh=await ghDownloadAsset(env,file.asset_id); } catch(e) { await rollbackDownloadTicket(env,peek.id); return json({ok:false,error:'github_download_failed',detail:String(e)},502); }
  let bytes;
  try {
    bytes = new Uint8Array(await gh.arrayBuffer());
    const actualHash = await sha256(bytes);
    if (bytes.byteLength !== Number(file.size_bytes) || actualHash !== file.sha256) {
      await rollbackDownloadTicket(env, peek.id);
      return json({ ok: false, error: "replacement_integrity_check_failed" }, 502);
    }
  } catch (e) {
    await rollbackDownloadTicket(env, peek.id);
    console.error("replacement-download-read-or-hash-failed", String(e?.message || e));
    return json({ ok: false, error: "replacement_download_read_failed" }, 502);
  }
  await env.DB.prepare('UPDATE devices SET last_seen=? WHERE id=?').bind(now(),deviceId).run();
  const headers=new Headers(); headers.set('content-type','application/octet-stream'); headers.set('content-length',String(bytes.byteLength));
  headers.set('content-disposition','attachment; filename="'+String(file.asset_name).replace(/"/g,'')+'"');
  headers.set('x-replacement-file-id',file.id); headers.set('x-replacement-sha256',file.sha256); headers.set('cache-control','no-store'); headers.set('referrer-policy','no-referrer');
  return new Response(bytes,{status:200,headers});
}
async function adminGetOfficialIPA(env) {
  const { results } = await env.DB.prepare("SELECT id,file_name,info_plist_path,info_plist_sha256,build_id_sha256,info_plist_size,ipa_size,active,mode,mode_message,created_at FROM official_ipa_builds ORDER BY created_at DESC LIMIT 50").all();
  const approved = results.filter(x => Number(x.active) === 1);
  return json({ officialIPA: approved[0] || null, officialIPAs: approved, history: results });
}

async function adminSetOfficialIPAMode(req, env, officialIPAId) {
  const id = String(officialIPAId || "").trim();
  const b = await body(req);
  const mode = String(b?.mode || "");
  if (!id || id.length > 80) return json({ error: "official_ipa_selection_required" }, 400);
  if (!["normal", "locked", "maintenance"].includes(mode)) return json({ error: "invalid_ipa_mode" }, 400);
  const existing = await env.DB.prepare("SELECT id,file_name FROM official_ipa_builds WHERE id=? AND active=1").bind(id).first();
  if (!existing) return json({ error: "official_ipa_not_found" }, 404);
  const fallback = mode === "locked"
    ? "Phiên bản IPA này đã bị khóa. Vui lòng liên hệ quản trị viên."
    : mode === "maintenance"
      ? "Phiên bản IPA này đang bảo trì. Vui lòng thử lại sau."
      : null;
  const message = mode === "normal" ? null : String(b?.message || fallback).trim().slice(0, 240) || fallback;
  await env.DB.prepare("UPDATE official_ipa_builds SET mode=?,mode_message=? WHERE id=? AND active=1").bind(mode, message, id).run();
  return json({ ok: true, id, fileName: existing.file_name, mode, message });
}

async function adminUploadOfficialIPA(req, env) {
  const url = new URL(req.url);
  const fileName = (url.searchParams.get("filename") || "official.ipa").trim().slice(0, 180);
  if (!/\.ipa$/i.test(fileName)) return json({ error: "file_must_be_ipa" }, 400);
  const metadataOnly = req.headers.get("X-IPA-Metadata") === "1";
  const declared = Number(req.headers.get("content-length") || 0);
  const maxBody = metadataOnly ? 4 * 1024 * 1024 : MAX_OFFICIAL_IPA_BYTES;
  if (declared && declared > maxBody) return json({ error: metadataOnly ? "info_plist_too_large" : "file_too_large_95mb", limit: maxBody }, 413);
  const bytes = new Uint8Array(await req.arrayBuffer());
  if (!bytes.byteLength) return json({ error: "empty_file" }, 400);
  if (bytes.byteLength > maxBody) return json({ error: metadataOnly ? "info_plist_too_large" : "file_too_large_95mb", limit: maxBody }, 413);
  let info;
  try {
    if (metadataOnly) {
      const infoPath = req.headers.get("X-IPA-Info-Path") || "client-extracted/Info.plist";
      info = { path: /^Payload\/[^/]+\.app\/Info\.plist$/.test(infoPath) ? infoPath : "client-extracted/Info.plist", bytes };
    } else {
      info = await extractIPAInfoPlist(bytes);
    }
  } catch (e) {
    console.error("official-ipa-parse-failed", String(e?.message || e));
    return json({ error: "ipa_parse_failed", detail: String(e?.message || e) }, 422);
  }
  const originalIPASize = metadataOnly ? Number(req.headers.get("X-IPA-Original-Size") || 0) : bytes.byteLength;
  if (!Number.isSafeInteger(originalIPASize) || originalIPASize < 1 || originalIPASize > MAX_OFFICIAL_IPA_BYTES) {
    return json({ error: "invalid_original_ipa_size" }, 400);
  }
  const digest = await sha256(info.bytes);
  // The build ID is stored as a prefixed ASCII value so it survives both XML
  // and binary plist serialization, including ordinary code re-signing.
  const plistText = new TextDecoder("latin1").decode(info.bytes);
  const buildIdMatch = plistText.match(/TIENDAT-OFFICIAL-BUILD-ID:([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/i);
  const buildIdHash = buildIdMatch ? await sha256(buildIdMatch[1].toLowerCase()) : null;
  const existing = await env.DB.prepare(
    "SELECT id FROM official_ipa_builds WHERE active=1 AND (info_plist_sha256=? OR (? IS NOT NULL AND build_id_sha256=?)) ORDER BY created_at DESC LIMIT 1"
  ).bind(digest, buildIdHash, buildIdHash).first();
  if (existing) {
    await env.DB.prepare(
      "UPDATE official_ipa_builds SET file_name=?,info_plist_path=?,info_plist_sha256=?,build_id_sha256=COALESCE(?,build_id_sha256),info_plist_size=?,ipa_size=?,created_at=? WHERE id=?"
    ).bind(fileName, info.path, digest, buildIdHash, info.bytes.byteLength, originalIPASize, now(), existing.id).run();
    return json({ ok: true, id: existing.id, fileName, infoPlistPath: info.path, infoPlistSHA256: digest, buildIdSHA256: buildIdHash, infoPlistSize: info.bytes.byteLength, ipaSize: originalIPASize, alreadyApproved: true });
  }
  const id = uuid();
  await env.DB.prepare("INSERT INTO official_ipa_builds(id,file_name,info_plist_path,info_plist_sha256,build_id_sha256,info_plist_size,ipa_size,active,created_at) VALUES(?,?,?,?,?,?,?,1,?)")
    .bind(id, fileName, info.path, digest, buildIdHash, info.bytes.byteLength, originalIPASize, now()).run();
  return json({ ok: true, id, fileName, infoPlistPath: info.path, infoPlistSHA256: digest, buildIdSHA256: buildIdHash, infoPlistSize: info.bytes.byteLength, ipaSize: originalIPASize });
}

async function adminDisableOfficialIPA(env) {
  await env.DB.prepare("UPDATE official_ipa_builds SET active=0 WHERE active=1").run();
  return json({ ok: true, active: false });
}

async function adminDeleteOfficialIPA(env, officialIPAId) {
  const id = String(officialIPAId || "").trim();
  if (!id || id.length > 80) return json({ error: "official_ipa_selection_required" }, 400);
  const existing = await env.DB.prepare(
    "SELECT id,file_name FROM official_ipa_builds WHERE id=? AND active=1"
  ).bind(id).first();
  if (!existing) return json({ error: "official_ipa_not_found" }, 404);
  // Soft-delete: remove from the approved whitelist while preserving audit history.
  await env.DB.prepare(
    "UPDATE official_ipa_builds SET active=0 WHERE id=? AND active=1"
  ).bind(id).run();
  return json({ ok: true, deleted: true, id, fileName: existing.file_name });
}

async function adminListPatches(env) {
  const { results } = await env.DB.prepare(`
    SELECT p.*,o.file_name AS official_ipa_file_name,
      (SELECT GROUP_CONCAT(t.official_ipa_id, ',') FROM patch_ipa_targets t WHERE t.patch_id=p.id) AS assigned_ipa_ids
    FROM patches p LEFT JOIN official_ipa_builds o ON o.id=p.official_ipa_id
    ORDER BY p.created_at DESC LIMIT 200
  `).all();
  const patches = (results || []).map(row => {
    let families = ["all"];
    try {
      const parsed = JSON.parse(row.hardware_families || '["all"]');
      if (Array.isArray(parsed) && parsed.every(value => typeof value === "string")) families = parsed;
    } catch {}
    return { ...row, min_ios_version: row.min_ios_version || "16.0", max_ios_version: row.max_ios_version || null, hardware_families: families };
  });
  return json({ patches });
}

function parsePatchIOSVersion(value) {
  const text = String(value || "").trim();
  if (!/^\d{1,2}\.\d{1,2}(?:\.\d{1,2})?$/.test(text)) return null;
  return text.split(".").map(Number);
}

function comparePatchIOSVersions(left, right) {
  for (let index = 0; index < 3; index++) {
    const a = left[index] || 0;
    const b = right[index] || 0;
    if (a !== b) return a < b ? -1 : 1;
  }
  return 0;
}

function normalizePatchCompatibility(minRaw, maxRaw, familiesRaw) {
  const minText = String(minRaw || "16.0").trim();
  const maxText = String(maxRaw || "").trim();
  const min = parsePatchIOSVersion(minText);
  const max = maxText ? parsePatchIOSVersion(maxText) : null;
  if (!min || (maxText && !max) || (max && comparePatchIOSVersions(min, max) > 0)) return null;

  const raw = Array.isArray(familiesRaw) ? familiesRaw.join("|") : String(familiesRaw || "all");
  const families = [...new Set(raw.split("|").map(value => value.trim()).filter(Boolean))];
  if (!families.length || families.length > 24) return null;
  const valid = families.every(value =>
    ["all", "iphone", "ipad", "a10"].includes(value.toLowerCase()) ||
    /^(iphone|ipad)\d{1,2},\d{1,2}$/i.test(value)
  );
  if (!valid || (families.some(value => value.toLowerCase() === "all") && families.length !== 1)) return null;
  return { minIOSVersion: minText, maxIOSVersion: maxText || null, hardwareFamilies: families };
}

async function adminUpdatePatchCompatibility(req, env, patchId) {
  const b = await body(req);
  const compatibility = normalizePatchCompatibility(b?.minIOSVersion, b?.maxIOSVersion, b?.hardwareFamilies);
  if (!compatibility) return json({ error: "invalid_patch_compatibility" }, 400);
  const result = await env.DB.prepare(
    "UPDATE patches SET min_ios_version=?,max_ios_version=?,hardware_families=? WHERE id=?"
  ).bind(compatibility.minIOSVersion, compatibility.maxIOSVersion, JSON.stringify(compatibility.hardwareFamilies), patchId).run();
  if (Number(result?.meta?.changes || 0) !== 1) return json({ error: "patch_not_found" }, 404);
  return json({ ok: true, patchId, ...compatibility });
}

async function adminAssignPatchToIPA(req, env, patchId) {
  const b = await body(req);
  const officialIPAId = String(b?.officialIPAId || "").trim();
  if (!officialIPAId) return json({ error: "official_ipa_selection_required" }, 400);
  const patch = await env.DB.prepare("SELECT id,official_ipa_id FROM patches WHERE id=?").bind(patchId).first();
  if (!patch) return json({ error: "patch_not_found" }, 404);
  const ipa = await env.DB.prepare("SELECT id FROM official_ipa_builds WHERE id=? AND active=1").bind(officialIPAId).first();
  if (!ipa) return json({ error: "selected_official_ipa_not_approved" }, 400);
  if (patch.official_ipa_id) await env.DB.prepare("INSERT OR IGNORE INTO patch_ipa_targets(patch_id,official_ipa_id,created_at) VALUES(?,?,?)").bind(patch.id,patch.official_ipa_id,now()).run();
  await env.DB.prepare("INSERT OR IGNORE INTO patch_ipa_targets(patch_id,official_ipa_id,created_at) VALUES(?,?,?)").bind(patch.id,officialIPAId,now()).run();
  return json({ ok: true, patchId, officialIPAId });
}

async function adminUploadPatch(req, env) {
  const url = new URL(req.url);
  const name = (url.searchParams.get("name") || "").trim().slice(0, 120);
  const version = (url.searchParams.get("version") || "").trim().slice(0, 40);
  const channel = (url.searchParams.get("channel") || "stable").trim();
  const target = (url.searchParams.get("target") || "3106").trim();
  const category = (url.searchParams.get("category") || "mod").trim().toLowerCase();
  const notes = (url.searchParams.get("notes") || "").slice(0, 500);
  const filename = (url.searchParams.get("filename") || "").trim();
  const officialIPAId = (url.searchParams.get("officialIPAId") || "").trim();
  const compatibility = normalizePatchCompatibility(
    url.searchParams.get("minIOSVersion") || "16.0",
    url.searchParams.get("maxIOSVersion") || "",
    url.searchParams.get("hardwareFamilies") || "all"
  );

  if (!name || !version) return json({ error: "name_and_version_required" }, 400);
  if (!compatibility) return json({ error: "invalid_patch_compatibility" }, 400);
  if (!officialIPAId) return json({ error: "official_ipa_selection_required" }, 400);
  const selectedIPA = await env.DB.prepare("SELECT id FROM official_ipa_builds WHERE id=? AND active=1").bind(officialIPAId).first();
  if (!selectedIPA) return json({ error: "selected_official_ipa_not_approved" }, 400);
  if (!["stable", "beta", "dev"].includes(channel)) return json({ error: "invalid_channel" }, 400);
  if (!["3105", "3106"].includes(target)) return json({ error: "invalid_target" }, 400);
  if (!["aim", "mod", "location"].includes(category)) return json({ error: "invalid_category" }, 400);
  if (!/\.(3105|3106)$/i.test(filename)) return json({ error: "filename_must_end_3105_or_3106" }, 400);

  // Exact patch name is the identity. Re-uploading the same name updates the
  // existing D1 row and preserves its ID, so installed app caches map to the
  // replacement instead of creating a second patch.
  const existing = await env.DB.prepare(
    "SELECT * FROM patches WHERE name=? ORDER BY created_at DESC LIMIT 1"
  ).bind(name).first();

  const declared = Number(req.headers.get("content-length") || 0);
  if (declared && declared > MAX_PATCH_BYTES) {
    return json({ error: "file_too_large_95mb", limit: MAX_PATCH_BYTES }, 413);
  }

  const arrayBuffer = await req.arrayBuffer();
  const bytes = new Uint8Array(arrayBuffer);
  if (bytes.byteLength === 0) return json({ error: "empty_file" }, 400);
  if (bytes.byteLength > MAX_PATCH_BYTES) {
    return json({ error: "file_too_large_95mb", limit: MAX_PATCH_BYTES }, 413);
  }

  const digest = await sha256(bytes);
  const tag = `patch-${target}-${version.replace(/[^A-Za-z0-9_.-]/g, "_")}-${Date.now()}`;

  let release, asset;
  try {
    release = await ghCreateRelease(env, tag, `Patch ${target} v${version}`, notes || name);
    try {
      asset = await ghUploadAsset(env, release.upload_url, filename, bytes, "application/octet-stream");
    } catch (e) {
      if (release?.id) await ghDeleteRelease(env, release.id).catch(() => {});
      throw e;
    }
  } catch (e) {
    console.error("PATCH_UPLOAD_GITHUB_ERROR", e?.stack || String(e));
    return json({
      ok: false,
      error: "github_upload_failed",
      detail: String(e?.message || e)
    }, 502);
  }

  const id = existing?.id || uuid();
  try {
    if (existing) {
      await env.DB.prepare(
        "UPDATE patches SET name=?,version=?,channel=?,target=?,category=?,min_ios_version=?,max_ios_version=?,hardware_families=?,release_tag=?,asset_id=?,asset_name=?,size_bytes=?,sha256=?,notes=?,official_ipa_id=?,active=1,created_at=? WHERE id=?"
      ).bind(
        name, version, channel, target, category,
        compatibility.minIOSVersion, compatibility.maxIOSVersion, JSON.stringify(compatibility.hardwareFamilies),
        tag, asset.id, asset.name, bytes.byteLength, digest, notes, officialIPAId, now(), id
      ).run();
    } else {
      await env.DB.prepare(
        "INSERT INTO patches(id,name,version,channel,target,category,min_ios_version,max_ios_version,hardware_families,release_tag,asset_id,asset_name,size_bytes,sha256,notes,official_ipa_id,active,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1,?)"
      ).bind(
        id, name, version, channel, target, category,
        compatibility.minIOSVersion, compatibility.maxIOSVersion, JSON.stringify(compatibility.hardwareFamilies),
        tag, asset.id, asset.name, bytes.byteLength, digest, notes, officialIPAId, now()
      ).run();
    }
  } catch (e) {
    // Roll back the new GitHub release if D1 could not commit the replacement.
    await ghDeleteRelease(env, release.id).catch(() => {});
    console.error("patch-db-upsert-failed", String(e));
    return json({ error: "db_upsert_failed", detail: String(e) }, 500);
  }

  // Keep every IPA association while adding the selected IPA for this upload.
  if (existing?.official_ipa_id) {
    await env.DB.prepare("INSERT OR IGNORE INTO patch_ipa_targets(patch_id,official_ipa_id,created_at) VALUES(?,?,?)")
      .bind(id, existing.official_ipa_id, now()).run();
  }
  await env.DB.prepare("INSERT OR IGNORE INTO patch_ipa_targets(patch_id,official_ipa_id,created_at) VALUES(?,?,?)")
    .bind(id, officialIPAId, now()).run();

  // The database now points at the new asset. Remove the old asset only after
  // the replacement is committed, and keep the stable patch ID unchanged.
  if (existing?.asset_id && Number(existing.asset_id) !== Number(asset.id)) {
    await ghDeleteAsset(env, existing.asset_id).catch(e => {
      console.error("old-patch-asset-cleanup-failed", String(e));
    });
  }

  // Older versions of the uploader may already have created multiple rows
  // with the same exact name. Keep the newest row's stable ID and remove
  // duplicate records so the app displays only one patch for that name.
  const duplicates = await env.DB.prepare(
    "SELECT id,asset_id FROM patches WHERE name=? AND id<>?"
  ).bind(name, id).all();
  const duplicateRows = duplicates.results || [];
  if (duplicateRows.length) {
    await env.DB.prepare(
      "DELETE FROM patches WHERE name=? AND id<>?"
    ).bind(name, id).run();
    for (const duplicate of duplicateRows) {
      if (duplicate.asset_id) {
        await ghDeleteAsset(env, duplicate.asset_id).catch(e => {
          console.error("duplicate-patch-asset-cleanup-failed", String(e));
        });
      }
    }
  }

  return json({
    ok: true,
    id,
    name,
    officialIPAId,
    replaced: Boolean(existing),
    sha256: digest,
    size: bytes.byteLength,
    tag,
    minIOSVersion: compatibility.minIOSVersion,
    maxIOSVersion: compatibility.maxIOSVersion,
    hardwareFamilies: compatibility.hardwareFamilies
  });
}


async function adminListReplacementFiles(env) {
  const { results } = await env.DB.prepare(
    "SELECT r.id,r.name,r.bundle_id,r.relative_path,r.asset_name,r.size_bytes,r.sha256,r.active,r.created_at,r.official_ipa_id,o.file_name AS official_ipa_file_name FROM replacement_files r LEFT JOIN official_ipa_builds o ON o.id=r.official_ipa_id ORDER BY r.created_at DESC LIMIT 300"
  ).all();
  return json({ ok: true, files: results || [] });
}

async function adminUploadReplacementFile(req, env) {
  const url = new URL(req.url);
  const name = String(url.searchParams.get("name") || "").trim().slice(0, 120);
  const bundleId = String(url.searchParams.get("bundleId") || "").trim().slice(0, 180);
  const relativePath = String(url.searchParams.get("relativePath") || "").trim().replace(/\\/g, "/");
  const officialIPAId = String(url.searchParams.get("officialIPAId") || "").trim();
  const filenameRaw = String(url.searchParams.get("filename") || "").trim();
  const filename = filenameRaw.replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 180);
  if (!name) return json({ error: "name_required" }, 400);
  if (!officialIPAId) return json({ error: "official_ipa_selection_required" }, 400);
  const selectedIPA = await env.DB.prepare("SELECT id FROM official_ipa_builds WHERE id=? AND active=1").bind(officialIPAId).first();
  if (!selectedIPA) return json({ error: "selected_official_ipa_not_approved" }, 400);
  if (!/^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$/.test(bundleId)) return json({ error: "invalid_bundle_id" }, 400);
  if (!relativePath || relativePath.startsWith("/") || relativePath.includes(":") ||
      relativePath.split("/").some(part => !part || part === "." || part === "..") ||
      relativePath.length > 500) return json({ error: "invalid_relative_path" }, 400);
  if (!filename || filename === "." || filename === "..") return json({ error: "invalid_filename" }, 400);
  const declared = Number(req.headers.get("content-length") || 0);
  if (declared && declared > MAX_PATCH_BYTES) return json({ error: "file_too_large_95mb", limit: MAX_PATCH_BYTES }, 413);
  const bytes = new Uint8Array(await req.arrayBuffer());
  if (!bytes.byteLength) return json({ error: "empty_file" }, 400);
  if (bytes.byteLength > MAX_PATCH_BYTES) return json({ error: "file_too_large_95mb", limit: MAX_PATCH_BYTES }, 413);

  const digest = await sha256(bytes);
  const id = uuid();
  const tag = "replacement-" + id;
  let release, asset;
  try {
    release = await ghCreateRelease(env, tag, "Replacement " + name, "App file replacement uploaded from authenticated Admin panel");
    try {
      asset = await ghUploadAsset(env, release.upload_url, filename, bytes, "application/octet-stream");
    } catch (e) {
      if (release?.id) await ghDeleteRelease(env, release.id).catch(() => {});
      throw e;
    }
  } catch (e) {
    console.error("REPLACEMENT_FILE_UPLOAD_ERROR", e?.stack || String(e));
    return json({ ok: false, error: "github_upload_failed", detail: String(e?.message || e) }, 502);
  }

  try {
    await env.DB.prepare(
      "INSERT INTO replacement_files(id,name,bundle_id,relative_path,release_tag,asset_id,asset_name,size_bytes,sha256,official_ipa_id,active,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,1,?)"
    ).bind(id, name, bundleId, relativePath, tag, asset.id, asset.name, bytes.byteLength, digest, officialIPAId, now()).run();
  } catch (e) {
    await ghDeleteAsset(env, asset.id).catch(() => {});
    await ghDeleteRelease(env, release.id).catch(() => {});
    console.error("replacement-file-db-insert-failed", String(e));
    return json({ error: "db_insert_failed", detail: String(e) }, 500);
  }
  return json({ ok: true, id, name, bundleId, relativePath, officialIPAId, filename: asset.name, size: bytes.byteLength, sha256: digest });
}

async function adminAssignReplacementFileToIPA(req, env, id) {
  const b = await body(req);
  const officialIPAId = String(b?.officialIPAId || "").trim();
  if (!officialIPAId) return json({ error: "official_ipa_selection_required" }, 400);
  const ipa = await env.DB.prepare("SELECT id FROM official_ipa_builds WHERE id=? AND active=1").bind(officialIPAId).first();
  if (!ipa) return json({ error: "selected_official_ipa_not_approved" }, 400);
  const result = await env.DB.prepare("UPDATE replacement_files SET official_ipa_id=? WHERE id=?").bind(officialIPAId, id).run();
  if ((result.meta?.changes || 0) === 0) return json({ error: "not_found" }, 404);
  return json({ ok: true, id, officialIPAId });
}

async function adminToggleReplacementFile(req, env, id) {
  const b = await body(req);
  const active = b?.active ? 1 : 0;
  const result = await env.DB.prepare("UPDATE replacement_files SET active=? WHERE id=?").bind(active, id).run();
  if ((result.meta?.changes || 0) === 0) return json({ error: "not_found" }, 404);
  return json({ ok: true, active });
}

async function adminDeleteReplacementFile(env, id) {
  const row = await env.DB.prepare("SELECT asset_id FROM replacement_files WHERE id=?").bind(id).first();
  if (!row) return json({ error: "not_found" }, 404);
  await env.DB.prepare("DELETE FROM replacement_files WHERE id=?").bind(id).run();
  await ghDeleteAsset(env, row.asset_id).catch(() => {});
  return json({ ok: true });
}

async function adminTogglePatch(req, env, patchId) {
  const b = await body(req);
  const active = b?.active ? 1 : 0;
  const r = await env.DB.prepare("UPDATE patches SET active=? WHERE id=?").bind(active, patchId).run();
  if ((r.meta?.changes || 0) === 0) return json({ error: "not_found" }, 404);
  return json({ ok: true, active });
}

async function adminDeletePatch(env, patchId) {
  const p = await env.DB.prepare("SELECT * FROM patches WHERE id=?").bind(patchId).first();
  if (!p) return json({ error: "not_found" }, 404);
  await ghDeleteAsset(env, p.asset_id).catch(() => {});
  await env.DB.prepare("DELETE FROM patches WHERE id=?").bind(patchId).run();
  return json({ ok: true });
}

// ---------- Patch apply (legacy, challenge-verified) ----------

async function authorizePatchApply(req, env) {
  const b = await body(req);
  if (!b || !validDeviceId(b.deviceId) || !validLicenseKey(b.licenseKey) ||
      typeof b.patchId !== "string" || !b.patchId.trim() || b.patchId.length > 128) {
    return json({ ok: false, error: "invalid_request" }, 400);
  }
  const keyHash = await sha256(b.licenseKey);
  const row = await env.DB.prepare(`
    SELECT l.id AS license_id, l.status AS license_status, l.expires_at,
           d.status AS device_status, d.public_key
    FROM licenses l JOIN devices d ON d.license_id = l.id
    WHERE l.key_hash=? AND d.id=?
  `).bind(keyHash, b.deviceId).first();
  if (!row) return json({ ok: false, error: "device_not_registered" }, 403);
  if (row.license_status !== "active") return json({ ok: false, error: "license_invalid" }, 403);
  if (row.expires_at && Number(row.expires_at) < now()) return json({ ok: false, error: "license_expired" }, 403);
  if (row.device_status !== "active") return json({ ok: false, error: "device_blocked" }, 403);
  if (!row.public_key) return json({ ok: false, error: "device_key_missing" }, 403);

  const official = await officialBuildForHash(env, b.buildHash);
  if (!official) return json({ ok: false, error: "official_ipa_required" }, 403);
  const ipaUnavailable = officialIPAModeError(official);
  if (ipaUnavailable) return json(ipaUnavailable, 503);
  const authorizedPatch = await env.DB.prepare(`
    SELECT id FROM patches
    WHERE id=? AND active=1 AND (
      EXISTS (SELECT 1 FROM patch_ipa_targets t WHERE t.patch_id=patches.id AND t.official_ipa_id=?)
      OR (NOT EXISTS (SELECT 1 FROM patch_ipa_targets t WHERE t.patch_id=patches.id) AND official_ipa_id IS NULL)
    )
  `).bind(b.patchId, official.id).first();
  if (!authorizedPatch) return json({ ok: false, error: "patch_not_enabled_for_ipa" }, 403);

  const challengeError = await consumeAndVerifyChallenge(env, b, "patch_apply", row.public_key);
  if (challengeError) return json({ ok: false, error: challengeError }, 403);

  await env.DB.prepare("UPDATE devices SET last_seen=? WHERE id=?").bind(now(), b.deviceId).run();
  return json({ ok: true, status: "active", action: "patch_apply", patchId: authorizedPatch?.id || null, expiresAt: row.expires_at });
}

// ---------- Admin: license endpoints ----------

async function adminGetDevices(req, env) {
  const url = new URL(req.url);
  const search = (url.searchParams.get("search") || "").trim().slice(0, 180);
  let query = `
    SELECT d.id AS device_id, d.status, d.app_version, d.first_seen, d.last_seen,
           d.license_id, l.label, l.status AS license_status, l.expires_at
    FROM devices d LEFT JOIN licenses l ON l.id=d.license_id
  `;
  const params = [];
  if (search) {
    query += " WHERE lower(d.id) LIKE ? OR lower(COALESCE(l.label,'')) LIKE ? OR lower(COALESCE(d.license_id,'')) LIKE ?";
    const like = "%" + search.toLowerCase() + "%";
    params.push(like, like, like);
    query += " ORDER BY CASE WHEN lower(d.id)=? THEN 0 ELSE 1 END, d.last_seen DESC LIMIT 500";
    params.push(search.toLowerCase());
  } else {
    query += " ORDER BY d.last_seen DESC LIMIT 500";
  }
  const { results } = await env.DB.prepare(query).bind(...params).all();
  return json({ devices: results, searched: !!search });
}

async function adminGetLicenses(req, env) {
  const url = new URL(req.url);
  const search = (url.searchParams.get("search") || "").trim().slice(0, 180);
  const status = url.searchParams.get("status") || "all";
  const exactHash = search ? await sha256(search) : "";
  const like = "%" + search.toLowerCase() + "%";

  let statusSQL = "";
  if (status === "active") statusSQL = " AND l.status='active' AND (l.expires_at IS NULL OR l.expires_at>=?)";
  else if (status === "blocked") statusSQL = " AND l.status='blocked'";
  else if (status === "expired") statusSQL = " AND l.status='active' AND l.expires_at IS NOT NULL AND l.expires_at<?";

  let query = `
    SELECT l.id,l.label,l.status,l.expires_at,l.max_devices,l.created_at,
      m.key_hint,m.key_ciphertext,
      (SELECT COUNT(*) FROM devices d WHERE d.license_id=l.id AND d.status='active') AS device_count,
      (SELECT COUNT(*) FROM devices d WHERE d.license_id=l.id) AS total_devices
    FROM licenses l
    LEFT JOIN license_metadata m ON m.license_id=l.id
    WHERE 1=1`;
  const params = [];
  if (search) {
    query += " AND (lower(COALESCE(l.label,'')) LIKE ? OR lower(l.id) LIKE ? OR lower(COALESCE(m.key_hint,'')) LIKE ? OR l.key_hash=?)";
    params.push(like, like, like, exactHash);
  }
  query += statusSQL + " ORDER BY l.created_at DESC LIMIT 500";
  if (status === "active") params.push(now());
  if (status === "expired") params.push(now());

  const { results } = await env.DB.prepare(query).bind(...params).all();

  // FIX A: lazy re-encrypt during read. If a row is v1 and v2 is configured,
  // decrypt, re-encrypt under v2, and persist back — asynchronously batched.
  const upgrades = [];
  for (const row of results) {
    const { plain, reencrypted } = await decryptAndMaybeUpgrade(row.key_ciphertext, env);
    row.key_full = plain;
    row.unlimited = row.expires_at === null || row.expires_at === undefined;
    delete row.key_ciphertext;
    if (reencrypted) upgrades.push([row.id, reencrypted]);
  }
  if (upgrades.length) {
    try {
      await env.DB.batch(upgrades.map(([id, cipher]) =>
        env.DB.prepare("UPDATE license_metadata SET key_ciphertext=? WHERE license_id=?").bind(cipher, id)
      ));
      console.log("license-reencrypted", JSON.stringify({ count: upgrades.length }));
    } catch (e) {
      console.error("license-reencrypt-batch-failed", String(e));
    }
  }

  const statsRow = await env.DB.prepare(`
    SELECT COUNT(*) AS total,
      SUM(CASE WHEN status='active' AND (expires_at IS NULL OR expires_at>=?) THEN 1 ELSE 0 END) AS active,
      SUM(CASE WHEN status='blocked' THEN 1 ELSE 0 END) AS blocked,
      SUM(CASE WHEN status='active' AND expires_at IS NOT NULL AND expires_at<? THEN 1 ELSE 0 END) AS expired
    FROM licenses
  `).bind(now(), now()).first();
  const deviceRow = await env.DB.prepare("SELECT COUNT(*) AS n FROM devices").first();

  return json({
    licenses: results,
    stats: {
      total: statsRow?.total || 0,
      active: statsRow?.active || 0,
      blocked: statsRow?.blocked || 0,
      expired: statsRow?.expired || 0,
      devices: deviceRow?.n || 0
    }
  });
}

// FIX A: explicit bulk re-encrypt endpoint. Walks every license_metadata row
// whose ciphertext is not v2 and re-writes it under the current v2 key.
// Requires LICENSE_ENCRYPTION_KEY to be set. Safe to re-run: v2 rows are
// skipped.
async function adminReencryptAll(env) {
  if (!env.LICENSE_ENCRYPTION_KEY) {
    return json({ error: "license_encryption_key_not_configured" }, 400);
  }
  const rows = await env.DB.prepare(
    "SELECT license_id, key_ciphertext FROM license_metadata WHERE key_ciphertext IS NOT NULL"
  ).all();
  let upgraded = 0, failed = 0, skipped = 0;
  const updates = [];
  for (const row of rows.results || []) {
    const ct = row.key_ciphertext || "";
    if (ct.startsWith(CIPHER_V2)) { skipped++; continue; }
    try {
      const plain = await decryptLicenseKey(ct, env);
      if (!plain) { failed++; continue; }
      const upgradedCt = await encryptLicenseKey(plain, env);
      updates.push([upgradedCt, row.license_id]);
      upgraded++;
    } catch (e) {
      failed++;
      console.error("reencrypt-row-failed", row.license_id, String(e));
    }
  }
  // Batch updates in chunks of 50 to stay within D1 limits.
  for (let i = 0; i < updates.length; i += 50) {
    const chunk = updates.slice(i, i + 50);
    try {
      await env.DB.batch(chunk.map(([ct, id]) =>
        env.DB.prepare("UPDATE license_metadata SET key_ciphertext=? WHERE license_id=?").bind(ct, id)
      ));
    } catch (e) {
      console.error("reencrypt-batch-failed", JSON.stringify({ offset: i, err: String(e) }));
    }
  }
  return json({ ok: true, total: rows.results?.length || 0, upgraded, skipped, failed });
}

async function adminCreateLicense(req, env) {
  const b = await body(req);
  const days = Math.max(1, Math.min(3650, Number(b?.days) || 30));
  const maxDevices = Math.max(1, Math.min(100, Number(b?.maxDevices) || 1));
  const raw = "IPA-" + crypto.randomUUID().toUpperCase().replaceAll("-", "").slice(0, 20);
  const id = uuid();
  const exp = now() + days * 86400;

  await env.DB.prepare(
    "INSERT INTO licenses(id,key_hash,label,status,expires_at,max_devices,created_at) VALUES(?,?,?,'active',?,?,?)"
  ).bind(id, await sha256(raw), String(b?.label || "").slice(0, 100), exp, maxDevices, now()).run();
  await env.DB.prepare(
    "INSERT INTO license_metadata(license_id,key_hint,key_ciphertext,created_at) VALUES(?,?,?,?)"
  ).bind(id, raw.slice(-8), await encryptLicenseKey(raw, env), now()).run();

  return json({ ok: true, licenseKey: raw, expiresAt: exp, maxDevices });
}

// ---------- Admin page ----------

function adminPage() {
  const html = `<!doctype html>
<html lang="vi">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="theme-color" content="#111827">
<title>IPA License + Patch Control Center</title>
<style>
:root{color-scheme:light}
*{box-sizing:border-box}
body{font:15px -apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,sans-serif;background:#eef2f7;color:#172033;margin:0;padding:18px}
main{max-width:1180px;margin:auto}
header{display:flex;align-items:center;gap:12px;flex-wrap:wrap}
h1{font-size:25px;margin:8px 0}
h2{font-size:18px;margin:0}
h3{font-size:16px;margin:4px 0 12px}
section,.stat{background:#fff;border:1px solid #dce3ed;border-radius:16px;padding:16px;margin:14px 0;box-shadow:0 3px 12px #17203308}
.muted{color:#64748b}
.small{font-size:12px;color:#64748b;overflow-wrap:anywhere}
input,select,button{font:inherit;padding:11px 12px;border:1px solid #cbd5e1;border-radius:10px;margin:3px;max-width:100%}
input,select{background:#fff;color:#172033}
button{background:#172033;color:#fff;cursor:pointer}
button:disabled{opacity:.5;cursor:not-allowed}
.secondary{background:#fff;color:#172033}
.danger{background:#9f1239}
.good{color:#047857;font-weight:700}
.bad{color:#be123c;font-weight:700}
.row{display:flex;align-items:center;flex-wrap:wrap;gap:6px}
.row>*{min-width:0}
.spread{justify-content:space-between}
.stats{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:10px}
.stat{margin:0;padding:14px}
.stat strong{display:block;font-size:24px;margin-top:5px}
.toolbar{display:flex;gap:8px;flex-wrap:wrap;margin:10px 0}
.toolbar input{flex:1;min-width:220px}
.item{border-top:1px solid #e5eaf1;padding:14px 0}
.item:first-child{border-top:0}
.item-head{display:flex;justify-content:space-between;gap:10px;align-items:flex-start;flex-wrap:wrap}
.item-title{font-weight:750;overflow-wrap:anywhere}
.key{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;background:#f1f5f9;padding:7px 9px;border-radius:8px;display:inline-block;overflow-wrap:anywhere}
.pill{display:inline-block;padding:4px 8px;border-radius:999px;background:#e2e8f0;font-size:12px;font-weight:700}
.pill.active{background:#dcfce7;color:#166534}
.pill.blocked{background:#ffe4e6;color:#9f1239}
.pill.expired{background:#fef3c7;color:#92400e}
.pill.unlimited{background:#dbeafe;color:#1e40af}
.actions{display:flex;gap:5px;flex-wrap:wrap;margin-top:8px}
.actions button{font-size:13px;padding:8px 10px}
#created{white-space:pre-wrap;overflow-wrap:anywhere;background:#f8fafc;border-radius:10px;padding:10px}
.hidden{display:none!important}
.tab-nav{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px;margin:14px 0}
.tab-btn{margin:0;padding:13px 10px;background:#fff;color:#334155;border:1px solid #dce3ed;font-weight:750;box-shadow:0 2px 8px #17203308}
.tab-btn.active{background:#172033;color:#fff;border-color:#172033}
.tab-panel{display:none}
.tab-panel.active{display:block}
.tab-panel>section{margin-top:12px}
@media(max-width:650px){body{padding:10px}.stats{grid-template-columns:repeat(2,minmax(0,1fr))}section{padding:13px}.item-head{display:block}}
.visual-editor-tools{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:10px 0;padding:10px;background:#0f172a;color:#fff;border-radius:12px}.visual-editor-tools button{margin:0}.visual-editor-tools .hint{font-size:12px;opacity:.8;flex:1;min-width:160px}.phone-frame{width:min(360px,100%);padding:9px;border:2px solid #334155;box-shadow:0 12px 34px #0f172a30}.phone-screen{height: min(680px,75vh);min-height:500px;touch-action:pan-y}.phone-screen [data-visual-key]{position:relative;cursor:grab;outline:1px dashed transparent;outline-offset:2px;touch-action:pan-y}.phone-screen [data-visual-key].visual-selected{outline:2px solid #38bdf8!important;outline-offset:2px;z-index:8}.phone-screen [data-visual-key]:active{cursor:grabbing}#themePreviewSection .phone-frame{width:min(390px,100%);padding:9px;border:2px solid #334155;box-shadow:0 12px 34px #0f172a30}#themePreviewSection .phone-screen{height:min(690px,70vh);min-height:510px;touch-action:pan-y}#visualSelection{font-size:12px;font-weight:700;color:#0369a1;margin:6px 0}@media(max-width:700px){body{padding:8px}.tab-nav{grid-template-columns:repeat(2,minmax(0,1fr));position:sticky;top:0;z-index:20;background:#eef2f7;padding:5px 0}.tab-btn{font-size:13px;padding:11px 5px}.theme-grid{display:flex;flex-direction:column}.theme-preview-wrap{order:-1}.phone-frame{width:min(390px,100%)}.phone-screen{height: min(690px,70vh);min-height:510px}.visual-editor-tools{position:sticky;top:48px;z-index:12}}.theme-grid{display:grid;grid-template-columns:1fr 1fr;gap:12px}.theme-grid section{margin:0 0 12px}.theme-grid label{display:block;margin:10px 0}.theme-grid label input{display:block;width:100%}.phone-frame{width:280px;max-width:100%;margin:10px auto;padding:8px;border-radius:32px;background:#111827}.phone-screen{height:520px;border-radius:25px;padding:25px 15px;color:white;background:linear-gradient(#18202c,#050505);overflow:hidden}.theme-preview-wrap{grid-column:1/-1}@media(max-width:700px){.theme-grid{grid-template-columns:1fr}.theme-preview-wrap{grid-column:auto}}

/* Visual Builder workspace refresh */
.tab-nav{display:flex;gap:8px;overflow-x:auto;overscroll-behavior-x:contain;scrollbar-width:none;padding:8px 2px;margin:12px 0;background:transparent}
.tab-nav::-webkit-scrollbar{display:none}
.tab-btn{flex:0 0 auto;white-space:nowrap;min-width:max-content;padding:12px 16px;border-radius:13px}
#tab-theme>section:first-child{background:linear-gradient(135deg,#111827,#26344d);color:#f8fafc;border:0;padding:20px}
#tab-theme>section:first-child .small{color:#cbd5e1}
#tab-theme>section:first-child .row{gap:10px}
#tab-theme>section:first-child button{border-radius:12px;padding:12px 18px;background:#38bdf8;color:#082f49;font-weight:800}
#tab-theme>section:first-child button.secondary{background:#334155;color:#fff}
.theme-grid{display:grid;grid-template-columns:minmax(260px,.82fr) minmax(340px,1.18fr);gap:16px;align-items:start}
#themeDesignPanel,#themeStylePanel{min-width:0;border-radius:18px;padding:18px;background:#fff;border:1px solid #dbe3ef;box-shadow:0 8px 26px #0f172a0a}
#themeDesignPanel h3,#themeStylePanel h3{font-size:15px;color:#0f172a}
#themeComponents{display:grid;gap:8px}
#themeComponents button{width:100%;text-align:left;border-radius:12px;background:#f8fafc;color:#172033;border:1px solid #dbe3ef;padding:13px}
#themeComponents button.active{background:#e0f2fe;border-color:#0284c7;color:#075985}
.theme-preview-wrap{grid-column:1/-1;background:#e9eef6!important;border:1px solid #d6deea!important;border-radius:20px!important;padding:18px!important}
.theme-preview-wrap>h3{font-size:17px;color:#172033}
.visual-editor-tools{background:#172033;border-radius:14px;padding:12px}
.visual-editor-tools .hint{font-size:13px;line-height:1.4}
#visualSelection{background:#e0f2fe;border:1px solid #bae6fd;border-radius:10px;padding:10px;color:#075985}
#themePreviewSection .phone-frame{width:min(430px,100%);margin:14px auto;padding:10px;border-radius:42px;background:#111827;border:3px solid #475569;box-shadow:0 22px 60px #0f172a35}
#themePreviewSection .phone-screen{height:760px;min-height:620px;max-height:78vh;border-radius:32px;padding:18px 14px;overflow:hidden;background:#050505}
#themePreviewContent>div:first-child button{border-radius:12px!important;padding:10px 3px!important;font-size:12px;font-weight:700}
#previewPageBody [data-visual-key]{transition:outline-color .12s ease,box-shadow .12s ease}
#previewPageBody [data-visual-key].visual-selected{outline:2px solid #38bdf8!important;box-shadow:0 0 0 4px #38bdf833;z-index:9}
#visualInspector{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:8px;margin-top:10px;padding:12px;background:#fff;border:1px solid #dbe3ef;border-radius:14px}
#visualInspector label{font-size:11px;color:#64748b;font-weight:700;margin:0}
#visualInspector input{width:100%;margin:5px 0 0;padding:9px}
#visualInspector button{grid-column:1/-1;margin:0}
@media(max-width:700px){
 body{padding:8px}
 .tab-nav{position:static;top:auto;z-index:auto;display:flex;flex-wrap:nowrap;gap:7px;margin:8px -8px 12px;padding:8px;overflow-x:auto;background:#eef2f7}
 .tab-btn{flex:0 0 auto;font-size:13px;padding:11px 13px}
 .theme-grid{display:flex;flex-direction:column;gap:12px}
 #themeDesignPanel,#themeStylePanel{width:100%;padding:14px}
 .theme-preview-wrap{order:-1;width:100%;padding:12px!important}
 #themePreviewSection .phone-frame{width:min(100%,410px);padding:8px;border-radius:34px}
 #themePreviewSection .phone-screen{height:min(740px,76vh);min-height:560px;max-height:none;border-radius:27px;padding:14px 11px}
 #visualInspector{grid-template-columns:repeat(2,minmax(0,1fr))}
 .visual-editor-tools{position:static}
 #tab-theme>section:first-child{padding:16px}
}

/* Match the real IpaProxy SwiftUI shell */
.device-page-switch{display:flex;gap:8px;justify-content:center;flex-wrap:wrap;margin:12px auto;max-width:460px}
.device-page-switch button{flex:1;min-width:95px;border-radius:12px;padding:10px 7px;font-size:12px;font-weight:800}
#themePreviewSection .phone-frame{width:min(410px,100%);margin:12px auto;padding:9px;border-radius:48px;background:#111827;border:3px solid #475569;box-shadow:0 22px 65px #0f172a40}
#themePreviewSection .phone-screen{height:780px;min-height:640px;max-height:80vh;border-radius:37px;padding:0 15px 8px;overflow:hidden;background:#000;display:flex;flex-direction:column}
.device-statusbar{height:28px;flex:0 0 28px;display:flex;align-items:center;justify-content:space-between;color:#fff;font:700 10px -apple-system,BlinkMacSystemFont,sans-serif;padding:0 8px;letter-spacing:.2px}
#themePreviewContent{min-height:0}
#previewPageBody{padding-top:12px;min-height:0;overflow:hidden!important}
#previewTabs{height:54px;flex:0 0 54px;display:flex;align-items:center;justify-content:space-around;border-top:1px solid #ffffff30;padding:4px 0!important;background:#000;color:#fff}
#previewTabs button{flex:1;height:100%;background:transparent!important;border:0!important;color:#aeb4c0!important;padding:3px 0!important;margin:0!important;font-size:9px!important;font-weight:600!important;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:3px}
#previewTabs button.active{color:#fff!important}
#previewTabs button .nav-icon{font-size:15px;line-height:16px}
#previewPageBody [data-visual-key]{transform-origin:top left}
#previewPageBody>div:first-child{font-size:25px!important;letter-spacing:3px!important}
@media(max-width:700px){
 #themePreviewSection .phone-frame{width:min(100%,390px);border-radius:39px;padding:7px}
 #themePreviewSection .phone-screen{height:min(760px,75vh);min-height:570px;max-height:none;border-radius:31px;padding:0 12px 7px}
 .device-page-switch{width:100%}
}

.studio-builder{background:#111827!important;color:#f8fafc!important;border:1px solid #334155!important;border-radius:18px!important;padding:16px!important;margin:12px 0!important}
.studio-builder h3{color:#fff!important;margin:0 0 6px}
.studio-builder p{color:#cbd5e1!important;margin:4px 0 12px}
.studio-head{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap}
.studio-head button{background:#38bdf8;color:#082f49;font-weight:800}
.studio-addbar{display:flex;gap:6px;flex-wrap:wrap;margin:12px 0}
.studio-addbar button{font-size:12px;padding:9px 10px}
.studio-columns{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1.2fr);gap:12px}
.studio-columns>div{background:#1e293b;border:1px solid #334155;border-radius:12px;padding:12px;min-width:0}
#studioLayers{display:grid;gap:6px;margin-top:8px}
#studioLayers button{width:100%;text-align:left;background:#334155;color:#fff;border:1px solid #475569;padding:10px;border-radius:9px}
#studioLayers button.active{background:#075985;border-color:#38bdf8}
#studioInspector label{display:block;color:#cbd5e1;font-size:12px;margin:8px 0}
#studioInspector input,#studioInspector select{display:block;width:100%;margin:4px 0;background:#fff;color:#111827}
#studioInspector button{margin-top:8px}
.studio-canvas-item{position:relative;display:block;box-sizing:border-box;margin:8px 0;padding:10px;border:1px dashed #38bdf8;border-radius:10px;cursor:pointer}
.studio-canvas-item.studio-active{outline:2px solid #38bdf8;outline-offset:2px}
@media(max-width:700px){.studio-columns{grid-template-columns:1fr}.studio-head button{width:100%}}

/* ===== IPA PRO ADMIN · PROFESSIONAL CONTROL CENTER ===== */
:root{color-scheme:dark;--bg:#080d18;--panel:#101827;--panel-2:#131f31;--line:#25344a;--line-soft:rgba(148,163,184,.14);--text:#e7edf7;--muted:#8b9bb2;--accent:#65a9ff;--accent-2:#8b7cff;--green:#35d39a;--red:#fb7185;--amber:#fbbf24}
html{background:var(--bg);scroll-behavior:smooth}
body{margin:0;padding:28px 22px 56px;background:radial-gradient(900px 420px at 12% -8%,rgba(55,105,180,.20),transparent 65%),radial-gradient(720px 360px at 100% 0%,rgba(111,78,190,.13),transparent 60%),var(--bg);color:var(--text);font:14px/1.55 Inter,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;letter-spacing:.005em}
main{width:min(1440px,100%);margin:0 auto}
header{position:relative;display:flex;align-items:center;justify-content:space-between;gap:18px;padding:20px 22px;margin:0 0 18px;border:1px solid var(--line);border-radius:20px;background:linear-gradient(115deg,rgba(18,31,51,.97),rgba(13,22,37,.94));box-shadow:0 18px 55px rgba(0,0,0,.22);overflow:hidden}
header:after{content:"";position:absolute;width:260px;height:160px;right:-70px;top:-95px;border-radius:50%;background:rgba(77,139,255,.16);filter:blur(28px);pointer-events:none}
header>div{position:relative;z-index:1}
header h1{font-size:clamp(20px,3vw,27px);font-weight:760;letter-spacing:-.035em;margin:0 0 4px;color:#f4f7fc}
header .muted{font-size:12px;letter-spacing:.07em;text-transform:uppercase;color:#92a4bd}
header h1:before{content:"";display:inline-block;width:9px;height:9px;margin:0 11px 3px 0;border-radius:3px;background:linear-gradient(135deg,var(--accent),var(--accent-2));box-shadow:0 0 18px rgba(101,169,255,.55)}
section,.stat{background:linear-gradient(145deg,rgba(18,28,44,.98),rgba(13,22,36,.98));border:1px solid var(--line);border-radius:16px;padding:19px;margin:14px 0;box-shadow:0 10px 28px rgba(0,0,0,.13)}
section section{background:rgba(9,16,28,.45);box-shadow:none;border-color:var(--line-soft)}
h2{font-size:16px;font-weight:720;letter-spacing:-.015em;color:#f1f5fb}
h3{font-size:13px;font-weight:720;letter-spacing:.025em;color:#dce7f7;margin:7px 0 13px}
p{color:#a8b6c9}
.muted,.small{color:var(--muted)}
.small{font-size:12px;line-height:1.6}
.row{gap:9px}
.row.spread{align-items:center}
input,select,textarea{font:inherit;color:var(--text);background:#0a1322;border:1px solid #2a3b53;border-radius:10px;padding:11px 13px;outline:none;transition:border-color .18s,box-shadow .18s,background .18s}
input::placeholder,textarea::placeholder{color:#65758c}
input:focus,select:focus,textarea:focus{border-color:rgba(101,169,255,.85);box-shadow:0 0 0 3px rgba(75,145,255,.13);background:#0d192b}
input[type="checkbox"],input[type="range"],input[type="color"]{accent-color:var(--accent)}
input[type="color"]{padding:4px;width:48px;height:38px}
input[type="file"]{color:#9fb0c6}
button{font:600 12px/1.2 Inter,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif;letter-spacing:.015em;color:#f6f9ff;background:linear-gradient(135deg,#347fdb,#5269d8);border:1px solid rgba(125,177,255,.25);border-radius:10px;padding:11px 14px;margin:2px;min-height:39px;box-shadow:0 5px 14px rgba(37,99,190,.16);transition:transform .16s,border-color .16s,filter .16s,box-shadow .16s}
button:hover{filter:brightness(1.1);border-color:rgba(154,196,255,.55);box-shadow:0 7px 20px rgba(37,99,190,.24)}
button:active{transform:translateY(1px) scale(.985)}
button:disabled{opacity:.42;box-shadow:none}
button.secondary{color:#c7d4e6;background:#172338;border:1px solid #30435e;box-shadow:none}
button.secondary:hover{background:#1c2d46}
button.danger{color:#ffe8ec;background:linear-gradient(135deg,#a92d4a,#7f233f);border-color:rgba(251,113,133,.3);box-shadow:0 5px 16px rgba(190,24,93,.12)}
.good{color:var(--green);font-weight:700}
.bad{color:var(--red);font-weight:700}
#auth{font-weight:650}
#token{background:#080f1c;border-color:#34465f}
.tab-nav{position:sticky;top:8px;z-index:20;display:flex;gap:7px;flex-wrap:nowrap;overflow-x:auto;padding:8px;margin:0 0 18px;border:1px solid var(--line);border-radius:14px;background:rgba(12,20,33,.90);backdrop-filter:blur(18px);box-shadow:0 12px 32px rgba(0,0,0,.2);scrollbar-width:thin}
.tab-nav .tab-btn{flex:0 0 auto;margin:0;background:transparent;border:1px solid transparent;color:#91a2b9;box-shadow:none}
.tab-nav .tab-btn:hover{background:#17263c;color:#e6efff}
.tab-nav .tab-btn.active{color:#f5f9ff;background:linear-gradient(135deg,rgba(54,126,218,.24),rgba(111,91,220,.18));border-color:rgba(101,169,255,.34);box-shadow:inset 0 0 0 1px rgba(101,169,255,.05)}
.tab-panel{animation:adminPanelIn .24s ease both}
@keyframes adminPanelIn{from{opacity:.35;transform:translateY(5px)}to{opacity:1;transform:translateY(0)}}
.stats{grid-template-columns:repeat(5,minmax(0,1fr));gap:12px;margin:0 0 16px}
.stat{position:relative;min-width:0;margin:0;padding:16px 17px;overflow:hidden}
.stat:after{content:"";position:absolute;right:-28px;top:-35px;width:90px;height:90px;border-radius:50%;background:rgba(87,147,255,.08);filter:blur(2px)}
.stat span{position:relative;z-index:1;display:block;font-size:11px;font-weight:650;letter-spacing:.055em;text-transform:uppercase;color:#91a3bb}
.stat strong{position:relative;z-index:1;display:block;margin-top:8px;font-size:27px;line-height:1.1;font-weight:760;letter-spacing:-.04em;color:#f3f7ff;font-variant-numeric:tabular-nums}
.toolbar{gap:9px;margin:14px 0}
.toolbar input{min-width:200px}
.item{border-top:1px solid var(--line-soft);padding:16px 2px}
.item-title{color:#edf4ff;font-weight:700}
.key{color:#b8d6ff;background:#0a1729;border:1px solid #233b5a;border-radius:8px}
.pill{color:#c6d2e3;background:#1e2b40;border:1px solid rgba(148,163,184,.12);font-size:10px;letter-spacing:.04em;text-transform:uppercase}
.pill.active{color:#75e3b8;background:rgba(16,120,84,.16);border-color:rgba(53,211,154,.22)}
.pill.blocked{color:#ff9cac;background:rgba(190,24,93,.16);border-color:rgba(251,113,133,.22)}
.pill.expired{color:#f6cd73;background:rgba(180,120,20,.15);border-color:rgba(251,191,36,.2)}
.pill.unlimited{color:#9fc7ff;background:rgba(37,99,190,.16);border-color:rgba(101,169,255,.2)}
.actions{gap:7px}
.hidden{display:none!important}
#admin-js-diagnostic{max-width:1440px;margin:14px auto!important;padding:9px 12px!important;border:1px solid #31445e!important;border-radius:10px!important;background:#101b2b!important;color:#9eb1c9!important}
label{display:block;color:#aebdd0;font-size:12px;font-weight:600;margin:8px 0}
label input:not([type=checkbox]),label select,label textarea{display:block;width:100%;margin-top:6px}
.theme-grid{gap:14px}
.theme-background-editor,.studio-builder{border:1px solid var(--line-soft);border-radius:13px;background:rgba(7,14,25,.48);padding:14px;margin:12px 0}
.theme-preview-wrap{background:linear-gradient(145deg,#101a2a,#0a1220)}
.visual-editor-tools,.studio-head,.studio-addbar,.studio-columns,.device-page-switch{gap:8px}
.phone-frame{background:#05080e;border:1px solid #43516a;border-radius:36px;padding:8px;box-shadow:0 24px 65px rgba(0,0,0,.42)}
.phone-screen{border-radius:29px;overflow:hidden}
#themeHistory,#licenses,#devices,#patchList,#replacementFileList,#officialIPAList{overflow-wrap:anywhere}
@media(max-width:900px){body{padding:16px 12px 36px}.stats{grid-template-columns:repeat(2,minmax(0,1fr))}.stats .stat:last-child{grid-column:span 2}header{padding:17px}.tab-nav{top:4px}}
@media(max-width:560px){body{padding:10px 9px 28px}header{border-radius:15px;padding:15px}header h1{font-size:19px}section{padding:14px;margin:10px 0;border-radius:13px}.stats{gap:8px}.stat{padding:12px}.stat strong{font-size:23px}.tab-nav{gap:4px;padding:6px}.tab-nav .tab-btn{padding:10px 11px;font-size:11px}.row>*{max-width:100%}.toolbar{display:flex;flex-direction:column;align-items:stretch}.toolbar input{width:100%;min-width:0}.phone-frame{max-width:100%}}
@media(prefers-reduced-motion:reduce){*,*::before,*::after{scroll-behavior:auto!important;animation-duration:.01ms!important;transition-duration:.01ms!important}}

/* ===== STRUCTURAL REDESIGN · DEVELOPER CONSOLE ===== */
:root{--bg:#080d17;--panel:#101a2a;--panel-raised:#142238;--line:#25364d;--line-soft:rgba(148,166,190,.14);--text:#edf3fb;--muted:#91a2b9;--accent:#73b5ff;--accent-strong:#3988e8;--success:#38d6a0;--danger:#ff718b;--warning:#f6c66b}
body{padding:22px 24px 48px;background:radial-gradient(1000px 500px at 55% -20%,rgba(43,91,151,.20),transparent 65%),#080d17;color:var(--text)}
.admin-shell{max-width:1600px;margin:0 auto}
.admin-topbar{display:flex;align-items:center;justify-content:space-between;gap:20px;padding:8px 4px 20px;margin:0 0 14px;border:0;border-bottom:1px solid var(--line);border-radius:0;background:transparent;box-shadow:none;overflow:visible}
.admin-topbar:after{display:none}
.brand-lockup{display:flex;align-items:center;gap:14px;min-width:0}
.brand-mark{width:48px;height:48px;display:grid;place-items:center;flex:0 0 48px;border:1px solid rgba(115,181,255,.35);border-radius:15px;background:linear-gradient(145deg,#1c3e66,#17233c);color:#c9e5ff;font-size:14px;font-weight:850;letter-spacing:-.06em;box-shadow:inset 0 1px rgba(255,255,255,.08),0 8px 24px #0005}
.eyebrow{font-size:10px;font-weight:800;letter-spacing:.16em;color:#79baff;text-transform:uppercase}
.admin-topbar h1{font-size:25px;letter-spacing:-.045em;margin:3px 0;color:#f4f8ff}
.admin-topbar .muted{font-size:12px;letter-spacing:0;text-transform:none}
.topbar-meta{display:flex;align-items:flex-end;flex-direction:column;gap:7px}
.environment-chip{display:inline-flex;align-items:center;gap:8px;border:1px solid #294763;border-radius:999px;padding:7px 11px;background:#10253a;color:#a9d7ff;font-size:10px;font-weight:800;letter-spacing:.09em}
.environment-chip i{width:7px;height:7px;border-radius:50%;background:#38d6a0;box-shadow:0 0 12px #38d6a0}
.topbar-caption{font-size:11px;color:#71849d}
.auth-panel{display:flex;align-items:center;justify-content:space-between;gap:16px;padding:13px 16px;margin:0 0 18px;border:1px solid var(--line);border-radius:14px;background:linear-gradient(100deg,#111d2e,#0e1929);box-shadow:0 8px 24px #0002}
.auth-heading{display:flex;flex-direction:column;gap:2px;min-width:170px}
.auth-heading strong{font-size:12px;color:#e9f1fb}
.auth-heading .small{font-size:10px}
.auth-controls{display:flex;align-items:center;justify-content:flex-end;gap:7px;flex:1;min-width:0}
.auth-controls input{width:min(340px,45vw);margin:0}
.auth-controls button{margin:0}
.auth-state{min-width:110px;text-align:right}
.admin-workspace{display:grid;grid-template-columns:238px minmax(0,1fr);align-items:start;gap:18px}
.tab-nav{grid-column:1;grid-row:1;position:sticky;top:14px;display:flex;flex-direction:column;align-items:stretch;gap:5px;overflow:visible;margin:0;padding:12px;border:1px solid var(--line);border-radius:17px;background:linear-gradient(180deg,#101b2b,#0d1725);box-shadow:0 14px 36px #0003;backdrop-filter:none}
.nav-section-label{padding:7px 9px 5px;color:#60758f;font-size:9px;font-weight:850;letter-spacing:.16em}
.nav-section-secondary{margin-top:13px;padding-top:13px;border-top:1px solid var(--line-soft)}
.tab-nav .tab-btn{width:100%;min-height:54px;display:flex;align-items:center;gap:11px;margin:0;padding:9px 10px;border:1px solid transparent;border-radius:11px;background:transparent;color:#9dafc5;text-align:left;box-shadow:none;white-space:normal}
.tab-nav .tab-btn:hover{background:#172840;border-color:#2b405b;color:#eaf4ff;filter:none}
.tab-nav .tab-btn.active{background:linear-gradient(100deg,rgba(57,136,232,.22),rgba(87,104,208,.12));border-color:rgba(115,181,255,.30);color:#f3f8ff;box-shadow:inset 3px 0 #73b5ff}
.nav-icon{width:28px;height:28px;flex:0 0 28px;display:grid;place-items:center;border-radius:9px;background:#1a2a40;color:#8ebfff;font-size:17px}
.tab-btn.active .nav-icon{background:#244a73;color:#d7ecff}
.nav-copy{display:flex;flex-direction:column;gap:3px;min-width:0}
.nav-copy strong{font-size:11px;font-weight:750;line-height:1.2}
.nav-copy small{font-size:9px;line-height:1.2;color:#778ba5;font-weight:500}
.tab-btn.active .nav-copy small{color:#a9c6e5}
.sidebar-foot{display:flex;align-items:center;gap:9px;margin-top:18px;padding:13px 8px 4px;border-top:1px solid var(--line-soft);font-size:10px;line-height:1.5;color:#9db0c8}
.sidebar-foot small{color:#687f9b;font-size:9px}
.sidebar-foot-dot{width:7px;height:7px;border-radius:50%;background:#38d6a0;box-shadow:0 0 12px #38d6a0}
.tab-panel{grid-column:2;grid-row:1;min-width:0;animation:adminPanelIn .2s ease both}
.tab-panel>section:first-child{margin-top:0}
.overview-intro{display:flex;align-items:center;justify-content:space-between;gap:14px;padding:20px 22px!important;background:linear-gradient(120deg,#142942,#17233c)!important;border-color:#2b4766!important}
.overview-intro h2{font-size:22px;letter-spacing:-.04em;margin:5px 0 2px}
.overview-intro p{margin:0;color:#9eb2cb}
.overview-mark{padding:9px 11px;border:1px solid #385776;border-radius:10px;color:#91c5fa;font-size:10px;font-weight:850;letter-spacing:.12em;white-space:nowrap}
.stats{grid-template-columns:repeat(5,minmax(0,1fr));gap:10px;margin:0 0 14px}
.stat{border-radius:14px;padding:15px 16px;background:linear-gradient(145deg,#142238,#101a2a);border-color:#293d56}
.stat strong{font-size:26px}
#tab-system>section:not(.overview-intro){margin-top:12px}
#tab-system>section:nth-of-type(2){border-left:3px solid #e56a7d}
#tab-system>section:nth-of-type(2) .row{gap:8px}
#tab-system>section:nth-of-type(2) button{min-height:42px}
.tab-panel>section{border-radius:15px}
.tab-panel h2{font-size:16px}
.tab-panel h3{font-size:12px;text-transform:uppercase;letter-spacing:.08em;color:#9fb5d0}
.toolbar{display:flex;align-items:center;gap:8px}
.toolbar input{flex:1;min-width:180px}
.item{padding:17px 4px}
.item-head{align-items:center}
.item-title{font-size:13px}
.pill{border:1px solid #34445a;background:#1a2a40;color:#b7c8dc}
.pill.active{background:#12372f;border-color:#1f604c;color:#71e0b7}
.pill.blocked{background:#3a1b2a;border-color:#71344b;color:#ff9aaf}
.pill.expired{background:#3b2c18;border-color:#72542a;color:#ffd17a}
#created{background:#0b1727;border:1px solid #2a405b;color:#dcecff}
button:focus-visible,.tab-btn:focus-visible,input:focus-visible,select:focus-visible{outline:2px solid #73b5ff;outline-offset:2px}
@media(max-width:1050px){.admin-workspace{grid-template-columns:205px minmax(0,1fr);gap:12px}.stats{grid-template-columns:repeat(3,minmax(0,1fr))}.topbar-caption{display:none}}
@media(max-width:760px){
 body{padding:12px 10px 30px}
 .admin-topbar{align-items:flex-start;padding:4px 2px 14px}
 .brand-mark{width:40px;height:40px;flex-basis:40px;border-radius:12px}
 .admin-topbar h1{font-size:20px}
 .admin-topbar .muted{max-width:290px;font-size:10px}
 .environment-chip{font-size:8px;padding:6px 8px}
 .auth-panel{display:block;padding:12px;margin-bottom:12px}
 .auth-heading{margin-bottom:9px}
 .auth-controls{display:grid;grid-template-columns:minmax(0,1fr) auto auto;gap:6px}
 .auth-controls input{width:100%;min-width:0;grid-column:1/-1}
 .auth-controls button{font-size:11px;padding:10px}
 .auth-state{grid-column:1/-1;text-align:left;min-height:14px}
 .admin-workspace{display:block}
 .tab-nav{position:sticky;top:0;z-index:30;display:flex;flex-direction:row;align-items:stretch;gap:6px;overflow-x:auto;overscroll-behavior-x:contain;margin:0 -2px 12px;padding:7px;border-radius:12px;background:rgba(11,20,33,.96);backdrop-filter:blur(16px);scrollbar-width:none}
 .tab-nav::-webkit-scrollbar{display:none}
 .nav-section-label,.sidebar-foot{display:none}
 .tab-nav .tab-btn{width:auto;min-width:118px;min-height:48px;flex:0 0 auto;padding:7px 9px;gap:7px}
 .nav-icon{width:25px;height:25px;flex-basis:25px;font-size:15px}
 .nav-copy strong{font-size:10px}
 .nav-copy small{font-size:8px}
 .tab-panel{display:none;grid-column:auto;grid-row:auto}
 .tab-panel.active{display:block}
 .overview-intro{padding:16px!important}
 .overview-intro h2{font-size:19px}
 .overview-mark{font-size:8px;padding:7px}
 .stats{grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}
 .stat{padding:12px}
 .stat strong{font-size:23px}
 .tab-panel section{padding:14px}
 .toolbar{align-items:stretch}
 .toolbar input{min-width:0}
}
@media(prefers-reduced-motion:reduce){.tab-panel{animation:none!important}button{transition:none!important}}


/* ===== INFORMATION ARCHITECTURE · ADMIN WORKSPACES ===== */
.admin-workspace{gap:22px}
.tab-panel{min-width:0}
.tab-panel>section,.license-workspace>section,.patch-workspace>section{margin:0}
.license-workspace{display:grid;grid-template-columns:minmax(260px,.78fr) minmax(0,1.55fr);grid-template-areas:"create licenses" "devices devices";gap:14px;align-items:start}
.license-create-card{grid-area:create;position:sticky;top:86px}
.license-list-card{grid-area:licenses;min-width:0}
.device-list-card{grid-area:devices;min-width:0}
.license-create-card h3{font-size:14px;margin:2px 0 15px}
.license-create-card .row{display:grid;grid-template-columns:1fr 1fr;gap:8px}
.license-create-card .row input:first-child{grid-column:1/-1;width:100%!important}
.license-create-card .row input{width:100%!important;margin:0}
.license-create-card .row button{grid-column:1/-1;margin:0}
.license-create-card #created{margin-top:12px}
.license-list-card>.row.spread{flex-wrap:wrap;gap:8px}
.license-list-card>.row.spread h2{margin-right:auto}
.license-list-card .toolbar{display:grid;grid-template-columns:minmax(0,1fr) 190px}
.license-list-card .toolbar input,.license-list-card .toolbar select{width:100%;min-width:0;margin:0}
.device-list-card .toolbar{display:flex}
.device-list-card .toolbar input{max-width:420px;flex:1}
.patch-workspace{display:grid;grid-template-columns:minmax(0,1fr);gap:14px}
.patch-manager-card{display:grid;grid-template-columns:minmax(0,1.05fr) minmax(0,.95fr);grid-template-areas:"upload assign" "list list";gap:14px;align-items:start}
.patch-upload-panel{grid-area:upload;min-width:0;padding:17px;border:1px solid var(--line-soft);border-radius:13px;background:rgba(7,14,25,.35)}
.patch-assign-panel{grid-area:assign;min-width:0;padding:17px;border:1px solid var(--line-soft);border-radius:13px;background:rgba(7,14,25,.35)}
.patch-list-panel{grid-area:list;min-width:0;padding:17px;border:1px solid var(--line-soft);border-radius:13px;background:rgba(7,14,25,.35)}
.patch-upload-panel h3,.patch-assign-panel h3,.patch-list-panel h3{margin-top:0}
.patch-upload-panel>.row{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px;margin:10px 0}
.patch-upload-panel>.row input,.patch-upload-panel>.row select{width:100%;min-width:0;margin:0}
.patch-upload-panel>.row input:first-child{min-width:0}
.patch-upload-panel>.row:last-of-type{grid-template-columns:minmax(0,1fr) auto}
.patch-assign-panel>.row{display:flex;align-items:center;flex-wrap:wrap}
.patch-assign-panel>.row select{flex:1;min-width:150px}
.patch-assign-panel .small{line-height:1.55}
.patch-list-panel #patchList{min-width:0}
.replacement-files-card{min-width:0}
.replacement-files-card>.row{display:flex;flex-wrap:wrap}
.replacement-files-card>.row input,.replacement-files-card>.row select{flex:1;min-width:180px}
.overview-intro{margin-bottom:12px!important}
#tab-system .stats{margin-bottom:14px}
#tab-system>section:last-child{padding:20px}
#tab-system>section:last-child .row{display:flex;flex-wrap:wrap;gap:8px}
#tab-system>section:last-child .row button{margin:0}
@media(max-width:1120px){
 .license-workspace{grid-template-columns:minmax(230px,.7fr) minmax(0,1.3fr)}
 .patch-manager-card{grid-template-columns:1fr;grid-template-areas:"upload" "assign" "list"}
 .license-create-card{position:static}
}
@media(max-width:760px){
 .admin-workspace{gap:10px}
 .license-workspace{display:flex;flex-direction:column;gap:10px}
 .license-workspace>section{width:100%}
 .license-create-card .row{grid-template-columns:1fr 1fr}
 .license-list-card .toolbar{grid-template-columns:1fr}
 .license-list-card>.row.spread{align-items:flex-start}
 .license-list-card>.row.spread button{flex:1}
 .device-list-card .toolbar input{max-width:none}
 .patch-manager-card{display:flex;flex-direction:column;gap:10px}
 .patch-manager-card>div{width:100%}
 .patch-upload-panel,.patch-assign-panel,.patch-list-panel{padding:13px}
 .patch-upload-panel>.row{grid-template-columns:1fr}
 .patch-upload-panel>.row:last-of-type{grid-template-columns:1fr}
 .patch-assign-panel>.row{display:grid;grid-template-columns:1fr 1fr}
 .patch-assign-panel>.row select{grid-column:1/-1;width:100%}
 .patch-assign-panel>.row button{margin:0}
 .replacement-files-card>.row{display:grid;grid-template-columns:1fr}
 .replacement-files-card>.row input,.replacement-files-card>.row select{width:100%;min-width:0}
}


/* ===== CONTROL CENTER V2 · INFORMATION HIERARCHY ===== */
.admin-workspace{grid-template-columns:252px minmax(0,1fr);grid-template-rows:auto 1fr;gap:16px 22px}
.tab-nav{grid-row:1 / span 2;min-height:calc(100vh - 190px);padding:14px 11px}
.workspace-heading{grid-column:2;grid-row:1;display:flex;align-items:flex-end;justify-content:space-between;gap:18px;min-width:0;padding:4px 2px 14px;border-bottom:1px solid var(--line-soft)}
.workspace-heading .crumb{font-size:10px;font-weight:800;letter-spacing:.14em;text-transform:uppercase;color:#7890ad}
.workspace-heading h2{font-size:clamp(20px,2.3vw,27px);line-height:1.15;letter-spacing:-.045em;margin:5px 0 3px;color:#f3f7ff}
.workspace-heading p{font-size:12px;margin:0;color:#879bb5}
.workspace-heading .heading-actions{display:flex;gap:7px;flex-wrap:wrap;justify-content:flex-end}
.workspace-heading .heading-actions button{margin:0;white-space:nowrap}
.tab-panel{grid-row:2}
#tab-system .overview-intro{min-height:118px}
#tab-system .stats{grid-template-columns:repeat(5,minmax(0,1fr))}
.quick-actions{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px;margin:0 0 14px}
.quick-action{display:flex;flex-direction:column;align-items:flex-start;gap:8px;min-height:112px;padding:15px 16px;border:1px solid #2a405b;border-radius:14px;background:linear-gradient(145deg,#14243a,#101a2a);color:#eaf3ff;text-align:left;box-shadow:none}
.quick-action:hover{background:linear-gradient(145deg,#1a304b,#142238);border-color:#4c78a7;transform:translateY(-2px)}
.quick-action .qa-icon{font-size:18px;color:#8fc5ff;line-height:1}
.quick-action strong{font-size:12px;letter-spacing:.01em}
.quick-action small{font-size:10px;line-height:1.4;color:#8da2bc;font-weight:500}
#tab-system>section:not(.overview-intro){padding:20px}
#tab-system>section:nth-of-type(2){background:linear-gradient(145deg,#1a1d2b,#171927);border-color:#59404c}
.license-workspace{grid-template-columns:minmax(245px,.7fr) minmax(0,1.8fr);gap:16px}
.license-create-card{position:static}
.license-list-card,.device-list-card,.patch-manager-card,.replacement-files-card{border-radius:16px}
.patch-workspace{display:grid;grid-template-columns:minmax(0,1.65fr) minmax(280px,.8fr);gap:16px;align-items:start}
.patch-manager-card{display:grid;grid-template-columns:1fr 1fr;gap:14px;align-items:start}
.patch-manager-card>.row.spread,.patch-list-panel{grid-column:1/-1}
.patch-upload-panel,.patch-assign-panel,.patch-list-panel{min-width:0;padding:15px;border:1px solid var(--line-soft);border-radius:13px;background:rgba(7,14,25,.34)}
.patch-upload-panel h3,.patch-assign-panel h3,.patch-list-panel h3{margin-top:0}
.replacement-files-card{position:sticky;top:14px}
#tab-theme .theme-grid{grid-template-columns:minmax(260px,.75fr) minmax(0,1.25fr)}
#tab-theme .theme-preview-wrap{position:relative}
#tab-ipa>section,#tab-loadui>section,#tab-keyui>section{max-width:1100px}
.tab-nav .tab-btn{min-height:58px}
.tab-nav .nav-copy small{line-height:1.35}
button:focus-visible,input:focus-visible,select:focus-visible,textarea:focus-visible{outline:2px solid #8fc5ff;outline-offset:2px}
@media(max-width:1100px){
 .admin-workspace{grid-template-columns:218px minmax(0,1fr);gap:14px}
 .quick-actions{grid-template-columns:repeat(2,minmax(0,1fr))}
 .patch-workspace{grid-template-columns:1fr}
 .replacement-files-card{position:static}
 .patch-manager-card{grid-template-columns:1fr 1fr}
}
@media(max-width:760px){
 .admin-workspace{display:flex;flex-direction:column;gap:12px}
 .tab-nav{position:static;min-height:0;width:100%;display:flex;flex-direction:row;flex-wrap:nowrap;overflow-x:auto;grid-row:auto;padding:8px;gap:6px}
 .nav-section-label,.sidebar-foot{display:none}
 .tab-nav .tab-btn{width:auto;min-width:max-content;min-height:44px;padding:8px 11px}
 .tab-nav .tab-btn .nav-copy small{display:none}
 .workspace-heading{width:100%;align-items:flex-start;flex-direction:column;padding:5px 2px 12px}
 .workspace-heading .heading-actions{justify-content:flex-start}
 .tab-panel{width:100%;grid-row:auto}
 .license-workspace{display:flex;flex-direction:column}
 .license-workspace>section{width:100%}
 .license-create-card .row{grid-template-columns:1fr 1fr}
 .patch-manager-card{display:flex;flex-direction:column}
 .patch-manager-card>section,.patch-manager-card>div{width:100%}
 #tab-system .stats{grid-template-columns:repeat(2,minmax(0,1fr))}
 #tab-system .stats .stat:last-child{grid-column:auto}
 #tab-theme .theme-grid{display:flex;flex-direction:column}
 #tab-theme .theme-grid>section{width:100%}
}
@media(max-width:480px){
 .quick-actions{grid-template-columns:repeat(2,minmax(0,1fr));gap:8px}
 .quick-action{min-height:100px;padding:12px}
 .workspace-heading h2{font-size:21px}
 .auth-panel{align-items:stretch;flex-direction:column}
 .auth-controls{justify-content:flex-start;flex-wrap:wrap}
 .auth-controls input{width:100%;flex-basis:100%}
 .auth-state{text-align:left}
}
@media(prefers-reduced-motion:reduce){.quick-action{transition:none!important}.quick-action:hover{transform:none}}
</style>
</head>
<body>
<main class="admin-shell">
<header class="admin-topbar">
  <div class="brand-lockup">
    <div class="brand-mark" aria-hidden="true">TD</div>
    <div><div class="eyebrow">TIENDAT · DEVELOPER CONSOLE</div><h1>IPA Control Center</h1><div class="muted">Quản trị License, thiết bị, bản phát hành và cấu hình ứng dụng</div></div>
  </div>
  <div class="topbar-meta"><span class="environment-chip"><i></i> PRODUCTION WORKER</span><span class="topbar-caption">Secure admin workspace</span></div>
</header>

<section class="auth-panel">
  <div class="auth-heading"><strong>Phiên quản trị</strong><span class="small">ADMIN_TOKEN được giữ trong sessionStorage của tab hiện tại</span></div>
  <div class="auth-controls">
    <input id="token" type="password" autocomplete="current-password" placeholder="Nhập ADMIN_TOKEN" aria-label="ADMIN_TOKEN">
    <button onclick="window.login()">Đăng nhập</button>
    <button class="secondary" onclick="logout()">Đăng xuất</button>
    <span id="auth" class="small auth-state">Chưa xác thực</span>
  </div>
</section>

<div class="admin-workspace">
<nav class="tab-nav" aria-label="Admin sections">
  <div class="nav-section-label">WORKSPACE</div>
  <button class="tab-btn active" id="tabBtn-system" onclick="showTab('system')"><span class="nav-icon">⌂</span><span class="nav-copy"><strong>Tổng quan</strong><small>Trạng thái hệ thống</small></span></button>
  <button class="tab-btn" id="tabBtn-keys" onclick="showTab('keys')"><span class="nav-icon">◈</span><span class="nav-copy"><strong>License & thiết bị</strong><small>Key, khách hàng, liên kết</small></span></button>
  <button class="tab-btn" id="tabBtn-patch" onclick="showTab('patch')"><span class="nav-icon">▧</span><span class="nav-copy"><strong>Patch Store</strong><small>Upload và phân phối</small></span></button>
  <button class="tab-btn" id="tabBtn-ipa" onclick="showTab('ipa')"><span class="nav-icon">⬡</span><span class="nav-copy"><strong>IPA chính thức</strong><small>Whitelist và chế độ</small></span></button>
  <div class="nav-section-label nav-section-secondary">APP EXPERIENCE</div>
  <button class="tab-btn" id="tabBtn-theme" onclick="showTab('theme')"><span class="nav-icon">✳</span><span class="nav-copy"><strong>Thiết kế ứng dụng</strong><small>Theme và bố cục</small></span></button>
  <button class="tab-btn" id="tabBtn-loadui" onclick="showTab('loadui')"><span class="nav-icon">▤</span><span class="nav-copy"><strong>Màn hình tải</strong><small>Loading experience</small></span></button>
  <button class="tab-btn" id="tabBtn-keyui" onclick="showTab('keyui')"><span class="nav-icon">⌑</span><span class="nav-copy"><strong>Màn hình License</strong><small>Activation experience</small></span></button>
  <div class="sidebar-foot"><span class="sidebar-foot-dot"></span><span>Admin API online<br><small>Production controls</small></span></div>
</nav>
<div class="workspace-heading" aria-live="polite">
  <div><div class="crumb" id="workspaceCrumb">WORKSPACE / OVERVIEW</div><h2 id="workspaceTitle">Tổng quan hệ thống</h2><p id="workspaceDescription">Theo dõi vận hành và truy cập nhanh các công cụ quản trị.</p></div>
  <div class="heading-actions"><button class="secondary" type="button" onclick="loadAll()">↻ Làm mới dữ liệu</button><button type="button" onclick="showTab('keys')">＋ Tạo License</button></div>
</div>


<div id="tab-system" class="tab-panel active">
<section class="overview-intro">
  <div><div class="eyebrow">SYSTEM OVERVIEW</div><h2>Trung tâm điều hành</h2><p class="small">Theo dõi trạng thái dịch vụ và truy cập nhanh các chỉ số vận hành quan trọng.</p></div>
  <span class="overview-mark">TD / OPS</span>
</section>
<div class="stats">
  <div class="stat"><span class="muted">Tổng License</span><strong id="statTotal">—</strong></div>
<div class="quick-actions" aria-label="Thao tác nhanh">
  <button class="quick-action" type="button" onclick="showTab('keys')"><span class="qa-icon">＋</span><strong>Tạo License</strong><small>Tạo key mới và giới hạn thiết bị</small></button>
  <button class="quick-action" type="button" onclick="showTab('patch')"><span class="qa-icon">⇧</span><strong>Phát hành Patch</strong><small>Upload, gán và quản lý phiên bản</small></button>
  <button class="quick-action" type="button" onclick="showTab('ipa')"><span class="qa-icon">⬡</span><strong>IPA chính thức</strong><small>Quản lý whitelist và bản được duyệt</small></button>
  <button class="quick-action" type="button" onclick="showTab('theme')"><span class="qa-icon">✳</span><strong>Thiết kế ứng dụng</strong><small>Chỉnh giao diện và xem trước iPhone</small></button>
</div>

  <div class="stat"><span class="muted">Đang hoạt động</span><strong id="statActive">—</strong></div>
  <div class="stat"><span class="muted">Đã khóa</span><strong id="statBlocked">—</strong></div>
  <div class="stat"><span class="muted">Đã hết hạn</span><strong id="statExpired">—</strong></div>
  <div class="stat"><span class="muted">Thiết bị liên kết</span><strong id="statDevices">—</strong></div>
</div>
<section>
  <div class="row spread"><h2>Trạng thái máy chủ</h2><span id="serverState" class="pill">Đang tải...</span></div>
  <p id="serverMessage" class="small">Đang kiểm tra trạng thái máy chủ.</p>
  <div class="row">
    <button class="danger" onclick="setServerMode('locked')">KHÓA KHẨN CẤP</button>
    <button class="secondary" onclick="setServerMode('maintenance')">BẬT BẢO TRÌ</button>
    <button class="secondary" onclick="setServerMode('normal')">MỞ KHÓA / HOẠT ĐỘNG LẠI</button>
    <button class="secondary" onclick="loadServerState()">Làm mới trạng thái</button>
  </div>
  <div class="small">Khóa khẩn cấp: từ chối challenge, kích hoạt, xác minh, tải Patch. Bảo trì: tạm dừng xác thực mới. Admin vẫn hoạt động ở cả hai chế độ.</div>
</section>
</div>

<div id="tab-keys" class="tab-panel">
<div class="license-workspace">
<section class="license-create-card">
  <h3>Tạo License mới</h3>
  <div class="row">
    <input id="label" placeholder="Tên khách hàng / ghi chú" style="flex:2;min-width:180px">
    <input id="days" type="number" min="1" max="3650" value="30" placeholder="Số ngày" style="width:115px">
    <input id="max" type="number" min="1" max="100" value="1" placeholder="Số thiết bị" style="width:125px">
    <button onclick="createLicense()">Tạo License</button>
  </div>
  <div class="small">Key được mã hóa khi lưu và hiển thị đầy đủ trong danh sách quản trị.</div>
  <div id="created" class="hidden"></div>
</section>

<section class="license-list-card">
  <div class="row spread">
    <h2>Danh sách License</h2>
    <button class="secondary" onclick="loadAll()">Làm mới</button>
    <button class="secondary" onclick="reencryptAll()">Re-encrypt toàn bộ (v2)</button>
  </div>
  <div class="toolbar">
    <input id="licenseSearch" placeholder="Tìm theo tên, Key, mã ID..." oninput="scheduleLicenseSearch()">
    <select id="licenseStatus" onchange="loadLicenses()">
      <option value="all">Tất cả trạng thái</option>
      <option value="active">Đang hoạt động</option>
      <option value="blocked">Đã khóa</option>
      <option value="expired">Đã hết hạn</option>
    </select>
  </div>
  <div id="licenses" class="muted">Đăng nhập để tải dữ liệu.</div>
</section>

<section class="device-list-card">
  <div class="row spread"><h2>Thiết bị đã liên kết</h2><span class="small">Khóa, mở khóa hoặc gỡ liên kết từng thiết bị</span></div>
  <div class="toolbar"><input id="deviceSearch" placeholder="Tìm Device ID, tên License..." oninput="renderDevices()"></div>
  <div id="devices" class="muted">Đăng nhập để tải dữ liệu.</div>
</section>
</div>
</div>

<div id="tab-patch" class="tab-panel">
<div class="patch-workspace">
<section class="patch-manager-card">
  <div class="row spread"><h2>Patch Manager (GitHub Releases)</h2>
    <button class="secondary" onclick="loadPatches()">Làm mới</button></div>
  <div class="patch-upload-panel">
  <h3>Tải Patch mới lên</h3>
  <div class="row">
    <input id="pName" placeholder="Tên Patch" style="flex:2;min-width:180px">
    <input id="pVersion" placeholder="Phiên bản (vd 1.0.3)" style="width:150px">
    <select id="pCategory">
      <option value="aim">AIM</option>
      <option value="mod" selected>MOD</option>
      <option value="location">ĐỊNH VỊ</option>
    </select>
    <select id="pChannel">
      <option value="stable">stable</option>
      <option value="beta">beta</option>
      <option value="dev">dev</option>
    </select>
    <select id="pTarget">
      <option value="3106">3106</option>
      <option value="3105">3105</option>
    </select>
    <select id="pOfficialIPA" style="min-width:220px">
      <option value="">Đang tải danh sách IPA đã duyệt...</option>
    </select>
    <input id="pNotes" placeholder="Ghi chú" style="flex:2;min-width:160px">
  </div>
  <div class="row">
    <input id="pMinIOS" value="16.0" placeholder="iOS tối thiểu (vd 16.0)" style="width:190px">
    <input id="pMaxIOS" placeholder="iOS tối đa (để trống = không giới hạn)" style="width:260px">
    <input id="pHardwareFamilies" value="all" placeholder="all | iphone | ipad | iPhone13,4" style="flex:2;min-width:240px">
  </div>
  <div class="row">
    <input id="pFile" type="file" accept=".3105,.3106">
    <button onclick="uploadPatch()">Upload lên GitHub</button>
  </div>
  <div class="small">Tương thích: iOS tối thiểu/tối đa và nhóm phần cứng. Nhập all, iphone, ipad, a10 hoặc mã máy chính xác như iPhone13,4; nhiều giá trị phân cách bằng dấu |. Giới hạn file: 95 MB.</div>
  </div>
  <div class="patch-assign-panel">
  <h3>Chọn Patch đã upload để gán sang IPA khác</h3>
  <div class="row"><select id="pReuseIPA" style="flex:2;min-width:220px"><option value="">Chọn IPA đích</option></select><button onclick="setAllReusePatches(true)" class="secondary">Chọn tất cả</button><button onclick="setAllReusePatches(false)" class="secondary">Bỏ chọn</button><button onclick="assignExistingPatch()">Gán Patch đã chọn</button></div>
  <div class="small">Đánh dấu từng Patch muốn dùng trên IPA đích. Có thể chọn nhiều Patch; file GitHub được dùng lại, không upload lại.</div>
  <div id="pReusePatchList" class="item-list"><div class="small">Đang tải danh sách Patch...</div></div>
  <div id="pUploadStatus" class="small"></div>
  </div>
  <div class="patch-list-panel">
  <h3>Danh sách Patch</h3>
  <div id="patchList" class="muted">Đăng nhập để tải dữ liệu.</div>
  </div>
</section>


<section class="replacement-files-card">
  <div class="row spread"><h2>Thay thế File trong App (độc lập Patch)</h2><button class="secondary" onclick="loadReplacementFiles()">Làm mới</button></div>
  <p class="small">Upload file thay thế riêng, không dùng định dạng .3105/.3106. App sẽ ghép Bundle ID với đường dẫn tương đối bên trong thư mục .app; không nhập UUID thư mục cài đặt vì UUID có thể đổi sau khi cài lại game.</p>
  <div class="row">
    <input id="rName" placeholder="Tên hiển thị (vd: Free Fire Assets)" style="flex:2;min-width:180px">
    <input id="rBundleId" placeholder="Bundle ID (vd: com.example.game)" style="flex:2;min-width:220px">
  </div>
  <div class="row">
    <input id="rPath" placeholder="Đường dẫn trong .app (vd: Data/globalgamemanagers.assets)" style="flex:2;min-width:260px">
    <select id="rOfficialIPA" style="min-width:220px"><option value="">Chọn IPA áp dụng</option></select>
    <input id="rFile" type="file">
    <button onclick="uploadReplacementFile()">Upload File thay thế</button>
  </div>
  <div class="small">Giới hạn 95 MB. Đường dẫn phải nằm bên trong app bundle, không chấp nhận đường dẫn tuyệt đối hoặc thành phần ../.</div>
  <div id="rUploadStatus" class="small"></div>
  <h3>Danh sách File thay thế</h3>
  <div id="replacementFileList" class="muted">Đăng nhập để tải dữ liệu.</div>
</section>
</div>
</div>

<div id="tab-theme" class="tab-panel"><section><h2>Trình thiết kế giao diện App</h2><p class="small">Chỉnh màu sắc, hình nền, khung thẻ, nút, viền, khoảng cách và hiệu ứng cho cả 3 tab Trang chủ, Tính năng, Cài đặt. Xem trước và bấm thử luồng trong từng tab trước khi xuất bản.</p><div class="row"><button onclick="setThemeEditorMode('design')">Kéo thả</button><button class="secondary" onclick="setThemeEditorMode('style')">Tùy chỉnh</button></div></section><div class="theme-grid"><section id="themeDesignPanel"><h3>Thành phần – kéo để sắp xếp</h3><div id="themeComponents"></div></section><section id="themeStylePanel"><h3>Vị trí & kích thước theo màn hình</h3><p class="small">X/Y tính bằng điểm iPhone; tỷ lệ theo phần trăm; chiều rộng tối đa (0 = tự động). Điều chỉnh độc lập cho từng trang.</p><div id="screenLayoutControls" class="theme-grid"></div><button type="button" class="secondary" onclick="resetScreenLayouts()">Khôi phục vị trí mặc định</button><h3>Vị trí từng thành phần</h3><p class="small">Mỗi thành phần có X/Y, tỷ lệ và chiều rộng riêng. Để mặc định 0/0/100/0 nếu không muốn thay đổi.</p><div id="componentLayoutControls" class="theme-grid"></div><button type="button" class="secondary" onclick="resetComponentLayouts()">Khôi phục vị trí thành phần</button><h3>Thông số</h3><label>Tiêu đề<input id="themeTitle" oninput="previewTheme()"></label><label>Mô tả<input id="themeSubtitle" oninput="previewTheme()"></label><h3>Hình nền từng trang</h3><p class="small">Mỗi trang có URL riêng hoặc tải file trực tiếp. Hỗ trợ JPG, PNG, WebP và MP4 (H.264), tối đa 90 MB mỗi file.</p><div class="theme-background-editor"><h3>Trang chủ</h3><label>Loại nền<select id="homeBackgroundType" onchange="previewTheme()"><option value="image">Ảnh tĩnh</option><option value="video">Video nền</option></select></label><label>URL ảnh/video HTTPS<input id="homeBackgroundURL" type="url" placeholder="Dán URL HTTPS hoặc tải file bên dưới" oninput="previewTheme()"></label><label>Chọn file ảnh/video<input id="homeBackgroundFile" type="file" accept="image/jpeg,image/png,image/webp,video/mp4"></label><button type="button" class="secondary" onclick="uploadThemeBackground('home')">Tải file lên</button><span id="homeUploadStatus" class="small"></span></div><div class="theme-background-editor"><h3>Trang chức năng</h3><label>Loại nền<select id="featuresBackgroundType" onchange="previewTheme()"><option value="image">Ảnh tĩnh</option><option value="video">Video nền</option></select></label><label>URL ảnh/video HTTPS<input id="featuresBackgroundURL" type="url" placeholder="Dán URL HTTPS hoặc tải file bên dưới" oninput="previewTheme()"></label><label>Chọn file ảnh/video<input id="featuresBackgroundFile" type="file" accept="image/jpeg,image/png,image/webp,video/mp4"></label><button type="button" class="secondary" onclick="uploadThemeBackground('features')">Tải file lên</button><span id="featuresUploadStatus" class="small"></span></div><div class="theme-background-editor"><h3>Trang cài đặt</h3><label>Loại nền<select id="settingsBackgroundType" onchange="previewTheme()"><option value="image">Ảnh tĩnh</option><option value="video">Video nền</option></select></label><label>URL ảnh/video HTTPS<input id="settingsBackgroundURL" type="url" placeholder="Dán URL HTTPS hoặc tải file bên dưới" oninput="previewTheme()"></label><label>Chọn file ảnh/video<input id="settingsBackgroundFile" type="file" accept="image/jpeg,image/png,image/webp,video/mp4"></label><button type="button" class="secondary" onclick="uploadThemeBackground('settings')">Tải file lên</button><span id="settingsUploadStatus" class="small"></span></div><p class="small">Video tự chạy, tắt tiếng và lặp lại. iPhone có thể không tự phát khi chế độ tiết kiệm pin đang bật.</p><h3>Thông báo từ xa trong ứng dụng</h3><label><input id="themeAnnouncementEnabled" type="checkbox"> Hiện thông báo</label><label>Nội dung thông báo<input id="themeAnnouncement" maxlength="240" placeholder="Thông báo sẽ cập nhật tới app mà không cần build IPA"></label><p class="small">Chỉ thay đổi nội dung/hiển thị thông báo; xuất bản để áp dụng ngay khi app đồng bộ.</p><h3>Điều khiển thành phần trong App</h3><div class="theme-background-editor"><label><input id="themeShowDeviceStatus" type="checkbox" checked> Hiện trạng thái thiết bị</label><label><input id="themeShowLaunchGame" type="checkbox" checked> Hiện khu vực mở game</label><label><input id="themeShowCleaner" type="checkbox" checked> Hiện nút dọn dẹp</label><label><input id="themeShowSystemFooter" type="checkbox" checked> Hiện trạng thái hệ thống và thông tin nhà phát triển</label><label><input id="themeShowGameCard" type="checkbox" checked> Hiện thẻ Free Fire VN trong Tính năng</label><label><input id="themeShowAimCategory" type="checkbox" checked> Hiện danh mục AIM</label><label><input id="themeShowModCategory" type="checkbox" checked> Hiện danh mục MOD</label><label><input id="themeShowLocationCategory" type="checkbox" checked> Hiện danh mục ĐỊNH VỊ</label><label>Tên game hiển thị<input id="themeGameTitle" maxlength="40" value="Free Fire VN"></label><label>Bundle ID hiển thị<input id="themeGameBundleLabel" maxlength="100" value="com.garena.ffvn"></label><label>URL Scheme mở game<input id="themeGameURLScheme" maxlength="64" value="freefirevn" placeholder="freefirevn"><span class="small">Ví dụ freefirevn — đây là scheme mở game, không phải Bundle ID.</span></label></div><h3>Nhạc nền ứng dụng</h3><label><input id="themeMusicEnabled" type="checkbox" checked> Bật nhạc nền</label><label>Âm lượng nhạc <span id="themeMusicVolumeValue">50%</span><input id="themeMusicVolume" type="range" min="0" max="100" step="1" value="50" oninput="document.getElementById('themeMusicVolumeValue').textContent=this.value+'%'"></label><label>URL nhạc MP3 HTTPS<input id="themeMusicURL" type="url" placeholder="Dán link MP3 HTTPS"></label><label>Tải file nhạc MP3<input id="musicBackgroundFile" type="file" accept="audio/mpeg,.mp3"></label><button type="button" class="secondary" onclick="uploadThemeBackground('music')">Tải nhạc lên</button><span id="musicUploadStatus" class="small"></span><p class="small">Nhạc nền phát lặp lại. Hỗ trợ MP3, tối đa 90 MB. Xuất bản để áp dụng cho app.</p><label>Màu chủ đạo<input id="themeAccent" type="color" oninput="previewTheme()"></label>
<label>Màu nền thẻ<input id="themeCardColor" type="color" value="#ffffff" oninput="previewTheme()"></label>
<label>Màu viền thẻ<input id="themeCardBorderColor" type="color" value="#ffffff" oninput="previewTheme()"></label>
<label>Màu chữ chính<input id="themePrimaryTextColor" type="color" value="#ffffff" oninput="previewTheme()"></label>
<label>Màu chữ phụ<input id="themeSecondaryTextColor" type="color" value="#b3b3b3" oninput="previewTheme()"></label>
<label>Màu thanh Patch khi tắt<input id="themePatchOffTrackColor" type="color" value="#ffffff" oninput="previewTheme()"></label>
<label>Màu núm Patch khi tắt<input id="themePatchOffKnobColor" type="color" value="#ffffff" oninput="previewTheme()"></label>
<label>Màu thanh Patch khi bật<input id="themePatchOnTrackColor" type="color" value="#ffffff" oninput="previewTheme()"></label>
<label>Màu núm Patch khi bật<input id="themePatchOnKnobColor" type="color" value="#000000" oninput="previewTheme()"></label>
<label>Bo góc thẻ <span id="themeCardRadiusValue">16 px</span><input id="themeCardCornerRadius" type="range" min="0" max="36" step="1" value="16" oninput="document.getElementById('themeCardRadiusValue').textContent=this.value+' px';previewTheme()"></label>
<label>Độ dày viền <span id="themeBorderWidthValue">0.7 px</span><input id="themeCardBorderWidth" type="range" min="0" max="6" step="0.1" value="0.7" oninput="document.getElementById('themeBorderWidthValue').textContent=this.value+' px';previewTheme()"></label>
<label>Chiều rộng nút Patch <span id="themeSwitchWidthValue">50 px</span><input id="themePatchSwitchWidth" type="range" min="42" max="90" step="1" value="50" oninput="document.getElementById('themeSwitchWidthValue').textContent=this.value+' px';previewTheme()"></label>
<label>Chiều cao nút Patch <span id="themeSwitchHeightValue">30 px</span><input id="themePatchSwitchHeight" type="range" min="24" max="48" step="1" value="30" oninput="document.getElementById('themeSwitchHeightValue').textContent=this.value+' px';previewTheme()"></label><h3>Tùy chỉnh toàn bộ màu giao diện</h3>
<label>Màu nền dự phòng<input id="themeBackgroundColor" type="color" value="#000000" oninput="previewTheme()"></label>
<label>Màu phủ lên ảnh nền<input id="themeBackgroundOverlayColor" type="color" value="#000000" oninput="previewTheme()"></label>
<label>Màu nút hành động<input id="themeButtonColor" type="color" value="#22c55e" oninput="previewTheme()"></label>
<label>Màu chữ trên nút<input id="themeButtonTextColor" type="color" value="#000000" oninput="previewTheme()"></label>
<label>Màu biểu tượng<input id="themeIconColor" type="color" value="#ffffff" oninput="previewTheme()"></label>
<label>Màu thanh tab dưới<input id="themeTabBarColor" type="color" value="#000000" oninput="previewTheme()"></label>
<label>Màu đường viền thanh tab<input id="themeTabBarBorderColor" type="color" value="#333333" oninput="previewTheme()"></label>
<label>Kiểu khung thẻ<select id="themeCardShape" onchange="previewTheme()"><option value="rounded">Bo góc</option><option value="square">Vuông</option><option value="capsule">Viên thuốc</option></select></label>
<label>Bo góc nút <span id="themeButtonRadiusValue">16 px</span><input id="themeButtonCornerRadius" type="range" min="0" max="48" step="1" value="16" oninput="document.getElementById('themeButtonRadiusValue').textContent=this.value+' px';previewTheme()"></label>
<label>Khoảng cách giữa các khối <span id="themeSectionSpacingValue">18 px</span><input id="themeSectionSpacing" type="range" min="4" max="40" step="1" value="18" oninput="document.getElementById('themeSectionSpacingValue').textContent=this.value+' px';previewTheme()"></label>
<label>Độ đổ bóng thẻ <span id="themeShadowRadiusValue">0 px</span><input id="themeCardShadowRadius" type="range" min="0" max="30" step="1" value="0" oninput="document.getElementById('themeShadowRadiusValue').textContent=this.value+' px';previewTheme()"></label>
<label>Màu đổ bóng<input id="themeCardShadowColor" type="color" value="#000000" oninput="previewTheme()"></label>
<label>Đệm bên trong thẻ <span id="themeCardPaddingValue">16 px</span><input id="themeCardPadding" type="range" min="4" max="32" step="1" value="16" oninput="document.getElementById('themeCardPaddingValue').textContent=this.value+' px';previewTheme()"></label>
<label>Độ tối nền<input id="themeOverlay" type="range" min="0" max="0.9" step="0.05" oninput="previewTheme()"></label><label>Độ trong suốt thẻ<input id="themeCardOpacity" type="range" min="0.05" max="0.5" step="0.05" oninput="previewTheme()"></label><label>Tab Trang chủ<input id="themeTabHome" oninput="previewTheme()"></label><label>Tab Tính năng<input id="themeTabFeatures" oninput="previewTheme()"></label><label>Tab Cài đặt<input id="themeTabSettings" oninput="previewTheme()"></label><label>Tên tiêu đề màn hình Patch<input id="themePatchTitle" oninput="previewTheme()"></label><h3>Ghi chú hướng dẫn dưới danh mục Patch</h3><label>Dòng nhỏ dưới AIM<textarea id="themePatchAimNote" rows="2" maxlength="100" oninput="previewTheme()" placeholder="Ví dụ: Hướng dẫn cài đặt và sử dụng AIM"></textarea></label><label>Dòng nhỏ dưới MOD<textarea id="themePatchModNote" rows="2" maxlength="100" oninput="previewTheme()" placeholder="Ví dụ: Ghi chú các bản MOD và cách bật"></textarea></label><label>Dòng nhỏ dưới ĐỊNH VỊ<textarea id="themePatchLocationNote" rows="2" maxlength="100" oninput="previewTheme()" placeholder="Ví dụ: Hướng dẫn sử dụng tính năng định vị"></textarea></label><h3>Đổi tên Patch hiển thị</h3><p class="small">Tên mới chỉ áp dụng trong App, không đổi file gốc.</p><div id="themePatchNames" class="small">Đang tải...</div></section><section class="theme-preview-wrap" id="themePreviewSection"><h3>Xem trước iPhone · Chạm để chọn và kéo thành phần</h3><div class="visual-editor-tools"><span class="hint">Chạm vào thẻ/nút trong màn hình iPhone để chọn, sau đó kéo để đổi vị trí.</span><button type="button" class="secondary" onclick="resetVisualSelection()">Đặt lại vị trí</button></div><div id="visualSelection">Chưa chọn thành phần</div><div id="visualInspector"><label>X<input type="number" data-visual-field="x" value="0"></label><label>Y<input type="number" data-visual-field="y" value="0"></label><label>Tỷ lệ %<input type="number" data-visual-field="scale" min="50" max="150" value="100"></label><label>Rộng<input type="number" data-visual-field="width" min="0" value="0"></label><button type="button" class="secondary" onclick="applyVisualInspector()">Áp dụng thuộc tính</button></div><div class="device-page-switch"><button type="button" class="secondary" onclick="setThemePreviewPage(0)">⌂ Trang chủ</button><button type="button" class="secondary" onclick="setThemePreviewPage(1)">▦ Tính năng</button><button type="button" class="secondary" onclick="setThemePreviewPage(2)">⚙ Cài đặt</button><button type="button" class="secondary" onclick="setThemePreviewPage(3)">ⓘ Info</button></div><h3>Thông tin trang Info trong ứng dụng</h3><label>Tiêu đề Info<input id="infoTitle" maxlength="80" value="Giới thiệu ứng dụng"></label><label>Mô tả<textarea id="infoDescription" rows="3" maxlength="500">Thông tin và hỗ trợ ứng dụng</textarea></label><label>Phiên bản hiển thị<input id="infoVersion" maxlength="40" placeholder="Ví dụ: 3.2.8"></label><label>Nhà phát triển<input id="infoDeveloper" maxlength="80" value="TienDat"></label><label>Nhãn nút liên hệ<input id="infoContactLabel" maxlength="80" value="LIÊN HỆ ZALO ADMIN"></label><label>Liên kết liên hệ HTTPS<input id="infoContactURL" type="url" placeholder="https://..."></label><section id="studioBuilderPanel" class="studio-builder">
 <div class="studio-head"><div><h3>Visual Studio · Thiết kế màn hình</h3><p>Thêm màn hình và thành phần vào bản thiết kế. Chọn một thành phần để sửa nội dung và kiểu dáng.</p></div><button type="button" onclick="studioAddScreen()">＋ Màn hình</button></div>
 <div class="studio-addbar">
  <button type="button" class="secondary" onclick="studioAddElement('text')">＋ Văn bản</button>
  <button type="button" class="secondary" onclick="studioAddElement('button')">＋ Nút</button>
  <button type="button" class="secondary" onclick="studioAddElement('card')">＋ Thẻ</button>
  <button type="button" class="secondary" onclick="studioAddElement('image')">＋ Ảnh URL</button>
  <button type="button" class="secondary" onclick="studioAddElement('spacer')">＋ Khoảng trống</button>
  <button type="button" class="secondary" onclick="studioExportJSON()">⇩ Xuất JSON</button>
  <button type="button" class="secondary" onclick="document.getElementById('studioImportFile').click()">⇧ Nhập JSON</button>
  <input id="studioImportFile" class="hidden" type="file" accept=".json,application/json" onchange="studioImportJSON(this)">
 </div>
 <div class="studio-columns">
  <div><b>Màn hình & lớp</b><div id="studioLayers"></div><div class="studio-screen-actions"><button type="button" class="secondary" onclick="studioRenameScreen()">Đổi tên màn hình</button><button type="button" class="danger" onclick="studioDeleteScreen()">Xóa màn hình</button></div><p class="small">Chọn màn hình ở danh sách để chỉnh sửa. Màn hình mới sẽ xuất hiện thành tab riêng trong app.</p></div>
  <div><b>Thuộc tính thành phần</b><div id="studioInspector"><p class="small">Chọn thành phần vừa thêm để chỉnh sửa.</p></div></div>
 </div>
 <p class="small">Bản thiết kế này được lưu cùng cấu hình giao diện. Để các màn hình/thành phần mới xuất hiện trong IPA, cần tích hợp bộ đọc thiết kế tương ứng vào SwiftUI app.</p>
</section>
<div class="phone-frame"><div id="themePreview" class="phone-screen" style="position:relative"><video id="themePreviewVideo" class="hidden" muted autoplay loop playsinline style="position:absolute;inset:0;width:100%;height:100%;object-fit:cover;z-index:0;pointer-events:none"></video><div class="device-statusbar"><span>9:41</span><span>●  Wi-Fi  ▰</span></div><div id="themePreviewContent" style="position:relative;z-index:1;height:calc(100% - 24px);display:flex;flex-direction:column"><div id="previewPageBody" style="flex:1;overflow:hidden;text-align:left"></div><footer id="previewTabs" aria-label="App navigation"></footer></div></div></div></section></div><section><button class="secondary" onclick="loadTheme()">Tải lại</button><button class="secondary" onclick="saveTheme(false)">Lưu bản nháp</button><button onclick="saveTheme(true)">Xuất bản</button><span id="themeStatus" class="small"></span><h3>Lịch sử cấu hình · tối đa 30 phiên bản</h3><p class="small">Rollback sẽ tạo phiên bản mới từ cấu hình cũ, không xóa lịch sử.</p><button class="secondary" onclick="loadThemeHistory()">Làm mới lịch sử</button><div id="themeHistory" class="small">Chưa tải lịch sử.</div></section></div>
<div id="tab-loadui" class="tab-panel">
<section>
  <div class="row spread"><h2>Quản lý giao diện Load</h2><button class="secondary" onclick="loadLicenseUIConfig()">Tải cấu hình</button></div>
  <p class="small">Điều khiển riêng màn hình Load khi mở ứng dụng. Để trống URL nào thì ứng dụng dùng giao diện mặc định tương ứng.</p>
  <label>Video nền Load (URL HTTPS MP4)<input id="loadVideoURL" type="url" placeholder="https://.../load-background.mp4" style="width:100%"></label>
  <label>Ảnh nền Load (URL HTTPS)<input id="loadImageURL" type="url" placeholder="https://.../load-background.jpg" style="width:100%"></label>
  <label>Logo Load (URL HTTPS)<input id="loadLogoURL" type="url" placeholder="https://.../logo.png" style="width:100%"></label>
  <label>Độ phủ tối nền Load: <output id="loadOverlayOpacityValue">0.32</output><input id="loadOverlayOpacity" type="range" min="0" max="0.95" step="0.01" value="0.32" oninput="document.getElementById('loadOverlayOpacityValue').value=this.value"></label>
  <div class="row"><button onclick="saveLicenseUIConfig()">Lưu giao diện Load</button><span id="loadUIStatus" class="small"></span></div>
</section>
</div>

<div id="tab-keyui" class="tab-panel">
<section>
  <div class="row spread"><h2>Quản lý giao diện License Key</h2><button class="secondary" onclick="loadLicenseUIConfig()">Tải cấu hình</button></div>
  <p class="small">Các thiết lập này áp dụng cho màn hình KÍCH HOẠT LICENSE trong ứng dụng iOS. Để trống URL nào thì dùng thành phần mặc định.</p>
  <label>Video nền Key (URL HTTPS MP4)<input id="keyVideoURL" type="url" placeholder="https://.../key-background.mp4" style="width:100%"></label>
  <label>Ảnh nền Key (URL HTTPS)<input id="keyImageURL" type="url" placeholder="https://.../key-background.jpg" style="width:100%"></label>
  <label>Logo Key (URL HTTPS)<input id="keyLogoURL" type="url" placeholder="https://.../key-logo.png" style="width:100%"></label>
  <label>Độ phủ tối toàn màn hình Key: <output id="keyOverlayOpacityValue">0.12</output><input id="keyOverlayOpacity" type="range" min="0" max="0.95" step="0.01" value="0.12" oninput="document.getElementById('keyOverlayOpacityValue').value=this.value"></label>
  <label>Độ mờ khung nhập Key (0 = trong suốt, 1 = đục): <output id="keyCardOpacityValue">0.10</output><input id="keyCardOpacity" type="range" min="0" max="1" step="0.01" value="0.10" oninput="document.getElementById('keyCardOpacityValue').value=this.value"></label>
  <div class="row"><button onclick="saveLicenseUIConfig()">Lưu giao diện Key</button><span id="keyUIStatus" class="small"></span></div>
</section>
</div>

<div id="tab-ipa" class="tab-panel">
<section>
  <div class="row spread"><h2>IPA chính thức</h2>
    <button class="secondary" onclick="loadOfficialIPA()">Làm mới</button></div>
  <p class="small">Chỉ IPA có SHA-256 Info.plist trùng với bản được duyệt mới kích hoạt License, xác minh và tải / áp dụng Patch được. Upload IPA mới sẽ thay thế bản đang duyệt.</p>
  <div class="row">
    <input id="officialIPAFile" type="file" accept=".ipa,application/octet-stream">
    <button onclick="uploadOfficialIPA()">Duyệt IPA này</button>
    <button class="danger" onclick="disableOfficialIPA()">Tắt whitelist</button>
    <button class="secondary" onclick="setAllOfficialIPAChecks(true)">Chọn tất cả</button>
    <button class="secondary" onclick="setAllOfficialIPAChecks(false)">Bỏ chọn</button>
    <button class="danger" onclick="deleteSelectedOfficialIPA()">Xóa các IPA đã tích</button>
  </div>
  <div id="officialIPAStatus" class="small"></div>
  <div id="officialIPAList" class="muted">Đăng nhập để tải dữ liệu.</div>
</section>
</div>
</div>
</main>

<div id="admin-js-diagnostic" class="small" style="margin:8px 0;padding:8px;background:#fff7ed;border:1px solid #fed7aa;border-radius:8px">Admin build 2026-11-27 · Đang kiểm tra JavaScript...</div>
<script>
(function(){
  var box=document.getElementById('admin-js-diagnostic');
  window.__adminReady=false;
  window.__adminDoLogin=null;
  window.login=function(){
    if(typeof window.__adminDoLogin==='function')return window.__adminDoLogin();
    if(box)box.textContent='ADMIN JS CHƯA KHỞI TẠO: script chính chưa đăng ký hàm đăng nhập.';
  };
  window.addEventListener('error',function(e){
    if(box)box.textContent='LỖI JAVASCRIPT: '+(e.message||'Không rõ')+' · dòng '+(e.lineno||'?');
  });
  window.addEventListener('unhandledrejection',function(e){
    if(box)box.textContent='LỖI TÁC VỤ: '+String(e.reason&&e.reason.message||e.reason||'Không rõ');
  });
})();
</script>
<script>
var adminDiag=document.getElementById("admin-js-diagnostic");
if(adminDiag)adminDiag.textContent="Admin JS: đang khởi chạy...";
let token='';
try{token=sessionStorage.getItem('ipa_admin_token')||'';}catch(storageError){}
let allDevices=[];
let searchTimer=null;
document.getElementById('token').value=token;

function showTab(name){
  const allowed=['system','keys','patch','ipa','theme','loadui','keyui'];
  const meta={
    system:['WORKSPACE / OVERVIEW','Tổng quan hệ thống','Theo dõi vận hành và truy cập nhanh các công cụ quản trị.'],
    keys:['WORKSPACE / ACCESS','License & thiết bị','Tạo khóa, theo dõi trạng thái và quản lý thiết bị đã liên kết.'],
    patch:['RELEASES / PATCH STORE','Quản lý Patch','Phát hành gói, gán phiên bản và quản lý file thay thế.'],
    ipa:['RELEASES / OFFICIAL IPA','IPA chính thức','Kiểm soát whitelist và các bản IPA được phép hoạt động.'],
    theme:['APP EXPERIENCE / DESIGN','Thiết kế ứng dụng','Tùy chỉnh giao diện, bố cục và trải nghiệm trong ứng dụng.'],
    loadui:['APP EXPERIENCE / LOADING','Màn hình tải','Quản lý hình ảnh, video và lớp phủ màn hình khởi động.'],
    keyui:['APP EXPERIENCE / ACTIVATION','Màn hình License','Tùy chỉnh trải nghiệm kích hoạt License trên iOS.']
  };
  if(!allowed.includes(name))name='system';
  for(const tab of allowed){
    document.getElementById('tab-'+tab).classList.toggle('active',tab===name);
    document.getElementById('tabBtn-'+tab).classList.toggle('active',tab===name);
  }
  const current=meta[name];
  const crumb=document.getElementById('workspaceCrumb');
  const title=document.getElementById('workspaceTitle');
  const description=document.getElementById('workspaceDescription');
  if(crumb)crumb.textContent=current[0];
  if(title)title.textContent=current[1];
  if(description)description.textContent=current[2];
  const refresh=document.querySelector('.workspace-heading .heading-actions button:first-child');
  if(refresh)refresh.style.display=name==='system'?'inline-flex':'none';
  try{sessionStorage.setItem('ipa_admin_tab',name);}catch{}
}

async function api(path,method='GET',data,rawBody){
  const opts={
    method,
    headers:{'Authorization':'Bearer '+token},
    cache:'no-store'
  };
  if(rawBody!==undefined){
    opts.headers['Content-Type']=rawBody.type||'application/octet-stream';
    opts.body=rawBody;
  }else if(data!==undefined){
    opts.headers['Content-Type']='application/json';
    opts.body=JSON.stringify(data);
  }
  const r=await fetch(path,opts);
  const j=await r.json().catch(()=>({error:'invalid_response'}));
  if(!r.ok) {
  const detail = j.detail ? ' | ' + j.detail : '';
  throw Error((j.error || 'HTTP ' + r.status) + detail);
}
  return j;
}
function esc(s){return String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
function date(v){return v?new Date(Number(v)*1000).toLocaleString():'Không giới hạn';}
function bytes(n){n=Number(n)||0;if(n<1024)return n+' B';if(n<1048576)return (n/1024).toFixed(1)+' KB';return (n/1048576).toFixed(2)+' MB';}
function statusOf(l){
  if(l.status!=='active')return 'blocked';
  if(l.unlimited || l.expires_at===null || l.expires_at===undefined)return 'active';
  if(Number(l.expires_at)<Date.now()/1000)return 'expired';
  return 'active';
}
async function login(){
  token=document.getElementById('token').value.trim();
  try{
    await api('/admin/api/licenses');
    try{sessionStorage.setItem('ipa_admin_token',token);}catch(storageError){}
    document.getElementById('auth').textContent='Đã xác thực';
    await loadAll();
    await loadServerState();
    await loadPatches();
    await loadOfficialIPA();
    await loadReplacementFiles();
    await loadTheme();
    await loadLicenseUIConfig();
  }catch(e){document.getElementById('auth').textContent='Lỗi: '+e.message;}
}
window.__adminDoLogin=login;
window.__adminReady=true;
if(adminDiag)adminDiag.textContent="Admin JS: đã khởi chạy đầy đủ.";
function logout(){
  sessionStorage.removeItem('ipa_admin_token');token='';
  document.getElementById('token').value='';
  document.getElementById('auth').textContent='Đã đăng xuất';
  document.getElementById('licenses').textContent='Đăng nhập để tải dữ liệu.';
  document.getElementById('devices').textContent='Đăng nhập để tải dữ liệu.';
  document.getElementById('patchList').textContent='Đăng nhập để tải dữ liệu.';
}
async function loadServerState(){
  try{
    const j=await api('/admin/api/server-mode');
    const mode=j.mode||'normal';
    const el=document.getElementById('serverState');
    el.textContent=mode==='locked'?'ĐÃ KHÓA KHẨN CẤP':mode==='maintenance'?'ĐANG BẢO TRÌ':'ĐANG HOẠT ĐỘNG';
    el.className='pill '+(mode==='normal'?'active':'blocked');
    document.getElementById('serverMessage').textContent=j.message||'Máy chủ đang hoạt động bình thường.';
  }catch(e){document.getElementById('serverState').textContent='Chưa đăng nhập';document.getElementById('serverMessage').textContent=e.message;}
}
async function setServerMode(mode){
  const labels={locked:'KHÓA KHẨN CẤP',maintenance:'BẬT CHẾ ĐỘ BẢO TRÌ',normal:'MỞ KHÓA VÀ CHO PHÉP APP HOẠT ĐỘNG'};
  if(!confirm('Xác nhận: '+labels[mode]+'?'))return;
  const message=mode==='locked'?'Máy chủ đã bị khóa. Vui lòng liên hệ quản trị viên.':mode==='maintenance'?'Máy chủ đang bảo trì. Vui lòng thử lại sau.':'Máy chủ hoạt động bình thường.';
  try{await api('/admin/api/server-mode','POST',{mode,message});await loadServerState();alert('Đã cập nhật trạng thái máy chủ.');}
  catch(e){alert('Không cập nhật được: '+e.message);}
}
async function createLicense(){
  try{
    const j=await api('/admin/api/licenses','POST',{
      label:document.getElementById('label').value,
      days:Number(document.getElementById('days').value||30),
      maxDevices:Number(document.getElementById('max').value||1)
    });
    const box=document.getElementById('created');
    box.classList.remove('hidden');
    box.innerHTML='<b>License Key mới — hãy lưu ngay:</b><p class="key" id="newKey"></p><div class="actions"><button onclick="copyNewKey()">Sao chép Key</button></div><div class="small">Key được mã hóa trong cơ sở dữ liệu.</div>';
    document.getElementById('newKey').textContent=j.licenseKey;
    window.currentNewKey=j.licenseKey;
    await loadAll();
  }catch(e){alert('Không tạo được License: '+e.message);}
}
function copyNewKey(){
  if(window.currentNewKey)navigator.clipboard?.writeText(window.currentNewKey).then(()=>alert('Đã sao chép Key')).catch(()=>alert('Hãy nhấn giữ để sao chép Key.'));
}
function scheduleLicenseSearch(){
  clearTimeout(searchTimer);
  searchTimer=setTimeout(loadLicenses,350);
}
async function loadAll(){
  await Promise.all([loadLicenses(),loadDevices()]);
}
async function loadLicenses(){
  try{
    const q=document.getElementById('licenseSearch').value.trim();
    const status=document.getElementById('licenseStatus').value;
    const params=new URLSearchParams();
    if(q)params.set('search',q);
    if(status!=='all')params.set('status',status);
    const j=await api('/admin/api/licenses?'+params.toString());
    const el=document.getElementById('licenses');
    el.replaceChildren();
    const ls=j.licenses||[];
    document.getElementById('statTotal').textContent=j.stats?.total??'—';
    document.getElementById('statActive').textContent=j.stats?.active??'—';
    document.getElementById('statBlocked').textContent=j.stats?.blocked??'—';
    document.getElementById('statExpired').textContent=j.stats?.expired??'—';
    document.getElementById('statDevices').textContent=j.stats?.devices??'—';
    if(!ls.length){el.textContent='Không tìm thấy License phù hợp.';return;}
    for(const l of ls){
      const statusNow=statusOf(l);
      const isUnlimited=l.unlimited||l.expires_at===null||l.expires_at===undefined;
      const wrap=document.createElement('div');wrap.className='item';
      const hint=l.key_full||('Key cũ: không thể khôi phục (chỉ lưu SHA-256)');
      const statusLabel=statusNow==='active'?'ĐANG HOẠT ĐỘNG':statusNow==='expired'?'ĐÃ HẾT HẠN':'ĐÃ KHÓA';
      const linked=Number(l.device_count||0);
      const total=Number(l.total_devices||0);
      wrap.innerHTML=
        '<div class="item-head"><div><div class="item-title">'+esc(l.label||'Không có tên')+'</div>'+
        '<span class="pill '+statusNow+'">'+statusLabel+'</span>'+(isUnlimited?' <span class="pill unlimited">KHÔNG GIỚI HẠN</span>':'')+'</div>'+
        '<div class="small">Tạo: '+esc(date(l.created_at))+'</div></div>'+
        '<p><b>License Key:</b> <span class="key">'+esc(hint)+'</span>'+(l.key_full?' <button class="secondary" data-action="copykey">Sao chép Key</button>':'')+'</p>'+
        '<p class="small">Mã License ID: <code>'+esc(l.id)+'</code></p>'+
        '<p class="small">Hết hạn: '+esc(date(l.expires_at))+' · Trạng thái liên kết: '+(linked>0?'<span class="pill active">ĐANG LIÊN KẾT</span>':'<span class="pill blocked">CHƯA LIÊN KẾT</span>')+' · Thiết bị hoạt động: <b>'+linked+'/'+esc(l.max_devices)+'</b> · Tổng thiết bị đã/đang liên kết: '+total+'</p>'+
        '<div class="actions">'+
        '<button class="'+(l.status==='active'?'danger':'')+'" data-action="toggle">'+(l.status==='active'?'Khóa License':'Mở khóa License')+'</button>'+
        '<button class="secondary" data-action="rename">Đổi tên / ghi chú</button>'+
        (isUnlimited?'':'<button class="secondary" data-action="extend">Gia hạn</button>')+
        '<button class="secondary" data-action="copyid">Sao chép ID</button>'+
        '<button class="secondary" data-action="devices">Quản lý thiết bị ('+total+')</button>'+
        (total>0?'<button class="danger" data-action="logout-all">ĐĂNG XUẤT TẤT CẢ THIẾT BỊ</button>':'')+
        '</div>'+
        '<div class="license-devices" data-license-devices hidden></div>';
      wrap.querySelector('[data-action="toggle"]').onclick=()=>licenseAction(l.id,l.status==='active'?'revoke':'activate');
      const logoutAllBtn=wrap.querySelector('[data-action="logout-all"]');
      if(logoutAllBtn)logoutAllBtn.onclick=()=>logoutAllLicenseDevices(l.id,total);
      wrap.querySelector('[data-action="devices"]').onclick=async()=>{
        const panel=wrap.querySelector('[data-license-devices]');
        if(!panel.hidden){panel.hidden=true;return;}
        if(!allDevices.length)await loadDevices();
        renderLicenseDevices(l.id,panel);
        panel.hidden=false;
      };
      wrap.querySelector('[data-action="rename"]').onclick=()=>renameLicense(l.id,l.label||'');
      const extendBtn=wrap.querySelector('[data-action="extend"]');
      if(extendBtn)extendBtn.onclick=()=>extendLicense(l.id);
      wrap.querySelector('[data-action="copyid"]').onclick=()=>copyText(l.id);
      const copyKey=wrap.querySelector('[data-action="copykey"]');if(copyKey)copyKey.onclick=()=>copyText(l.key_full);
      el.append(wrap);
    }
  }catch(e){document.getElementById('licenses').textContent='Lỗi tải License: '+e.message;}
}
function renderLicenseDevices(licenseId, container){
  container.replaceChildren();
  const rows=allDevices.filter(d=>String(d.license_id)===String(licenseId));
  if(!rows.length){
    const empty=document.createElement('p');
    empty.className='small muted';
    empty.textContent='License này hiện không có thiết bị đã liên kết.';
    container.append(empty);
    return;
  }
  const heading=document.createElement('p');
  heading.className='small';
  heading.textContent='Thiết bị thuộc License này ('+rows.length+'):';
  container.append(heading);
  for(const d of rows){
    const div=document.createElement('div');div.className='item';
    const title=document.createElement('div');title.className='item-title';
    title.textContent=d.device_id+' — '+(d.status==='blocked'?'ĐÃ KHÓA':'ĐANG HOẠT ĐỘNG');
    const info=document.createElement('p');info.className='small';
    info.textContent='Tên: '+(d.label||'—')+' · App: '+(d.app_version||'—')+' · Lần cuối: '+date(d.last_seen);
    const actions=document.createElement('div');actions.className='actions';
    const lock=document.createElement('button');
    lock.textContent=d.status==='blocked'?'Mở khóa thiết bị':'Khóa thiết bị';
    lock.className=d.status==='blocked'?'':'danger';
    lock.onclick=()=>deviceAction(d.device_id,d.status==='blocked'?'unblock':'block');
    const logout=document.createElement('button');
    logout.className='danger';
    logout.textContent='ĐĂNG XUẤT KEY / GỠ LIÊN KẾT';
    logout.onclick=()=>deviceAction(d.device_id,'delete');
    const copy=document.createElement('button');
    copy.className='secondary';copy.textContent='Sao chép Device ID';
    copy.onclick=()=>copyText(d.device_id);
    actions.append(lock,logout,copy);
    div.append(title,info,actions);
    container.append(div);
  }
}
async function reencryptAll(){
  if(!confirm('Chạy re-encrypt toàn bộ License sang khóa v2? Yêu cầu LICENSE_ENCRYPTION_KEY đã được cấu hình.'))return;
  try{
    const j=await api('/admin/api/licenses/reencrypt','POST',{});
    alert('Re-encrypt: tổng '+j.total+' · đã nâng cấp '+j.upgraded+' · bỏ qua '+j.skipped+' · lỗi '+j.failed);
    await loadLicenses();
  }catch(e){alert('Lỗi: '+e.message);}
}
async function loadDevices(){
  try{
    const q=(document.getElementById('deviceSearch').value||'').trim();
    const params=new URLSearchParams();if(q)params.set('search',q);
    const j=await api('/admin/api/devices?'+params.toString());
    allDevices=j.devices||[];
    renderDevices();
  }catch(e){document.getElementById('devices').textContent='Lỗi tải thiết bị: '+e.message;}
}
function renderDevices(){
  const q=(document.getElementById('deviceSearch').value||'').trim().toLowerCase();
  const el=document.getElementById('devices');el.replaceChildren();
  const rows=allDevices.filter(d=>(String(d.device_id)+' '+String(d.label)+' '+String(d.license_id)).toLowerCase().includes(q));
  if(!rows.length){el.textContent='Không tìm thấy thiết bị.';return;}
  for(const d of rows){
    const div=document.createElement('div');div.className='item';
    const title=document.createElement('div');title.className='item-title';title.textContent=d.device_id+' — '+d.status;
    const info=document.createElement('p');info.className='small';
    info.textContent='License: '+(d.label||'')+' · ID: '+d.license_id+' · App: '+(d.app_version||'—')+' · Lần cuối: '+date(d.last_seen);
    const actions=document.createElement('div');actions.className='actions';
    const b=document.createElement('button');b.textContent=d.status==='blocked'?'Mở khóa thiết bị':'Khóa thiết bị';b.className=d.status==='blocked'?'':'danger';
    b.onclick=()=>deviceAction(d.device_id,d.status==='blocked'?'unblock':'block');
    const reset=document.createElement('button');reset.className='danger';reset.textContent='ĐĂNG XUẤT KEY / GỠ LIÊN KẾT';reset.onclick=()=>deviceAction(d.device_id,'delete');
    const change=document.createElement('button');change.className='secondary';change.textContent='Đổi Key thiết bị';change.onclick=()=>changeDeviceKey(d.device_id);
    const copy=document.createElement('button');copy.className='secondary';copy.textContent='Sao chép Device ID';copy.onclick=()=>copyText(d.device_id);
    actions.append(b,reset,change,copy);div.append(title,info,actions);el.append(div);
  }
}
async function copyText(value){
  try{await navigator.clipboard.writeText(value);alert('Đã sao chép.');}
  catch{prompt('Sao chép nội dung này:',value);}
}
async function deviceAction(id,act){
  const msg=act==='delete'?'Đăng xuất License Key khỏi thiết bị và XÓA liên kết thiết bị này? Thiết bị sẽ phải xác thực/liên kết lại từ đầu.':(act==='block'?'Khóa thiết bị này?':'Mở khóa thiết bị này?');
  if(!confirm(msg+' Thao tác này có hiệu lực ngay.'))return;
  try{await api('/admin/api/devices/'+encodeURIComponent(id)+'/'+act,'POST',{});await loadAll();}
  catch(e){alert(e.message);}
}
async function changeDeviceKey(id){
  const licenseKey=prompt('Nhập License Key mới để chuyển thiết bị này sang:');
  if(licenseKey===null)return;
  if(!licenseKey.trim()){alert('Chưa nhập License Key.');return;}
  if(!confirm('Xác nhận chuyển thiết bị sang License Key mới?'))return;
  try{await api('/admin/api/devices/'+encodeURIComponent(id)+'/change-key','POST',{licenseKey:licenseKey.trim()});alert('Đã đổi Key thiết bị.');await loadAll();}
  catch(e){alert('Không đổi được Key: '+e.message);}
}
async function licenseAction(id,act){
  const msg=act==='revoke'?'Khóa License này? Thiết bị sẽ không thể xác thực nữa.':'Mở khóa License này?';
  if(!confirm(msg))return;
  try{await api('/admin/api/licenses/'+encodeURIComponent(id)+'/'+act,'POST',{});await loadAll();}
  catch(e){alert(e.message);}
}
async function logoutAllLicenseDevices(id,count){
  const warning='Bạn sắp đăng xuất '+count+' thiết bị khỏi License này.\\n\\nToàn bộ liên kết thiết bị sẽ bị xóa. Key và hạn sử dụng vẫn được giữ nguyên. Người còn biết key có thể đăng ký lại.\\n\\nBạn có chắc chắn muốn tiếp tục?';
  if(!confirm(warning))return;
  if(!confirm('XÁC NHẬN LẦN CUỐI: Gỡ liên kết TẤT CẢ thiết bị của riêng License này?'))return;
  try{
    const result=await api('/admin/api/licenses/'+encodeURIComponent(id)+'/logout-all','POST',{});
    alert('Đã đăng xuất '+Number(result.removed||0)+' thiết bị khỏi License.');
    await loadAll();
  }catch(e){alert('Không thể đăng xuất thiết bị: '+e.message);}
}
async function renameLicense(id,current){
  const label=prompt('Tên khách hàng / ghi chú mới:',current);
  if(label===null)return;
  try{await api('/admin/api/licenses/'+encodeURIComponent(id)+'/rename','POST',{label});await loadLicenses();}
  catch(e){alert(e.message);}
}
async function extendLicense(id){
  const days=Number(prompt('Gia hạn thêm bao nhiêu ngày?', '30'));
  if(!Number.isInteger(days)||days<1||days>3650){alert('Nhập số ngày từ 1 đến 3650.');return;}
  try{
    const j=await api('/admin/api/licenses/'+encodeURIComponent(id)+'/extend','POST',{days});
    if(j.unlimited){alert('License này là KHÔNG GIỚI HẠN — không cần gia hạn.');}
    await loadLicenses();
  }catch(e){alert(e.message);}
}

async function loadPatches(){
  try{
    const j=await api('/admin/api/patches');
    window.adminPatchRows=j.patches||[];
    renderReusePatchOptions();
    const el=document.getElementById('patchList'); el.replaceChildren();
    const rows=j.patches||[];
    if(!rows.length){el.textContent='Chưa có Patch nào.';return;}
    for(const p of rows){
      const div=document.createElement('div'); div.className='item';
      div.innerHTML=
        '<div class="item-head"><div><div class="item-title">'+esc(p.name)+' — v'+esc(p.version)+'</div>'+
        '<span class="pill '+(p.active?'active':'blocked')+'">'+(p.active?'ĐANG BẬT':'ĐÃ TẮT')+'</span> '+
        '<span class="pill">'+esc(p.channel)+'</span> <span class="pill">target '+esc(p.target)+'</span> <span class="pill">'+esc(({aim:'AIM',mod:'MOD',location:'ĐỊNH VỊ',legacy:'Tự phân loại'})[p.category]||p.category||'Tự phân loại')+'</span></div>'+
        '<div class="small">'+esc(new Date(Number(p.created_at)*1000).toLocaleString())+'</div></div>'+
        '<p class="small">Asset: '+esc(p.asset_name)+' · '+esc(bytes(p.size_bytes))+'</p>'+
        '<p class="small">IPA áp dụng: '+esc(p.official_ipa_file_name||"Tất cả IPA đã duyệt (Patch cũ)")+'</p>'+
        '<p class="small">Tương thích: iOS '+esc(p.min_ios_version||"16.0")+' – '+esc(p.max_ios_version||"không giới hạn")+' · Phần cứng: '+esc((p.hardware_families||["all"]).join(" | "))+'</p>'+
        '<p class="small">SHA-256: <code>'+esc(p.sha256)+'</code></p>'+
        '<p class="small">Release tag: <code>'+esc(p.release_tag)+'</code></p>'+
        (p.notes?'<p class="small">Ghi chú: '+esc(p.notes)+'</p>':'')+
        '<div class="actions">'+
        '<button data-action="toggle" class="'+(p.active?'danger':'')+'">'+(p.active?'Tắt':'Bật')+'</button>'+
        '<button class="secondary" data-action="copysha">Sao chép SHA-256</button>'+
        '<button class="secondary" data-action="compat">Sửa tương thích</button>'+
        '<button class="danger" data-action="delete">Xóa</button></div>';
      div.querySelector('[data-action="toggle"]').onclick=async()=>{
        try{await api('/admin/api/patches/'+encodeURIComponent(p.id)+'/toggle','POST',{active:!p.active});await loadPatches();}
        catch(e){alert(e.message);}
      };
      div.querySelector('[data-action="copysha"]').onclick=()=>copyText(p.sha256);
      div.querySelector('[data-action="compat"]').onclick=async()=>{
        const min=prompt('iOS tối thiểu (vd 16.0):',p.min_ios_version||'16.0');if(min===null)return;
        const max=prompt('iOS tối đa (để trống = không giới hạn):',p.max_ios_version||'');if(max===null)return;
        const families=prompt('Phần cứng: all | iphone | ipad | a10 | mã máy; nhiều giá trị cách nhau bằng |:',(p.hardware_families||['all']).join('|'));if(families===null)return;
        try{await api('/admin/api/patches/'+encodeURIComponent(p.id)+'/compatibility','POST',{minIOSVersion:min,maxIOSVersion:max,hardwareFamilies:families});await loadPatches();}
        catch(e){alert('Không cập nhật được tương thích: '+e.message);}
      };
      div.querySelector('[data-action="delete"]').onclick=async()=>{
        if(!confirm('Xóa Patch này khỏi D1 và GitHub Release?'))return;
        try{await api('/admin/api/patches/'+encodeURIComponent(p.id)+'/delete','POST',{});await loadPatches();}
        catch(e){alert(e.message);}
      };
      el.append(div);
    }
  }catch(e){document.getElementById('patchList').textContent='Lỗi: '+e.message;}
}

function renderReusePatchOptions(){
  const box=document.getElementById('pReusePatchList');if(!box)return;
  const rows=(window.adminPatchRows||[]).filter(p=>p.active);
  box.replaceChildren();
  if(!rows.length){box.textContent='Chưa có Patch đang bật để gán.';return;}
  const assignedNames=new Map((window.adminOfficialIPAs||[]).map(x=>[x.id,x.file_name]));
  rows.forEach(p=>{
    const label=document.createElement('label');
    label.style.cssText='display:flex;gap:10px;align-items:flex-start;padding:10px;border:1px solid var(--border,#333);border-radius:10px;margin:7px 0;cursor:pointer';
    const input=document.createElement('input');input.type='checkbox';input.className='reuse-patch-check';input.value=p.id;input.style.marginTop='3px';
    const info=document.createElement('span');info.style.flex='1';
    const targets=String(p.assigned_ipa_ids||'').split(',').filter(Boolean).map(id=>assignedNames.get(id)||'IPA không còn hoạt động');
    info.innerHTML='<strong>'+esc(p.name)+' · v'+esc(p.version)+'</strong><div class="small">Target '+esc(p.target)+' · '+esc(p.channel)+' · '+esc(({aim:'AIM',mod:'MOD',location:'ĐỊNH VỊ',legacy:'Tự phân loại'})[p.category]||p.category||'Tự phân loại')+'</div><div class="small">Đang gán: '+esc(targets.length?targets.join(', '):'Chưa gán IPA cụ thể (Patch cũ)')+'</div>';
    label.append(input,info);box.append(label);
  });
}
function setAllReusePatches(checked){
  document.querySelectorAll('#pReusePatchList .reuse-patch-check').forEach(el=>{el.checked=checked;});
}
async function assignExistingPatch(){
  const officialIPAId=document.getElementById('pReuseIPA').value;
  const patchIds=Array.from(document.querySelectorAll('#pReusePatchList .reuse-patch-check:checked')).map(el=>el.value);
  if(!officialIPAId){alert('Chọn IPA đích trước.');return;}
  if(!patchIds.length){alert('Chọn ít nhất một Patch muốn gán.');return;}
  const ipa=(window.adminOfficialIPAs||[]).find(x=>x.id===officialIPAId);
  const names=patchIds.map(id=>(window.adminPatchRows||[]).find(p=>p.id===id)?.name||id);
  if(!confirm('Gán '+patchIds.length+' Patch đã chọn cho IPA “'+(ipa?.file_name||'mới')+'”? Các IPA đang được gán trước đó vẫn được giữ nguyên.'))return;
  const status=document.getElementById('pUploadStatus');status.textContent='Đang gán '+patchIds.length+' Patch...';
  let success=0,failed=[];
  for(const patchId of patchIds){
    try{await api('/admin/api/patches/'+encodeURIComponent(patchId)+'/assign','POST',{officialIPAId});success++;}
    catch(e){failed.push((names[patchIds.indexOf(patchId)]||patchId)+': '+e.message);}
  }
  status.textContent=failed.length
    ?'Đã gán '+success+'/'+patchIds.length+' Patch. Lỗi: '+failed.join(' | ')
    :'Đã gán thành công '+success+' Patch cho '+(ipa?.file_name||'IPA mới')+'.';
  await loadPatches();
}
async function renderThemePatchNames(saved){
  const box=document.getElementById('themePatchNames');if(!box)return;
  try{const j=await api('/admin/api/patches');const rows=j.patches||[];box.replaceChildren();if(!rows.length){box.textContent='Chưa có Patch.';return;}
    rows.forEach(p=>{const label=document.createElement('label');label.textContent=p.name+' · v'+p.version;const input=document.createElement('input');input.dataset.themePatchId=p.id;input.placeholder=p.name;input.value=(saved||{})[p.id]||'';input.oninput=previewTheme;label.append(input);box.append(label);});
  }catch(e){box.textContent='Không tải được danh sách Patch: '+e.message;}
}
async function loadOfficialIPA(){
  try{
    const j=await api('/admin/api/official-ipa');
    const el=document.getElementById('officialIPAList');el.replaceChildren();
    const approved=j.officialIPAs||[];
    const select=document.getElementById('pOfficialIPA');
    select.replaceChildren();
    const replacementSelect=document.getElementById('rOfficialIPA');
    if(replacementSelect){const prev=replacementSelect.value;replacementSelect.replaceChildren(new Option('Chọn IPA áp dụng',''));approved.forEach(ipa=>replacementSelect.add(new Option(ipa.file_name+' · '+new Date(Number(ipa.created_at)*1000).toLocaleString(),ipa.id)));if(approved.some(ipa=>ipa.id===prev))replacementSelect.value=prev;}
    if(!approved.length){
      const option=document.createElement('option');option.value='';option.textContent='Chưa có IPA được duyệt';select.append(option);
      el.textContent='Chưa có IPA chính thức được duyệt.';
      return;
    }
    for(const ipa of approved){
      const option=document.createElement('option');
      option.value=ipa.id;
      option.textContent=ipa.file_name+' · '+new Date(Number(ipa.created_at)*1000).toLocaleString();
      select.append(option);
    }
    window.adminOfficialIPAs=approved;
    const reuseIPA=document.getElementById('pReuseIPA');if(reuseIPA){const prev=reuseIPA.value;reuseIPA.replaceChildren();reuseIPA.add(new Option('Chọn IPA đích',''));approved.forEach(ipa=>reuseIPA.add(new Option(ipa.file_name,ipa.id)));if(approved.some(x=>x.id===prev))reuseIPA.value=prev;}
    el.replaceChildren();
    for(const p of approved){
      const div=document.createElement('div');div.className='item';
      div.innerHTML='<label style="display:flex;gap:10px;align-items:center;font-weight:600"><input type="checkbox" class="official-ipa-delete-check" value="'+esc(p.id)+'"> Chọn xóa</label>'+
        '<div class="item-title">'+esc(p.file_name)+' <span class="pill '+((p.mode||'normal')==='normal'?'active':'blocked')+'">'+((p.mode||'normal')==='locked'?'ĐÃ KHÓA':(p.mode||'normal')==='maintenance'?'ĐANG BẢO TRÌ':'ĐANG HOẠT ĐỘNG')+'</span></div>'+
        (p.mode_message?'<p class="small">Thông báo: '+esc(p.mode_message)+'</p>':'')+
        '<div class="actions"><button class="secondary" data-ipa-mode="normal">Mở khóa</button><button class="danger" data-ipa-mode="locked">Khóa IPA</button><button class="secondary" data-ipa-mode="maintenance">Bảo trì</button></div>'+
        '<p class="small">Info.plist: '+esc(p.info_plist_path)+'</p>'+
        '<p class="small">SHA-256 Info.plist: <code>'+esc(p.info_plist_sha256)+'</code></p>'+
        (p.build_id_sha256?'<p class="small">SHA-256 OfficialBuildID: <code>'+esc(p.build_id_sha256)+'</code></p>':'')+
        '<p class="small">IPA: '+esc(bytes(p.ipa_size))+' · Info.plist: '+esc(bytes(p.info_plist_size))+' · '+esc(date(p.created_at))+'</p>';
      div.querySelectorAll('[data-ipa-mode]').forEach(button=>{
        button.onclick=async()=>{
          const mode=button.dataset.ipaMode;
          const labels={normal:'MỞ KHÓA',locked:'KHÓA IPA',maintenance:'BẬT BẢO TRÌ'};
          if(!confirm(labels[mode]+' cho '+p.file_name+'?'))return;
          let message=null;
          if(mode!=='normal'){
            const fallback=mode==='locked'?'Phiên bản IPA này đã bị khóa. Vui lòng liên hệ quản trị viên.':'Phiên bản IPA này đang bảo trì. Vui lòng thử lại sau.';
            message=prompt('Thông báo hiển thị trong App (tối đa 240 ký tự):',p.mode_message||fallback);
            if(message===null)return;
          }
          try{
            await api('/admin/api/official-ipa/'+encodeURIComponent(p.id)+'/mode','POST',{mode,message});
            await loadOfficialIPA();
            document.getElementById('officialIPAStatus').textContent='Đã cập nhật '+p.file_name+': '+labels[mode]+'.';
          }catch(e){alert('Không cập nhật được trạng thái IPA: '+e.message);}
        };
      });
      el.append(div);
    }
  }catch(e){document.getElementById('officialIPAList').textContent='Lỗi: '+e.message;}
}
async function extractIPAInfoPlistInBrowser(file){
  const tailStart=Math.max(0,file.size-65557);
  const tail=new Uint8Array(await file.slice(tailStart).arrayBuffer());
  const tv=new DataView(tail.buffer,tail.byteOffset,tail.byteLength);
  let eocd=-1;
  for(let i=tail.length-22;i>=0;i--){if(tv.getUint32(i,true)===0x06054b50){eocd=i;break;}}
  if(eocd<0)throw Error('Không tìm thấy ZIP directory trong IPA.');
  const entries=tv.getUint16(eocd+10,true);
  const centralSize=tv.getUint32(eocd+12,true);
  const centralOffset=tv.getUint32(eocd+16,true);
  if(entries===0xffff||centralOffset===0xffffffff||centralSize===0xffffffff)throw Error('IPA ZIP64 chưa được hỗ trợ.');
  const central=new Uint8Array(await file.slice(centralOffset,centralOffset+centralSize).arrayBuffer());
  const cv=new DataView(central.buffer,central.byteOffset,central.byteLength);
  const decoder=new TextDecoder();
  let cursor=0,found=null;
  for(let n=0;n<entries;n++){
    if(cursor+46>central.length||cv.getUint32(cursor,true)!==0x02014b50)throw Error('ZIP directory không hợp lệ.');
    const method=cv.getUint16(cursor+10,true),compressedSize=cv.getUint32(cursor+20,true);
    const uncompressedSize=cv.getUint32(cursor+24,true),nameLen=cv.getUint16(cursor+28,true);
    const extraLen=cv.getUint16(cursor+30,true),commentLen=cv.getUint16(cursor+32,true);
    const localOffset=cv.getUint32(cursor+42,true);
    const name=decoder.decode(central.subarray(cursor+46,cursor+46+nameLen));
    if(/^Payload\\/[^/]+\.app\\/Info\.plist$/.test(name)){found={name,method,compressedSize,uncompressedSize,localOffset};break;}
    cursor+=46+nameLen+extraLen+commentLen;
  }
  if(!found)throw Error('Không tìm thấy Info.plist trong IPA.');
  if(found.uncompressedSize<8||found.uncompressedSize>4*1024*1024)throw Error('Kích thước Info.plist không hợp lệ.');
  const local=new Uint8Array(await file.slice(found.localOffset,found.localOffset+30).arrayBuffer());
  const lv=new DataView(local.buffer,local.byteOffset,local.byteLength);
  if(local.length<30||lv.getUint32(0,true)!==0x04034b50)throw Error('ZIP local header không hợp lệ.');
  const dataStart=found.localOffset+30+lv.getUint16(26,true)+lv.getUint16(28,true);
  const compressed=new Uint8Array(await file.slice(dataStart,dataStart+found.compressedSize).arrayBuffer());
  let result;
  if(found.method===0)result=compressed;
  else if(found.method===8){
    if(typeof DecompressionStream!=='function')throw Error('Trình duyệt không hỗ trợ giải nén ZIP nhanh.');
    const stream=new Blob([compressed]).stream().pipeThrough(new DecompressionStream('deflate-raw'));
    result=new Uint8Array(await new Response(stream).arrayBuffer());
  }else throw Error('Kiểu nén Info.plist không hỗ trợ.');
  if(result.length!==found.uncompressedSize)throw Error('Info.plist giải nén không khớp kích thước.');
  return {bytes:result,path:found.name};
}

async function uploadOfficialIPA(){
  const f=document.getElementById('officialIPAFile').files[0];
  const status=document.getElementById('officialIPAStatus');
  if(!f){alert('Chọn file IPA chính thức.');return;}
  if(!/\.ipa$/i.test(f.name)){alert('File phải có đuôi .ipa.');return;}
  if(f.size>95*1024*1024){alert('IPA vượt giới hạn 95 MB của Workers.');return;}
  if(!confirm('Duyệt IPA này? Các IPA đã duyệt trước đó vẫn được giữ trong danh sách.'))return;
  status.textContent='Đang trích xuất Info.plist trực tiếp trên thiết bị...';
  try{
    const info=await extractIPAInfoPlistInBrowser(f);
    status.textContent='Đã trích xuất '+bytes(info.bytes.length)+'. Đang gửi dữ liệu xác thực lên máy chủ...';
    const q=new URLSearchParams({filename:f.name});
    const response=await fetch('/admin/api/official-ipa/upload?'+q.toString(),{
      method:'POST',cache:'no-store',
      headers:{
        'Authorization':'Bearer '+token,
        'Content-Type':'application/octet-stream',
        'X-IPA-Metadata':'1',
        'X-IPA-Original-Size':String(f.size),
        'X-IPA-Info-Path':info.path
      },
      body:info.bytes
    });
    const j=await response.json().catch(()=>({error:'invalid_response'}));
    if(!response.ok)throw Error((j.error||'HTTP '+response.status)+(j.detail?' | '+j.detail:''));
    status.textContent='Đã duyệt nhanh IPA ('+bytes(f.size)+' → gửi '+bytes(info.bytes.length)+'). SHA-256 Info.plist: '+j.infoPlistSHA256;
    await loadOfficialIPA();
  }catch(e){
    status.textContent='Không thể duyệt IPA nhanh: '+e.message+' — chưa thay đổi dữ liệu duyệt.';
  }
}
async function disableOfficialIPA(){
  if(!confirm('Tắt toàn bộ whitelist IPA? Mọi phiên bản app sẽ bị từ chối xác thực và tải Patch.'))return;
  try{await api('/admin/api/official-ipa/disable','POST',{});await loadOfficialIPA();document.getElementById('officialIPAStatus').textContent='Đã tắt whitelist IPA.';}
  catch(e){alert(e.message);}
}

function setAllOfficialIPAChecks(checked){
  document.querySelectorAll('.official-ipa-delete-check').forEach(el=>{el.checked=checked;});
}
async function deleteSelectedOfficialIPA(){
  const ids=Array.from(document.querySelectorAll('.official-ipa-delete-check:checked')).map(el=>el.value);
  if(!ids.length){alert('Hãy tích chọn ít nhất một IPA trong danh sách cần xóa.');return;}
  if(!confirm('Bạn sắp xóa '+ids.length+' IPA đã chọn khỏi whitelist.\\nCác bản build dùng những IPA này sẽ không còn được xác thực.\\nTiếp tục?'))return;
  const status=document.getElementById('officialIPAStatus');
  status.textContent='Đang xóa '+ids.length+' IPA...';
  let deleted=0,failed=[];
  for(const id of ids){
    try{await api('/admin/api/official-ipa/'+encodeURIComponent(id)+'/delete','POST',{});deleted++;}
    catch(e){failed.push(id+': '+e.message);}
  }
  await loadOfficialIPA();
  status.textContent='Đã xóa '+deleted+'/'+ids.length+' IPA khỏi whitelist.'+(failed.length?' Lỗi: '+failed.join(' | '):'');
  if(failed.length)alert('Một số IPA chưa xóa được:\\n'+failed.join('\\n'));
}


async function loadReplacementFiles(){
  const el=document.getElementById('replacementFileList');
  if(!el)return;
  try{
    const j=await api('/admin/api/replacement-files');
    const rows=j.files||[];
    el.replaceChildren();
    if(!rows.length){el.textContent='Chưa có File thay thế nào.';return;}
    for(const f of rows){
      const div=document.createElement('div');div.className='item';
      const head=document.createElement('div');head.className='item-head';
      const info=document.createElement('div');
      const title=document.createElement('div');title.className='item-title';title.textContent=f.name;
      const meta=document.createElement('div');meta.className='small';
      meta.textContent=f.bundle_id+' · '+f.relative_path+' · '+(f.official_ipa_file_name||'CHƯA GÁN IPA')+' · '+bytes(f.size_bytes)+' · '+new Date(Number(f.created_at)*1000).toLocaleString();
      const state=document.createElement('span');state.className='pill '+(f.active?'active':'blocked');state.textContent=f.active?'ĐANG BẬT':'ĐÃ TẮT';
      info.append(title,meta,state);head.append(info);
      const actions=document.createElement('div');actions.className='actions';
      const ipaSelect=document.createElement('select');ipaSelect.style.maxWidth='220px';ipaSelect.add(new Option('Chọn IPA',''));(window.adminOfficialIPAs||[]).forEach(ipa=>ipaSelect.add(new Option(ipa.file_name,ipa.id)));ipaSelect.value=f.official_ipa_id||'';
      const assign=document.createElement('button');assign.className='secondary';assign.textContent='Gán IPA';assign.onclick=async()=>{if(!ipaSelect.value){alert('Chọn IPA trước.');return;}try{await api('/admin/api/replacement-files/'+encodeURIComponent(f.id)+'/assign','POST',{officialIPAId:ipaSelect.value});await loadReplacementFiles();}catch(e){alert('Không gán được IPA: '+e.message);}};
      const toggle=document.createElement('button');toggle.className='secondary';toggle.textContent=f.active?'Tắt':'Bật';
      toggle.onclick=async()=>{try{await api('/admin/api/replacement-files/'+encodeURIComponent(f.id)+'/toggle','POST',{active:!f.active});await loadReplacementFiles();}catch(e){alert('Không đổi được trạng thái: '+e.message);}};
      const del=document.createElement('button');del.className='danger';del.textContent='Xóa';
      del.onclick=async()=>{if(!confirm('Xóa File thay thế "'+f.name+'" khỏi danh sách và GitHub?'))return;try{await api('/admin/api/replacement-files/'+encodeURIComponent(f.id)+'/delete','POST',{});await loadReplacementFiles();}catch(e){alert('Không xóa được: '+e.message);}};
      actions.append(ipaSelect,assign,toggle,del);head.append(actions);div.append(head);el.append(div);
    }
  }catch(e){el.textContent='Lỗi tải danh sách: '+e.message;}
}

async function uploadReplacementFile(){
  const file=document.getElementById('rFile').files[0];
  const name=document.getElementById('rName').value.trim();
  const bundleId=document.getElementById('rBundleId').value.trim();
  const relativePath=document.getElementById('rPath').value.trim();
  const officialIPAId=document.getElementById('rOfficialIPA').value;
  const status=document.getElementById('rUploadStatus');
  if(!file){alert('Chọn file cần thay thế.');return;}
  if(!name||!bundleId||!relativePath){alert('Nhập tên, Bundle ID và đường dẫn trong app.');return;}
  if(!officialIPAId){alert('Chọn IPA áp dụng cho file thay thế.');return;}
  if(file.size>95*1024*1024){alert('File vượt 95 MB — không thể upload qua Workers.');return;}
  const qs=new URLSearchParams({name,bundleId,relativePath,filename:file.name,officialIPAId});
  status.textContent='Đang upload '+file.name+' ('+bytes(file.size)+')...';
  try{
    const j=await api('/admin/api/replacement-files/upload?'+qs.toString(),'POST',undefined,await file.arrayBuffer());
    status.textContent='Upload xong. SHA-256: '+j.sha256;
    document.getElementById('rFile').value='';
    await loadReplacementFiles();
  }catch(e){status.textContent='Lỗi upload: '+e.message;}
}

async function uploadPatch(){

  const f=document.getElementById('pFile').files[0];
  const name=document.getElementById('pName').value.trim();
  const version=document.getElementById('pVersion').value.trim();
  const channel=document.getElementById('pChannel').value;
  const target=document.getElementById('pTarget').value;
  const category=document.getElementById('pCategory').value;
  const notes=document.getElementById('pNotes').value.trim();
  const officialIPAId=document.getElementById('pOfficialIPA').value;
  const minIOSVersion=document.getElementById('pMinIOS').value.trim()||'16.0';
  const maxIOSVersion=document.getElementById('pMaxIOS').value.trim();
  const hardwareFamilies=document.getElementById('pHardwareFamilies').value.trim()||'all';
  if(!officialIPAId){alert('Hãy duyệt IPA trước và chọn IPA áp dụng cho Patch.');return;}
  if(!f){alert('Chọn file .3105 hoặc .3106');return;}
  if(!/\.(3105|3106)$/i.test(f.name)){alert('File phải có đuôi .3105 hoặc .3106');return;}
  if(!name||!version){alert('Nhập tên và phiên bản');return;}
  if(f.size>95*1024*1024){alert('File vượt 95 MB — không thể upload qua Workers.');return;}
  const qs=new URLSearchParams({name,version,channel,target,category,notes,filename:f.name,officialIPAId,minIOSVersion,maxIOSVersion,hardwareFamilies});
  const status=document.getElementById('pUploadStatus');
  status.textContent='Đang upload '+f.name+' ('+bytes(f.size)+')...';
  try{
    const j=await api('/admin/api/patches/upload?'+qs.toString(),'POST',undefined,await f.arrayBuffer());
    status.textContent='Upload xong. SHA-256: '+j.sha256;
    await loadPatches();
  }catch(e){status.textContent='Lỗi upload: '+e.message;}
}
// Expose handlers explicitly for HTML inline onclick/onchange/oninput attributes.
window.logout=logout;
window.showTab=showTab;
window.setServerMode=setServerMode;
window.loadServerState=loadServerState;
window.createLicense=createLicense;
window.loadAll=loadAll;
window.reencryptAll=reencryptAll;
window.scheduleLicenseSearch=scheduleLicenseSearch;
window.loadLicenses=loadLicenses;
window.renderDevices=renderDevices;
window.loadPatches=loadPatches;
window.uploadPatch=uploadPatch;
window.loadReplacementFiles=loadReplacementFiles;
window.uploadReplacementFile=uploadReplacementFile;
window.assignExistingPatch=assignExistingPatch;
window.loadOfficialIPA=loadOfficialIPA;
window.uploadOfficialIPA=uploadOfficialIPA;
window.disableOfficialIPA=disableOfficialIPA;
window.deleteSelectedOfficialIPA=deleteSelectedOfficialIPA;
window.setAllOfficialIPAChecks=setAllOfficialIPAChecks;
let themeOrder=['status','launch','clean','footer'];
const themeLabels={status:'Trạng thái thiết bị',launch:'Mở game',clean:'Dọn dẹp bộ nhớ',footer:'Trạng thái hệ thống'};
async function uploadThemeBackground(page){const input=document.getElementById(page+'BackgroundFile');const file=input.files&&input.files[0];const status=document.getElementById(page+'UploadStatus');if(!file){status.textContent='Hãy chọn file trước.';return;}const ext=(file.name.split('.').pop()||'').toLowerCase();const types={jpg:'image/jpeg',jpeg:'image/jpeg',png:'image/png',webp:'image/webp',mp4:'video/mp4',mp3:'audio/mpeg'};const type=types[ext];if(!type){status.textContent='Chỉ hỗ trợ JPG, PNG, WebP, MP4, MP3.';return;}if(file.size>90*1024*1024){status.textContent='File vượt quá 90 MB.';return;}status.textContent='Đang tải '+file.name+'...';try{const result=await api('/admin/api/theme/upload?filename='+encodeURIComponent(file.name),'POST',undefined,file);if(page==='music'){document.getElementById('themeMusicURL').value=result.url;status.textContent='Đã tải nhạc lên · '+bytes(result.size);}else{document.getElementById(page+'BackgroundURL').value=result.url;document.getElementById(page+'BackgroundType').value=type==='video/mp4'?'video':'image';status.textContent='Tải lên thành công · '+bytes(result.size);previewTheme();}}catch(e){status.textContent='Lỗi tải lên: '+e.message;}}window.uploadThemeBackground=uploadThemeBackground;const screenLayoutNames={loading:'Màn hình Load',license:'Màn hình Key / Kích hoạt License',home:'Trang chủ',features:'Tính năng / Patch',settings:'Cài đặt',info:'Thông tin'};const screenLayoutFields=['x','y','scale','width','height'];const componentLayoutNames={'home.header':'Trang chủ · Tiêu đề','home.announcement':'Trang chủ · Thông báo','home.status':'Trang chủ · Trạng thái thiết bị','home.launch':'Trang chủ · Mở game','home.clean':'Trang chủ · Dọn dẹp','home.footer':'Trang chủ · Chân trang','features.aim':'Tính năng · AIM','features.mod':'Tính năng · MOD','features.location':'Tính năng · Định vị','features.patchList':'Tính năng · Danh sách Patch','features.gameCard':'Tính năng · Thẻ game','settings.audio':'Cài đặt · Âm thanh','settings.appearanceMode':'Cài đặt · Chế độ giao diện','settings.customize':'Cài đặt · Tùy chỉnh giao diện','settings.security':'Cài đặt · Hệ thống và bảo mật','settings.device':'Cài đặt · Thiết bị','info.details':'Thông tin · Thẻ thông tin iOS','info.developer':'Thông tin · Dòng nhà phát triển','info.contact':'Thông tin · Nút liên hệ','license.panel':'License · Toàn bộ khung nhập Key','loading.content':'Loading · Nội dung tải'};function renderScreenLayoutControls(saved){const root=document.getElementById('screenLayoutControls');if(!root)return;root.replaceChildren();Object.entries(screenLayoutNames).forEach(([key,title])=>{const box=document.createElement('section');box.style.cssText='border:1px solid #334155;border-radius:10px;padding:10px;margin:6px 0';const h=document.createElement('b');h.textContent=title;box.append(h);const row=document.createElement('div');row.className='theme-grid';screenLayoutFields.forEach(field=>{const label=document.createElement('label');label.textContent=({x:'X',y:'Y',scale:'Tỷ lệ %',width:'Rộng tối đa',height:'Cao tối đa'})[field];const input=document.createElement('input');input.type='number';input.step=1;input.dataset.screen=key;input.dataset.layoutField=field;input.value=(saved&&saved[key]&&saved[key][field]!==undefined)?saved[key][field]:(field==='scale'?100:0);input.oninput=previewTheme;label.append(input);row.append(label);});box.append(row);root.append(box);});}function readScreenLayouts(){const result={};document.querySelectorAll('[data-screen][data-layout-field]').forEach(input=>{const key=input.dataset.screen,field=input.dataset.layoutField;(result[key]||(result[key]={}))[field]=Number(input.value)||0;});return result;}function resetScreenLayouts(){renderScreenLayoutControls({});previewTheme();}function renderComponentLayoutControls(saved){const root=document.getElementById('componentLayoutControls');if(!root)return;root.replaceChildren();Object.entries(componentLayoutNames).forEach(([key,title])=>{const box=document.createElement('section');box.style.cssText='border:1px solid #334155;border-radius:10px;padding:10px;margin:6px 0';const h=document.createElement('b');h.textContent=title;box.append(h);const row=document.createElement('div');row.className='theme-grid';screenLayoutFields.forEach(field=>{const label=document.createElement('label');label.textContent=({x:'X',y:'Y',scale:'Tỷ lệ %',width:'Rộng tối đa'})[field];const input=document.createElement('input');input.type='number';input.step=1;input.dataset.component=key;input.dataset.componentField=field;input.value=(saved&&saved[key]&&saved[key][field]!==undefined)?saved[key][field]:(field==='scale'?100:0);label.append(input);row.append(label);});box.append(row);root.append(box);});}function readComponentLayouts(){const result={};document.querySelectorAll('[data-component][data-component-field]').forEach(input=>{const key=input.dataset.component,field=input.dataset.componentField;(result[key]||(result[key]={}))[field]=Number(input.value)||0;});return result;}function resetComponentLayouts(){renderComponentLayoutControls({});previewTheme();}
function readThemeConfig(){const patchNames={};document.querySelectorAll('[data-theme-patch-id]').forEach(el=>{const value=el.value.trim();if(value)patchNames[el.dataset.themePatchId]=value;});return {showDeviceStatus:document.getElementById('themeShowDeviceStatus').checked,showLaunchGame:document.getElementById('themeShowLaunchGame').checked,showCleaner:document.getElementById('themeShowCleaner').checked,showSystemFooter:document.getElementById('themeShowSystemFooter').checked,showGameCard:document.getElementById('themeShowGameCard').checked,showAimCategory:document.getElementById('themeShowAimCategory').checked,showModCategory:document.getElementById('themeShowModCategory').checked,showLocationCategory:document.getElementById('themeShowLocationCategory').checked,gameTitle:document.getElementById('themeGameTitle').value,gameBundleLabel:document.getElementById('themeGameBundleLabel').value,gameURLScheme:document.getElementById('themeGameURLScheme').value.trim(),announcementEnabled:document.getElementById('themeAnnouncementEnabled').checked,announcement:document.getElementById('themeAnnouncement').value.trim(),musicEnabled:document.getElementById('themeMusicEnabled').checked,musicVolume:Number(document.getElementById('themeMusicVolume').value)/100,musicURL:document.getElementById('themeMusicURL').value.trim(),title:document.getElementById('themeTitle').value,subtitle:document.getElementById('themeSubtitle').value,backgroundURL:document.getElementById('homeBackgroundURL').value,backgroundType:document.getElementById('homeBackgroundType').value,homeBackgroundURL:document.getElementById('homeBackgroundURL').value,homeBackgroundType:document.getElementById('homeBackgroundType').value,featuresBackgroundURL:document.getElementById('featuresBackgroundURL').value,featuresBackgroundType:document.getElementById('featuresBackgroundType').value,settingsBackgroundURL:document.getElementById('settingsBackgroundURL').value,settingsBackgroundType:document.getElementById('settingsBackgroundType').value,accent:document.getElementById('themeAccent').value,overlay:Number(document.getElementById('themeOverlay').value),cardOpacity:Number(document.getElementById('themeCardOpacity').value),tabHome:document.getElementById('themeTabHome').value,tabFeatures:document.getElementById('themeTabFeatures').value,tabSettings:document.getElementById('themeTabSettings').value,patchTitle:document.getElementById('themePatchTitle').value,cardColor:document.getElementById('themeCardColor').value,cardBorderColor:document.getElementById('themeCardBorderColor').value,primaryTextColor:document.getElementById('themePrimaryTextColor').value,secondaryTextColor:document.getElementById('themeSecondaryTextColor').value,patchOffTrackColor:document.getElementById('themePatchOffTrackColor').value,patchOffKnobColor:document.getElementById('themePatchOffKnobColor').value,patchOnTrackColor:document.getElementById('themePatchOnTrackColor').value,patchOnKnobColor:document.getElementById('themePatchOnKnobColor').value,cardCornerRadius:Number(document.getElementById('themeCardCornerRadius').value),cardBorderWidth:Number(document.getElementById('themeCardBorderWidth').value),patchSwitchWidth:Number(document.getElementById('themePatchSwitchWidth').value),patchSwitchHeight:Number(document.getElementById('themePatchSwitchHeight').value),backgroundColor:document.getElementById('themeBackgroundColor').value,backgroundOverlayColor:document.getElementById('themeBackgroundOverlayColor').value,buttonColor:document.getElementById('themeButtonColor').value,buttonTextColor:document.getElementById('themeButtonTextColor').value,iconColor:document.getElementById('themeIconColor').value,tabBarColor:document.getElementById('themeTabBarColor').value,tabBarBorderColor:document.getElementById('themeTabBarBorderColor').value,cardShape:document.getElementById('themeCardShape').value,buttonCornerRadius:Number(document.getElementById('themeButtonCornerRadius').value),sectionSpacing:Number(document.getElementById('themeSectionSpacing').value),cardShadowRadius:Number(document.getElementById('themeCardShadowRadius').value),cardShadowColor:document.getElementById('themeCardShadowColor').value,cardPadding:Number(document.getElementById('themeCardPadding').value),patchAimNote:document.getElementById('themePatchAimNote').value,patchModNote:document.getElementById('themePatchModNote').value,patchLocationNote:document.getElementById('themePatchLocationNote').value,patchNames,order:themeOrder.slice(),screenLayouts:readScreenLayouts(),componentLayouts:readComponentLayouts(),studioDocument:studioDocument,infoTitle:document.getElementById('infoTitle').value.trim(),infoDescription:document.getElementById('infoDescription').value.trim(),infoVersion:document.getElementById('infoVersion').value.trim(),infoDeveloper:document.getElementById('infoDeveloper').value.trim(),infoContactLabel:document.getElementById('infoContactLabel').value.trim(),infoContactURL:document.getElementById('infoContactURL').value.trim()};}
function fillThemeConfig(t){t=t||{};if(t.studioDocument&&Array.isArray(t.studioDocument.screens)&&t.studioDocument.screens.length){studioDocument=t.studioDocument;}else{studioDocument={screens:[{id:'home',name:'Trang chủ',elements:[]},{id:'features',name:'Tính năng',elements:[]},{id:'settings',name:'Cài đặt',elements:[]}]};}for(const [id,key] of [['themeShowDeviceStatus','showDeviceStatus'],['themeShowLaunchGame','showLaunchGame'],['themeShowCleaner','showCleaner'],['themeShowSystemFooter','showSystemFooter'],['themeShowGameCard','showGameCard'],['themeShowAimCategory','showAimCategory'],['themeShowModCategory','showModCategory'],['themeShowLocationCategory','showLocationCategory']])document.getElementById(id).checked=t[key]!==false;document.getElementById('themeGameTitle').value=t.gameTitle||'Free Fire VN';document.getElementById('themeGameBundleLabel').value=t.gameBundleLabel||'com.garena.ffvn';document.getElementById('themeGameURLScheme').value=t.gameURLScheme||'freefirevn';document.getElementById('themeAnnouncementEnabled').checked=t.announcementEnabled===true;document.getElementById('themeAnnouncement').value=t.announcement||'';document.getElementById('themeMusicEnabled').checked=t.musicEnabled!==false;document.getElementById('themeMusicVolume').value=Math.round((t.musicVolume===undefined?0.5:t.musicVolume)*100);document.getElementById('themeMusicVolumeValue').textContent=document.getElementById('themeMusicVolume').value+'%';document.getElementById('themeMusicURL').value=t.musicURL||'';document.getElementById('infoTitle').value=t.infoTitle||'Giới thiệu ứng dụng';document.getElementById('infoDescription').value=t.infoDescription||'Thông tin và hỗ trợ ứng dụng';document.getElementById('infoVersion').value=t.infoVersion||'';document.getElementById('infoDeveloper').value=t.infoDeveloper||'TienDat';document.getElementById('infoContactLabel').value=t.infoContactLabel||'LIÊN HỆ ZALO ADMIN';document.getElementById('infoContactURL').value=t.infoContactURL||'https://zalo.me/0986321175';document.getElementById('themeTitle').value=t.title||'TIENDAT';document.getElementById('themeSubtitle').value=t.subtitle||'PATCH CONTROL CENTER';document.getElementById('homeBackgroundURL').value=t.homeBackgroundURL||t.backgroundURL||'';document.getElementById('homeBackgroundType').value=(t.homeBackgroundType||t.backgroundType)==='video'?'video':'image';document.getElementById('featuresBackgroundURL').value=t.featuresBackgroundURL||t.homeBackgroundURL||t.backgroundURL||'';document.getElementById('featuresBackgroundType').value=(t.featuresBackgroundType||t.homeBackgroundType||t.backgroundType)==='video'?'video':'image';document.getElementById('settingsBackgroundURL').value=t.settingsBackgroundURL||'';document.getElementById('settingsBackgroundType').value=t.settingsBackgroundType==='video'?'video':'image';document.getElementById('themeAccent').value=t.accent||'#ffffff';document.getElementById('themeOverlay').value=t.overlay===undefined?0.2:t.overlay;document.getElementById('themeCardOpacity').value=t.cardOpacity===undefined?0.1:t.cardOpacity;document.getElementById('themeTabHome').value=t.tabHome||'Trang chủ';document.getElementById('themeTabFeatures').value=t.tabFeatures||'Tính năng';document.getElementById('themeTabSettings').value=t.tabSettings||'Cài đặt';document.getElementById('themePatchTitle').value=t.patchTitle||'PATCH';document.getElementById('themeCardColor').value=t.cardColor||'#ffffff';document.getElementById('themeCardBorderColor').value=t.cardBorderColor||'#ffffff';document.getElementById('themePrimaryTextColor').value=t.primaryTextColor||'#ffffff';document.getElementById('themeSecondaryTextColor').value=t.secondaryTextColor||'#b3b3b3';document.getElementById('themePatchOffTrackColor').value=t.patchOffTrackColor||'#ffffff';document.getElementById('themePatchOffKnobColor').value=t.patchOffKnobColor||'#ffffff';document.getElementById('themePatchOnTrackColor').value=t.patchOnTrackColor||t.accent||'#ffffff';document.getElementById('themePatchOnKnobColor').value=t.patchOnKnobColor||'#000000';document.getElementById('themeCardCornerRadius').value=t.cardCornerRadius??16;document.getElementById('themeCardRadiusValue').textContent=document.getElementById('themeCardCornerRadius').value+' px';document.getElementById('themeCardBorderWidth').value=t.cardBorderWidth??0.7;document.getElementById('themeBorderWidthValue').textContent=document.getElementById('themeCardBorderWidth').value+' px';document.getElementById('themePatchSwitchWidth').value=t.patchSwitchWidth??50;document.getElementById('themeSwitchWidthValue').textContent=document.getElementById('themePatchSwitchWidth').value+' px';document.getElementById('themePatchSwitchHeight').value=t.patchSwitchHeight??30;document.getElementById('themeSwitchHeightValue').textContent=document.getElementById('themePatchSwitchHeight').value+' px';document.getElementById('themeBackgroundColor').value=t.backgroundColor||'#000000';document.getElementById('themeBackgroundOverlayColor').value=t.backgroundOverlayColor||'#000000';document.getElementById('themeButtonColor').value=t.buttonColor||'#22c55e';document.getElementById('themeButtonTextColor').value=t.buttonTextColor||'#000000';document.getElementById('themeIconColor').value=t.iconColor||t.accent||'#ffffff';document.getElementById('themeTabBarColor').value=t.tabBarColor||t.backgroundColor||'#000000';document.getElementById('themeTabBarBorderColor').value=t.tabBarBorderColor||'#333333';document.getElementById('themeCardShape').value=['rounded','square','capsule'].includes(t.cardShape)?t.cardShape:'rounded';document.getElementById('themeButtonCornerRadius').value=t.buttonCornerRadius??16;document.getElementById('themeButtonRadiusValue').textContent=document.getElementById('themeButtonCornerRadius').value+' px';document.getElementById('themeSectionSpacing').value=t.sectionSpacing??18;document.getElementById('themeSectionSpacingValue').textContent=document.getElementById('themeSectionSpacing').value+' px';document.getElementById('themeCardShadowRadius').value=t.cardShadowRadius??0;document.getElementById('themeShadowRadiusValue').textContent=document.getElementById('themeCardShadowRadius').value+' px';document.getElementById('themeCardShadowColor').value=t.cardShadowColor||'#000000';document.getElementById('themeCardPadding').value=t.cardPadding??16;document.getElementById('themeCardPaddingValue').textContent=document.getElementById('themeCardPadding').value+' px';document.getElementById('themePatchAimNote').value=t.patchAimNote||'';document.getElementById('themePatchModNote').value=t.patchModNote||'';document.getElementById('themePatchLocationNote').value=t.patchLocationNote||'';themeOrder=Array.isArray(t.order)?t.order.filter(k=>themeLabels[k]):['status','launch','clean','footer'];renderThemeOrder();renderThemePatchNames(t.patchNames||{});renderScreenLayoutControls(t.screenLayouts||{});renderComponentLayoutControls(t.componentLayouts||{});previewTheme();}
function renderThemeOrder(){const box=document.getElementById('themeComponents');box.replaceChildren();themeOrder.forEach((key,index)=>{const el=document.createElement('div');el.textContent='☰  '+themeLabels[key]+'  ·  '+(index+1);el.draggable=true;el.dataset.key=key;el.style.cssText='padding:12px;margin:6px 0;border:1px solid #cbd5e1;border-radius:10px;background:#f8fafc;cursor:grab';el.addEventListener('dragstart',()=>el.style.opacity='.4');el.addEventListener('dragend',()=>el.style.opacity='1');el.addEventListener('dragover',e=>e.preventDefault());el.addEventListener('drop',e=>{e.preventDefault();const moving=box.querySelector('[style*=opacity]');if(!moving||moving===el)return;const from=themeOrder.indexOf(moving.dataset.key),to=themeOrder.indexOf(key);themeOrder.splice(from,1);themeOrder.splice(to,0,moving.dataset.key);renderThemeOrder();previewTheme();});box.appendChild(el);});}
let themePreviewPage=0,themeFeatureScreen=0,themeFeatureCategory='AIM';
function setThemePreviewPage(page){themePreviewPage=Math.max(0,Math.min(3,Number(page)||0));themeFeatureScreen=0;previewTheme();studioRenderLayers();studioRenderInspector();}
function setThemeFeatureScreen(screen,category){themeFeatureScreen=Math.max(0,Math.min(2,Number(screen)||0));if(category)themeFeatureCategory=category;previewTheme();}
function previewTheme(){
 const t=readThemeConfig(),p=document.getElementById('themePreview');if(!p)return;
 const body=document.getElementById('previewPageBody'),video=document.getElementById('themePreviewVideo');
 const urls=[t.homeBackgroundURL||t.backgroundURL,t.featuresBackgroundURL||t.homeBackgroundURL||t.backgroundURL,t.settingsBackgroundURL];
 const types=[t.homeBackgroundType||t.backgroundType,t.featuresBackgroundType||t.homeBackgroundType||t.backgroundType,t.settingsBackgroundType];
 const builtin=[
  'https://raw.githubusercontent.com/tiendatpronhubacho/Top1-Make/main/ThreeOneOSSix/Assets.xcassets/background_home.imageset/background_home.jpg',
  'https://raw.githubusercontent.com/tiendatpronhubacho/Top1-Make/main/ThreeOneOSSix/Assets.xcassets/background_features.imageset/background_features.jpg',
  'https://raw.githubusercontent.com/tiendatpronhubacho/Top1-Make/main/ThreeOneOSSix/Assets.xcassets/background_settings.imageset/background_settings.jpg'
 ];
 const remoteRaw=urls[themePreviewPage]||'',raw=remoteRaw||builtin[themePreviewPage],type=remoteRaw?(types[themePreviewPage]||'image'):'image';
 const accent=t.accent||'#ffffff',cardFillColor=t.cardColor||'#ffffff',border=t.cardBorderColor||'#ffffff';
 const text=t.primaryTextColor||'#ffffff',muted=t.secondaryTextColor||'#b3b3b3';
 const button=t.buttonColor||'#22c55e',buttonText=t.buttonTextColor||'#000000',icon=t.iconColor||accent;
 const radius=t.cardShape==='square'?0:(t.cardShape==='capsule'?999:(t.cardCornerRadius??16));
 const buttonRadius=t.buttonCornerRadius??16,bw=t.cardBorderWidth??0.7;
 const opacity=t.cardOpacity??0.1,pad=t.cardPadding??16,shadow=t.cardShadowRadius??0;
 const cardStyle='background:rgba('+hexRGB(cardFillColor)+','+opacity+');border:'+bw+'px solid '+border+';border-radius:'+radius+'px;padding:'+pad+'px;color:'+text+';margin:8px 0;box-shadow:0 4px '+shadow+'px '+(t.cardShadowColor||'#000000');
 const buttonStyle='background:'+button+';color:'+buttonText+';border:0;border-radius:'+buttonRadius+'px;padding:9px 12px;text-align:center;font-weight:800;width:100%';
 const switchHTML=(on)=>'<span style="display:inline-flex;vertical-align:middle;align-items:center;width:'+t.patchSwitchWidth+'px;height:'+t.patchSwitchHeight+'px;border-radius:99px;background:'+(on?(t.patchOnTrackColor||accent):(t.patchOffTrackColor||'#ffffff'))+';padding:3px;box-sizing:border-box;justify-content:'+(on?'flex-end':'flex-start')+'"><i style="display:block;width:'+(t.patchSwitchHeight-6)+'px;height:'+(t.patchSwitchHeight-6)+'px;border-radius:50%;background:'+(on?(t.patchOnKnobColor||'#000000'):(t.patchOffKnobColor||'#ffffff'))+'"></i></span>';
 const overlay=t.overlay??0.2,overlayRGB=hexRGB(t.backgroundOverlayColor||'#000000');
 p.style.borderColor=t.tabBarBorderColor||border;p.style.backgroundColor=t.backgroundColor||'#000000';
 if(type==='video'&&raw){video.src=raw;video.classList.remove('hidden');video.play().catch(()=>{});p.style.backgroundImage='linear-gradient(rgba('+overlayRGB+','+overlay+'),rgba('+overlayRGB+','+overlay+'))';}
 else{video.pause();video.removeAttribute('src');video.load();video.classList.add('hidden');p.style.backgroundImage=raw?'linear-gradient(rgba('+overlayRGB+','+overlay+'),rgba('+overlayRGB+','+overlay+')),url('+JSON.stringify(raw)+')':'linear-gradient('+ (t.backgroundColor||'#18202c') +','+(t.backgroundColor||'#050505')+')';}
 const layoutKeys=['home','features','settings'],layout=t.screenLayouts&&t.screenLayouts[layoutKeys[themePreviewPage]]||{};p.style.transform='translate('+Number(layout.x||0)+'px,'+Number(layout.y||0)+'px) scale('+Math.max(.5,Math.min(1.5,Number(layout.scale||100)/100))+')';p.style.transformOrigin='center center';p.style.width=Number(layout.width)>0?Math.min(1000,Number(layout.width))+'px':'';
 p.style.backgroundSize='cover';p.style.backgroundPosition='center';
 const tabNames=[t.tabHome||'Trang chủ',t.tabFeatures||'Tính năng',t.tabSettings||'Cài đặt','Info'];
 const tabBar=document.getElementById('previewTabs');
 tabBar.style.cssText='background:'+(t.tabBarColor||t.backgroundColor||'#000000')+';border-top:1px solid '+(t.tabBarBorderColor||border)+';color:'+text;
 const navIcons=['⌂','▦','⚙','ⓘ'];
 tabBar.innerHTML=tabNames.map((name,i)=>'<button type="button" class="'+(i===themePreviewPage?'active':'')+'" onclick="setThemePreviewPage('+i+')" aria-label="'+escapeHTML(name)+'"><span class="nav-icon">'+navIcons[i]+'</span><span>'+escapeHTML(name)+'</span></button>').join('');
 const heading='<div style="font-size:20px;font-weight:900;color:'+text+';letter-spacing:1px">'+escapeHTML(t.title||'TIENDAT')+'</div><div style="font-size:9px;color:'+muted+';margin-bottom:12px">'+escapeHTML(t.subtitle||'PATCH CONTROL CENTER')+'</div>';
 const card=(html)=>'<div style="'+cardStyle+'">'+html+'</div>';
 const categoryCard=(name,note,ico)=>'<button type="button" onclick="setThemeFeatureScreen(2,'+JSON.stringify(name)+')" style="'+cardStyle+';flex:1;min-width:0;height:120px;box-sizing:border-box;text-align:center;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:5px;font-size:10px"><span style="font-size:22px;color:'+icon+'">'+ico+'</span><span style="min-width:0"><b>'+name+'</b><small style="display:block;color:'+muted+';overflow:hidden">'+escapeHTML(note||'Danh sách Patch và hướng dẫn')+'</small></span></button>';
 if(themePreviewPage===0){
   let html=heading;
   if(t.announcementEnabled&&t.announcement)html+=card('<b style="color:'+accent+'">📢 THÔNG BÁO</b><div style="margin-top:5px">'+escapeHTML(t.announcement)+'</div>');
   const homeParts={
     status:t.showDeviceStatus?card('<b>DEVICE STATUS</b><div style="color:'+muted+';font-size:11px;margin-top:8px">iOS　18.4.1</div><div style="color:'+muted+';font-size:11px">Device　iPhone</div><div style="color:#22c55e;font-size:11px">Support　SUPPORTED</div><div style="color:'+muted+';font-size:11px">License　ĐANG HOẠT ĐỘNG</div>'):'',
     launch:t.showLaunchGame?card('<b>LAUNCH GAME</b><div style="margin:7px 0;color:'+muted+'">'+escapeHTML(t.gameTitle||'Free Fire VN')+' · '+escapeHTML(t.gameBundleLabel||'com.garena.ffvn')+'</div><div style="'+buttonStyle+'">MỞ GAME　↗</div>'):'',
     clean:t.showCleaner?card('<span style="color:'+icon+'">♲</span>　Clean Cache &amp; Temp'):'',
     footer:t.showSystemFooter?card('<div style="font-size:10px;color:'+muted+'">● SISTEMA PRONTO　　TIENDAT • PRONTO</div><div style="font-size:10px;margin-top:7px">Developed by TienDat</div><div style="font-size:10px">Zalo TienDat</div>'):''
   };
   (Array.isArray(t.order)?t.order:['status','launch','clean','footer']).forEach(key=>{if(homeParts[key])html+=homeParts[key];});
   body.innerHTML=html;
 }else if(themePreviewPage===1){
   let html=heading;
   if(themeFeatureScreen===0){
     if(t.showGameCard!==false)html+='<button type="button" onclick="setThemeFeatureScreen(1)" style="'+cardStyle+';width:100%;text-align:left;display:flex;align-items:center;gap:8px;color:'+text+'"><span style="font-size:24px;color:'+icon+'">🔥</span><span style="flex:1"><b>'+escapeHTML(t.gameTitle||'Free Fire VN')+'</b><small style="display:block;color:'+muted+'">'+escapeHTML(t.gameBundleLabel||'com.garena.ffvn')+'</small></span>›</button>';
   }else if(themeFeatureScreen===1){
     html+='<button type="button" onclick="setThemeFeatureScreen(0)" style="background:transparent;color:'+text+';border:0;padding:4px 0">‹ Quay lại</button><div style="font-size:14px;font-weight:800;margin:8px 0">CHỨC NĂNG</div><div style="display:flex;gap:6px;align-items:stretch">';
     if(t.showAimCategory)html+=categoryCard('AIM',t.patchAimNote,'◎');
     if(t.showModCategory)html+=categoryCard('MOD',t.patchModNote,'⌘');
     if(t.showLocationCategory)html+=categoryCard('ĐỊNH VỊ',t.patchLocationNote,'⌖');
     html+='</div>';
   }else{
     html+='<button type="button" onclick="setThemeFeatureScreen(1)" style="background:transparent;color:'+text+';border:0;padding:4px 0">‹ Danh mục</button><div style="font-size:14px;font-weight:800;margin:8px 0">'+escapeHTML(themeFeatureCategory)+'</div>';
     html+=card('<div style="display:flex;align-items:center;gap:8px"><span style="color:'+icon+';font-size:20px">◎</span><b style="flex:1">Chams</b>'+switchHTML(false)+'</div>');
     html+=card('<div style="display:flex;align-items:center;gap:8px"><span style="color:'+icon+';font-size:20px">◎</span><b style="flex:1">Patch đang bật</b>'+switchHTML(true)+'</div>');
     html+=card('<div style="font-size:10px;color:'+muted+'">Danh sách Patch được lấy từ máy chủ khi ứng dụng tải dữ liệu</div>');
   }
   body.innerHTML=html;
 }else if(themePreviewPage===3){
   body.innerHTML=heading+card('<b>'+escapeHTML(t.infoTitle||'Giới thiệu ứng dụng')+'</b><div style="font-size:11px;color:'+muted+';margin-top:8px">'+escapeHTML(t.infoDescription||'Thông tin và hỗ trợ ứng dụng')+'</div><div style="font-size:10px;color:'+muted+';margin-top:8px">'+escapeHTML(t.infoVersion||'')+'</div><div style="font-size:11px;margin-top:8px">Developed by '+escapeHTML(t.infoDeveloper||'TienDat')+'</div>')+'<div style="'+buttonStyle+';margin-top:10px">'+escapeHTML(t.infoContactLabel||'LIÊN HỆ')+'</div>';
 }else if(themePreviewPage>=4){
   body.innerHTML=heading;
 }else{
   body.innerHTML=heading+
    card('<b>TIENDAT IPA</b><div style="color:'+muted+';font-size:11px;margin-top:4px">Phiên bản 2.0</div>')+
    card('<b>ÂM THANH</b><div style="display:flex;justify-content:space-between;margin-top:10px">Nhạc nền　<span>'+ (t.musicEnabled?'●':'○') +'</span></div>')+
    card('<b>GIAO DIỆN</b><div style="color:'+muted+';margin-top:8px">Sáng　 Tối　 Theo hệ thống</div>')+
    card('<b>HỆ THỐNG &amp; BẢO MẬT</b><div style="color:'+muted+';font-size:11px;margin-top:8px">Trạng thái hỗ trợ · License · Nhật ký</div>')+
    card('<b>THIẾT BỊ</b><div style="color:'+muted+';font-size:11px;margin-top:8px">Model phần cứng · Phiên bản iOS</div>');
 }

 studioRenderElements();
 attachVisualEditor();
 studioRenderLayers();
}

let studioDocument={screens:[{id:'home',name:'Trang chủ',elements:[]},{id:'features',name:'Tính năng',elements:[]},{id:'settings',name:'Cài đặt',elements:[]}]};
let studioSelectedId=null;
function studioExportJSON(){
 const theme=readThemeConfig();
 const payload={schemaVersion:1,appName:'IpaProxy',theme:{appearance:'dark',accent:theme.accent||'#59B8FF',background:theme.backgroundColor||'#090C14',surface:theme.cardColor||'#131724',cornerRadius:theme.cardCornerRadius||18},studioDocument:studioDocument};
 const blob=new Blob([JSON.stringify(payload,null,2)],{type:'application/json;charset=utf-8'});
 const url=URL.createObjectURL(blob),a=document.createElement('a');a.href=url;a.download='ipaproxy-design.json';document.body.appendChild(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1500);
}
async function studioImportJSON(input){
 const file=input&&input.files&&input.files[0];if(!file)return;
 try{
  if(file.size>2*1024*1024)throw Error('File JSON tối đa 2 MB.');
  const data=JSON.parse(await file.text()),source=data.studioDocument||data;
  if(!Array.isArray(source.screens)||source.screens.length<1||source.screens.length>30)throw Error('JSON phải có từ 1 đến 30 màn hình.');
  const allowed=['text','button','card','image','spacer'];
  const screens=source.screens.map((screen,index)=>{
   if(!screen||!Array.isArray(screen.elements)||screen.elements.length>100)throw Error('Mỗi màn hình tối đa 100 thành phần.');
   return {id:String(screen.id||('screen_'+index)).slice(0,80),name:String(screen.name||('Màn hình '+(index+1))).slice(0,40),elements:screen.elements.map((el,i)=>{
    if(!el||!allowed.includes(el.type))throw Error('Loại thành phần JSON không hợp lệ.');
    const url=String(el.url||'');if(url&&!url.startsWith('https://'))throw Error('URL ảnh phải dùng HTTPS.');
    const num=(v,d,min,max)=>Math.max(min,Math.min(max,Number.isFinite(Number(v))?Number(v):d));
    return {id:String(el.id||('element_'+i)).slice(0,80),type:el.type,text:String(el.text||'').slice(0,500),url,fontSize:num(el.fontSize,15,8,48),color:String(el.color||'#FFFFFF').slice(0,32),background:String(el.background||'transparent').slice(0,32),action:String(el.action||'').slice(0,300),alignment:['leading','center','trailing'].includes(el.alignment)?el.alignment:'leading',padding:num(el.padding,12,0,64),radius:num(el.radius,12,0,64),width:num(el.width,0,0,1000),height:num(el.height,0,0,1200),opacity:num(el.opacity,1,0,1)};
   })};
  });
  studioDocument={screens};themePreviewPage=0;studioSelectedId=null;previewTheme();studioRenderLayers();studioRenderInspector();
  alert('Đã nhập '+screens.length+' màn hình từ JSON. Nhấn Lưu bản nháp hoặc Xuất bản để lưu cấu hình.');
 }catch(e){alert('Không nhập được JSON: '+e.message);}
 finally{input.value='';}
}
function studioCurrentScreen(){return studioDocument.screens[Math.max(0,themePreviewPage)]||null;}
function studioRenameScreen(){
 const screen=studioCurrentScreen();if(!screen)return;
 const name=prompt('Tên màn hình mới:',screen.name);if(name===null)return;
 const clean=name.trim().slice(0,40);if(!clean){alert('Tên màn hình không được để trống.');return;}
 screen.name=clean;previewTheme();studioRenderLayers();
}
function studioDeleteScreen(){
 if(studioDocument.screens.length<=1){alert('Phải giữ lại ít nhất một màn hình.');return;}
 const screen=studioCurrentScreen();if(!screen)return;
 if(['home','features','settings'].includes(screen.id)){alert('Không thể xóa 3 màn hình chính của ứng dụng.');return;}
 if(!confirm('Xóa màn hình "'+screen.name+'" và toàn bộ thành phần bên trong?'))return;
 studioDocument.screens=studioDocument.screens.filter(x=>x.id!==screen.id);
 themePreviewPage=Math.max(0,Math.min(themePreviewPage,studioDocument.screens.length-1));
 studioSelectedId=null;previewTheme();studioRenderLayers();studioRenderInspector();
}
function studioMoveElement(id,direction){
 const screen=studioCurrentScreen();if(!screen)return;
 const from=screen.elements.findIndex(x=>x.id===id),to=from+direction;
 if(from<0||to<0||to>=screen.elements.length)return;
 const [item]=screen.elements.splice(from,1);screen.elements.splice(to,0,item);
 previewTheme();studioRenderLayers();studioRenderInspector();
}
function studioAddScreen(){
 const id='screen_'+Date.now();
 studioDocument.screens.push({id,name:'Màn hình '+(studioDocument.screens.length+1),elements:[]});
 themePreviewPage=studioDocument.screens.length-1;themeFeatureScreen=0;studioSelectedId=null;previewTheme();studioRenderLayers();studioRenderInspector();
}
function studioAddElement(type){
 const screen=studioCurrentScreen();if(!screen)return;
 const defaults={text:{text:'Văn bản mới',fontSize:16,color:'#ffffff',background:'transparent'},button:{text:'Nút mới',fontSize:14,color:'#ffffff',background:'#2563eb',action:'home'},card:{text:'Thẻ nội dung',fontSize:15,color:'#ffffff',background:'#1f2937'},image:{text:'',url:'',fontSize:14,color:'#ffffff',background:'#111827'},spacer:{text:'Khoảng trống',fontSize:12,color:'#ffffff',background:'transparent'}};
 const el={id:'el_'+Date.now()+'_'+Math.random().toString(36).slice(2,7),type,...defaults[type],radius:12,padding:12,alignment:'leading',width:0,height:0,opacity:1};
 screen.elements.push(el);studioSelectedId=el.id;previewTheme();studioRenderLayers();studioRenderInspector();
}
function studioRenderLayers(){
 const root=document.getElementById('studioLayers');if(!root)return;root.replaceChildren();
 studioDocument.screens.forEach((screen,index)=>{
  const sb=document.createElement('button');sb.textContent='▣ '+screen.name+(index===themePreviewPage?' · ĐANG XEM':'');sb.className=index===themePreviewPage?'active':'';sb.onclick=()=>{themePreviewPage=index;studioSelectedId=null;previewTheme();studioRenderLayers();studioRenderInspector();};root.append(sb);
  if(index===themePreviewPage)screen.elements.forEach((el,layerIndex)=>{
   const wrap=document.createElement('div');wrap.className='studio-layer-row';
   const b=document.createElement('button');b.textContent=(el.type==='text'?'T':el.type==='button'?'▭':el.type==='image'?'▧':el.type==='spacer'?'↕':'▢')+' '+(el.text||el.type);b.className=el.id===studioSelectedId?'active':'';b.onclick=()=>{studioSelectedId=el.id;studioRenderLayers();studioRenderInspector();studioMarkCanvasSelection();};
   const up=document.createElement('button');up.type='button';up.className='secondary';up.textContent='↑';up.disabled=layerIndex===0;up.onclick=()=>studioMoveElement(el.id,-1);
   const down=document.createElement('button');down.type='button';down.className='secondary';down.textContent='↓';down.disabled=layerIndex===screen.elements.length-1;down.onclick=()=>studioMoveElement(el.id,1);
   wrap.append(b,up,down);root.append(wrap);
  });
 });
}
function studioRenderInspector(){
 const root=document.getElementById('studioInspector');if(!root)return;
 const screen=studioCurrentScreen(),el=screen?.elements.find(x=>x.id===studioSelectedId);root.replaceChildren();
 if(!el){root.textContent='Chọn một thành phần trên màn hình iPhone hoặc trong danh sách lớp.';return;}
 const fields=[['text','Nội dung','text'],['url','URL ảnh HTTPS','url'],['fontSize','Cỡ chữ','number'],['padding','Khoảng đệm','number'],['radius','Bo góc','number'],['width','Chiều rộng (0 = tự động)','number'],['height','Chiều cao (0 = tự động)','number'],['opacity','Độ mờ (0–1)','number'],['color','Màu chữ','color'],['background','Màu nền','text']];
 fields.forEach(([key,label,type])=>{if(key==='url'&&el.type!=='image')return;const l=document.createElement('label');l.textContent=label;const input=document.createElement('input');input.type=type;input.value=el[key]??(type==='color'?'#ffffff':'');if(type==='number'){input.step='0.05';input.min=key==='opacity'?0:0;if(key==='opacity')input.max=1;}input.oninput=()=>{el[key]=type==='number'?Number(input.value):input.value;studioRenderCanvas();};l.append(input);root.append(l);});
 const alignLabel=document.createElement('label');alignLabel.textContent='Căn nội dung';const align=document.createElement('select');[['leading','Trái'],['center','Giữa'],['trailing','Phải']].forEach(([v,n])=>{const o=document.createElement('option');o.value=v;o.textContent=n;align.append(o);});align.value=el.alignment||'leading';align.onchange=()=>{el.alignment=align.value;studioRenderCanvas();};alignLabel.append(align);root.append(alignLabel);
 if(el.type==='button'){const l=document.createElement('label');l.textContent='Hành động khi nhấn';const input=document.createElement('input');input.type='text';input.placeholder='home / features / settings / info / screen:id / url:https://...';input.value=el.action||'home';input.oninput=()=>{el.action=input.value;};l.append(input);root.append(l);}
 const del=document.createElement('button');del.className='danger';del.textContent='Xóa thành phần';del.onclick=()=>{const i=screen.elements.findIndex(x=>x.id===el.id);if(i>=0)screen.elements.splice(i,1);studioSelectedId=null;previewTheme();studioRenderLayers();studioRenderInspector();};root.append(del);
}
function studioRenderCanvas(){
 const body=document.getElementById('previewPageBody');if(!body)return;
 body.querySelectorAll('[data-studio-id]').forEach(node=>{const el=studioCurrentScreen()?.elements.find(x=>x.id===node.dataset.studioId);if(el)studioStyleNode(node,el);});
}
function studioStyleNode(node,el){
 const align=el.alignment==='center'?'center':el.alignment==='trailing'?'right':'left';
 node.style.cssText='display:block;box-sizing:border-box;margin:8px 0;padding:'+Math.max(0,Number(el.padding)||0)+'px;border-radius:'+Math.max(0,Number(el.radius)||0)+'px;color:'+el.color+';background:'+el.background+';font-size:'+Math.max(8,Math.min(48,Number(el.fontSize)||14))+'px;min-height:'+(el.type==='spacer'?Math.max(24,Number(el.height)||32)+'px':'0')+';width:'+(Number(el.width)>0?Math.min(600,Number(el.width))+'px':'100%')+';height:'+(Number(el.height)>0?Math.min(800,Number(el.height))+'px':'auto')+';opacity:'+Math.max(0,Math.min(1,Number(el.opacity??1)))+';text-align:'+align;
 if(el.type==='image'&&el.url&&el.url.startsWith('https://')){node.replaceChildren();const img=document.createElement('img');img.src=el.url;img.alt='Ảnh';img.style.cssText='width:100%;height:100%;max-height:180px;object-fit:cover;border-radius:8px';node.append(img);}
 else node.textContent=el.type==='spacer'?' ':el.text||'';
 node.classList.toggle('studio-active',el.id===studioSelectedId);
}
function studioRenderElements(){
 const body=document.getElementById('previewPageBody');if(!body)return;
 const screen=studioCurrentScreen();if(!screen)return;
 screen.elements.forEach(el=>{
  const node=document.createElement(el.type==='button'?'button':'div');node.dataset.studioId=el.id;node.className='studio-canvas-item';studioStyleNode(node,el);
  node.addEventListener('click',event=>{event.preventDefault();event.stopPropagation();studioSelectedId=el.id;studioRenderLayers();studioRenderInspector();studioMarkCanvasSelection();});
  body.append(node);
 });
}
function studioMarkCanvasSelection(){studioRenderCanvas();}

let visualSelectedElement=null,visualSelectedKey='',visualDragState=null;
function visualComponentKey(el,index){
 const tx=(el.innerText||el.textContent||'').toLowerCase();
 if(themePreviewPage===0){
  if(index===0)return 'home.header';
  if(tx.includes('device status'))return 'home.status';
  if(tx.includes('launch game'))return 'home.launch';
  if(tx.includes('clean cache'))return 'home.clean';
  if(tx.includes('developed by'))return 'home.footer';
  return 'home.announcement';
 }
 if(themePreviewPage===1){
  if(themeFeatureScreen===0)return index===0?'features.header':'features.gameCard';
  if(themeFeatureScreen===1){
   if(index===0)return 'features.header';
   if(tx.includes('aim'))return 'features.aim';
   if(tx.includes('mod'))return 'features.mod';
   if(tx.includes('định vị'))return 'features.location';
   return 'features.patchList';
  }
  return index===0?'features.header':'features.patchList';
 }
 if(index===0)return 'settings.header';
 if(tx.includes('âm thanh'))return 'settings.audio';
 if(tx.includes('giao diện'))return 'settings.customize';
 if(tx.includes('hệ thống'))return 'settings.security';
 if(tx.includes('thiết bị'))return 'settings.device';
 return 'settings.customize';
}
function visualLayoutInput(key,field){
 return document.querySelector('[data-component="'+key+'"][data-component-field="'+field+'"]');
}
function attachVisualEditor(){
 const body=document.getElementById('previewPageBody');if(!body)return;
 const children=[...body.children];
 children.forEach((el,index)=>{
  const key=visualComponentKey(el,index);
  el.dataset.visualKey=key;
  const x=Number(visualLayoutInput(key,'x')?.value||0),y=Number(visualLayoutInput(key,'y')?.value||0);
  const scale=Number(visualLayoutInput(key,'scale')?.value||100);
  el.style.transform='translate('+x+'px,'+y+'px) scale('+Math.max(.5,Math.min(1.5,scale/100))+')';
  el.style.transformOrigin='top left';
  el.addEventListener('pointerdown',startVisualDrag);
  el.addEventListener('pointerup',endVisualDrag);
  el.addEventListener('pointercancel',endVisualDrag);
  el.addEventListener('click',()=>selectVisualElement(el),true);
 });
}
function selectVisualElement(el){
 if(visualSelectedElement)visualSelectedElement.classList.remove('visual-selected');
 visualSelectedElement=el;visualSelectedKey=el.dataset.visualKey||'';
 el.classList.add('visual-selected');
 const names={'home.header':'Tiêu đề trang chủ','home.status':'Trạng thái thiết bị','home.launch':'Mở game','home.clean':'Dọn dẹp','home.footer':'Chân trang','home.announcement':'Thông báo','features.header':'Tiêu đề chức năng','features.gameCard':'Thẻ game','features.aim':'Danh mục AIM','features.mod':'Danh mục MOD','features.location':'Danh mục Định vị','features.patchList':'Danh sách Patch','settings.header':'Tiêu đề cài đặt','settings.audio':'Âm thanh','settings.customize':'Tùy chỉnh giao diện','settings.security':'Hệ thống & bảo mật','settings.device':'Thiết bị'};
 document.getElementById('visualSelection').textContent='Đang chọn: '+(names[visualSelectedKey]||visualSelectedKey)+' · Kéo để di chuyển';
 const inspector=document.getElementById('visualInspector');
 if(inspector){for(const field of ['x','y','scale','width']){const input=inspector.querySelector('[data-visual-field="'+field+'"]'),source=visualLayoutInput(visualSelectedKey,field);if(input)input.value=source?source.value:(field==='scale'?100:0);}}

}
function startVisualDrag(event){
 if(event.button!==undefined&&event.button!==0)return;
 const el=event.currentTarget;selectVisualElement(el);
 const rect=el.getBoundingClientRect();
 const x=Number(visualLayoutInput(el.dataset.visualKey,'x')?.value||0),y=Number(visualLayoutInput(el.dataset.visualKey,'y')?.value||0);
 visualDragState={el,startX:event.clientX,startY:event.clientY,baseX:x,baseY:y,moved:false};
 el.setPointerCapture?.(event.pointerId);
}
function moveVisualDrag(event){
 if(!visualDragState)return;
 const d=visualDragState,dx=event.clientX-d.startX,dy=event.clientY-d.startY;
 if(Math.abs(dx)+Math.abs(dy)>3)d.moved=true;
 const x=Math.round(d.baseX+dx),y=Math.round(d.baseY+dy);
 d.el.style.transform='translate('+x+'px,'+y+'px) scale('+Math.max(.5,Math.min(1.5,Number(visualLayoutInput(d.el.dataset.visualKey,'scale')?.value||100)/100))+')';
 const xi=visualLayoutInput(d.el.dataset.visualKey,'x'),yi=visualLayoutInput(d.el.dataset.visualKey,'y');
 if(xi){xi.value=x;xi.dispatchEvent(new Event('input',{bubbles:true}));}
 if(yi){yi.value=y;yi.dispatchEvent(new Event('input',{bubbles:true}));}
}
function endVisualDrag(){visualDragState=null;}
document.addEventListener('pointermove',moveVisualDrag,{passive:true});
function applyVisualInspector(){
 if(!visualSelectedKey)return;
 const el=visualSelectedElement;
 for(const field of ['x','y','scale','width']){
  const input=document.querySelector('#visualInspector [data-visual-field="'+field+'"]');
  const source=visualLayoutInput(visualSelectedKey,field);
  if(source&&input){source.value=input.value;source.dispatchEvent(new Event('input',{bubbles:true}));}
 }
 if(el){const x=Number(visualLayoutInput(visualSelectedKey,'x')?.value||0),y=Number(visualLayoutInput(visualSelectedKey,'y')?.value||0),scale=Number(visualLayoutInput(visualSelectedKey,'scale')?.value||100);el.style.transform='translate('+x+'px,'+y+'px) scale('+Math.max(.5,Math.min(1.5,scale/100))+')';}
}
function resetVisualSelection(){
 if(!visualSelectedKey)return;
 for(const field of ['x','y']){const input=visualLayoutInput(visualSelectedKey,field);if(input){input.value=0;input.dispatchEvent(new Event('input',{bubbles:true}));}}
 previewTheme();
}
function hexRGB(hex){const h=String(hex||'#ffffff').replace('#','');const n=parseInt(h,16)||0xffffff;return ((n>>16)&255)+','+((n>>8)&255)+','+(n&255);}
function escapeHTML(value){return String(value??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));}
window.setThemePreviewPage=setThemePreviewPage;
window.setThemeFeatureScreen=setThemeFeatureScreen;

function setThemeEditorMode(mode){document.getElementById('themeDesignPanel').classList.toggle('hidden',mode!=='design');document.getElementById('themeStylePanel').classList.toggle('hidden',mode!=='style');}
async function loadTheme(){try{const j=await api('/admin/api/theme');fillThemeConfig(j.draft||j.published||{});document.getElementById('themeStatus').textContent=j.hasDraft?'Có bản nháp':'Đã tải cấu hình';}catch(e){document.getElementById('themeStatus').textContent='Lỗi tải: '+e.message;}}
async function loadThemeHistory(){const box=document.getElementById('themeHistory');try{const j=await api('/admin/api/theme/history');box.replaceChildren();if(!j.history.length){box.textContent='Chưa có phiên bản cũ.';return;}j.history.forEach(item=>{const row=document.createElement('div');row.style.cssText='display:flex;gap:8px;align-items:center;justify-content:space-between;padding:8px 0;border-bottom:1px solid #e5e7eb';const info=document.createElement('span');info.textContent='v'+item.version+' · '+new Date(item.publishedAt*1000).toLocaleString('vi-VN')+(item.rollbackOf?' · rollback từ v'+item.rollbackOf:'');const btn=document.createElement('button');btn.className='secondary';btn.textContent='Khôi phục';btn.onclick=async()=>{if(!confirm('Khôi phục cấu hình v'+item.version+'? Hệ thống sẽ tạo phiên bản mới.'))return;try{const result=await api('/admin/api/theme','POST',{action:'rollback',version:item.version});document.getElementById('themeStatus').textContent='Đã rollback thành v'+result.publishedVersion;await loadTheme();await loadThemeHistory();alert('Đã khôi phục cấu hình. App sẽ nhận ở lần đồng bộ tiếp theo.');}catch(e){alert('Rollback lỗi: '+e.message);}};row.append(info,btn);box.appendChild(row);});}catch(e){box.textContent='Lỗi tải lịch sử: '+e.message;}}window.loadThemeHistory=loadThemeHistory;async function saveTheme(publish){try{const t=readThemeConfig();for(const key of ['homeBackgroundURL','featuresBackgroundURL','settingsBackgroundURL'])if(t[key]&&!t[key].toLowerCase().startsWith('https://'))throw Error('Ảnh/video nền phải dùng HTTPS');for(const [u,k] of [['homeBackgroundURL','homeBackgroundType'],['featuresBackgroundURL','featuresBackgroundType'],['settingsBackgroundURL','settingsBackgroundType']])if(t[k]==='video'&&t[u]&&!/\.mp4(?:$|[?#])/i.test(t[u]))throw Error('Video nền cần URL MP4');const j=await api('/admin/api/theme','POST',{action:publish?'publish':'draft',theme:t});document.getElementById('themeStatus').textContent=publish?'Đã xuất bản phiên bản '+j.publishedVersion:'Đã lưu bản nháp';alert(publish?'Đã xuất bản giao diện.':'Đã lưu bản nháp.');}catch(e){alert('Lỗi: '+e.message);}}
window.loadTheme=loadTheme;window.saveTheme=saveTheme;window.loadThemeHistory=loadThemeHistory;window.previewTheme=previewTheme;window.setThemeEditorMode=setThemeEditorMode;
async function loadLicenseUIConfig(){
  for(const id of ['loadUIStatus','keyUIStatus'])document.getElementById(id).textContent='Đang tải...';
  try{
    const j=await api('/admin/api/ui-config');
    const c=j.config||{};
    for(const key of ['loadVideoURL','loadImageURL','loadLogoURL','keyVideoURL','keyImageURL','keyLogoURL'])document.getElementById(key).value=c[key]||'';
    const values={loadOverlayOpacity:c.loadOverlayOpacity??0.32,keyOverlayOpacity:c.keyOverlayOpacity??0.12,keyCardOpacity:c.keyCardOpacity??0.10};
    for(const [key,value] of Object.entries(values)){document.getElementById(key).value=value;document.getElementById(key+'Value').value=String(value);}
    for(const id of ['loadUIStatus','keyUIStatus'])document.getElementById(id).textContent='Đã tải cấu hình.';
  }catch(e){for(const id of ['loadUIStatus','keyUIStatus'])document.getElementById(id).textContent='Lỗi tải: '+e.message;}
}
async function saveLicenseUIConfig(){
  const config={};
  for(const key of ['loadVideoURL','loadImageURL','loadLogoURL','keyVideoURL','keyImageURL','keyLogoURL'])config[key]=document.getElementById(key).value.trim();
  for(const key of ['loadOverlayOpacity','keyOverlayOpacity','keyCardOpacity'])config[key]=Number(document.getElementById(key).value);
  for(const id of ['loadUIStatus','keyUIStatus'])document.getElementById(id).textContent='Đang lưu...';
  try{
    await api('/admin/api/ui-config','PUT',config);
    for(const id of ['loadUIStatus','keyUIStatus'])document.getElementById(id).textContent='Đã lưu. App nhận cấu hình ở lần đồng bộ tiếp theo.';
  }catch(e){for(const id of ['loadUIStatus','keyUIStatus'])document.getElementById(id).textContent='Lỗi lưu: '+e.message;}
}
window.loadLicenseUIConfig=loadLicenseUIConfig;
window.saveLicenseUIConfig=saveLicenseUIConfig;
window.copyNewKey=copyNewKey;

try{showTab(sessionStorage.getItem('ipa_admin_tab')||'system');}catch{showTab('system');}
setThemeEditorMode('design');
if(token){login();setTimeout(()=>loadThemeHistory(),1200);}
</script>
</body>
</html>`;

  const fixedHtml = repairMojibake(html);
  return new Response(fixedHtml, {
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "content-security-policy": "default-src 'self'; img-src 'self' https: data:; media-src 'self' https: blob:; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self' https:; base-uri 'none'; frame-ancestors 'none'"
    }
  });
}

// ---------- Route handler ----------

async function handle(req, env) {
  const url = new URL(req.url);
  const path = url.pathname;
  const method = req.method;

  if (method === "OPTIONS") return new Response(null, { status: 204 });

  await schemasReady(env);

  if (path === "/health" && method === "GET") {
    const state = await getServerMode(env);
    return json({
      ok: true,
      service: env.APP_NAME || "IPA Device API",
      api: "v3.2-patch",
      schemaVersion: SCHEMA_VERSION,
      status: state.mode,
      message: state.message,
      limits: {
        maxPatchBytes: MAX_PATCH_BYTES,
        ticketTransport: "X-Download-Ticket",
        downloadIntegrity: "sha256+size"
      }
    });
  }

  if (path === "/v2/theme/media" && method === "GET") {
    const raw = url.searchParams.get("url") || "";
    let mediaURL;
    try { mediaURL = new URL(raw); } catch { return json({error:"invalid_media_url"},400); }
    const expectedPath = `/${ghRepo(env)}/releases/download/`;
    if (mediaURL.protocol !== "https:" || mediaURL.hostname !== "github.com" ||
        mediaURL.username || mediaURL.password || mediaURL.port ||
        mediaURL.search || mediaURL.hash || !mediaURL.pathname.startsWith(expectedPath)) {
      return json({error:"media_url_not_allowed"},400);
    }

    // This public proxy is exclusively for assets created by the Admin theme
    // uploader. Never use the Worker GitHub token to proxy arbitrary private
    // release assets (Patch, Replacement, IPA, or other repository files).
    const assetPath = mediaURL.pathname.slice(expectedPath.length);
    const pathParts = assetPath.split("/");
    if (pathParts.length !== 2 || !pathParts[0] || !pathParts[1]) {
      return json({error:"invalid_media_asset_path"},400);
    }
    let tag, assetName;
    try {
      tag = decodeURIComponent(pathParts[0]);
      assetName = decodeURIComponent(pathParts[1]);
    } catch {
      return json({error:"invalid_media_asset_path"},400);
    }
    if (!/^theme-bg-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(tag) ||
        !/^[A-Za-z0-9_-][A-Za-z0-9._-]{0,99}$/.test(assetName) ||
        !/\.(?:jpe?g|png|webp|mp4|mp3)$/i.test(assetName)) {
      return json({error:"theme_media_asset_not_allowed"},403);
    }

    let releaseResponse;
    try {
      releaseResponse = await fetch(
        `https://api.github.com/repos/${ghRepo(env)}/releases/tags/${encodeURIComponent(tag)}`,
        {headers: await ghHeaders(env)}
      );
    } catch {
      return json({error:"github_release_unavailable"},502);
    }
    if (!releaseResponse.ok) {
      return json({error:"github_release_lookup_failed",status:releaseResponse.status},502);
    }
    const release = await releaseResponse.json();
    const asset = (release.assets || []).find(item => item.name === assetName);
    if (!asset) return json({error:"github_media_asset_not_found"},404);
    if (!Number.isSafeInteger(Number(asset.size)) || Number(asset.size) < 1 || Number(asset.size) > 90 * 1024 * 1024) {
      return json({error:"theme_media_asset_size_invalid"},403);
    }

    const mediaType = /\.(?:jpe?g)$/i.test(assetName) ? "image/jpeg"
      : /\.png$/i.test(assetName) ? "image/png"
      : /\.webp$/i.test(assetName) ? "image/webp"
      : /\.mp4$/i.test(assetName) ? "video/mp4" : "audio/mpeg";
    const assetHeaders = new Headers(await ghHeaders(env,"application/octet-stream"));
    const range = req.headers.get("Range");
    if (range) assetHeaders.set("Range",range);
    assetHeaders.set("Accept-Encoding","identity");

    let upstream;
    try {
      upstream = await fetch(
        `https://api.github.com/repos/${ghRepo(env)}/releases/assets/${asset.id}`,
        {method:"GET",headers:assetHeaders,redirect:"follow"}
      );
    } catch {
      return json({error:"github_media_download_failed"},502);
    }
    if (!upstream.ok && upstream.status !== 206) {
      return json({error:"github_media_download_failed",status:upstream.status},502);
    }

    const responseHeaders = new Headers();
    for (const key of ["content-length","content-range","accept-ranges","last-modified","etag"]) {
      const value = upstream.headers.get(key);
      if (value) responseHeaders.set(key,value);
    }
    responseHeaders.set("Content-Type",mediaType);
    responseHeaders.set("Content-Disposition","inline");
    responseHeaders.set("Cache-Control","private, max-age=3600");
    responseHeaders.set("Access-Control-Allow-Origin","*");
    return new Response(upstream.body,{status:upstream.status,headers:responseHeaders});
  }

  if (path === "/v1/ui-config" && method === "GET") {
    const row = await env.DB.prepare("SELECT config_json FROM ui_config WHERE id='default'").first();
    let config = {};
    try { config = row?.config_json ? JSON.parse(row.config_json) : {}; } catch {}
    return json({ok:true,config});
  }

  if (path === "/v2/theme" && method === "GET") {
    const row = await env.DB.prepare("SELECT setting_value FROM server_settings WHERE setting_key='theme_published'").first();
    let theme = null;
    try { theme = row?.setting_value ? JSON.parse(row.setting_value) : null; } catch {}
    return json({ok:true,version:Number(theme?.version || 0),theme:theme?.config || null});
  }

  if (path === "/v2/status" && method === "GET") {
    const state = await getServerMode(env);
    return json({
      ok: state.mode === 'normal',
      status: state.mode,
      message: state.message,
      code: state.mode === 'locked' ? 'server_locked' : state.mode === 'maintenance' ? 'server_maintenance' : null
    }, state.mode === 'normal' ? 200 : 503);
  }

  if (path === "/admin" && method === "GET") return adminPage();

  if (path === "/v1/device/register" || path === "/v1/device/verify") {
    return json({ ok: false, error: "legacy_api_disabled" }, 410);
  }

  const publicPaths = [
    "/v2/challenge",
    "/v2/device/register",
    "/v2/device/verify",
    "/v2/patches",
    "/v2/patch/authorize-download",
    "/v2/patch/download",
    "/v2/patch/authorize-apply",
    "/v2/replacement-files",
    "/v2/replacement/authorize-download",
    "/v2/replacement/authorize-apply",
    "/v2/replacement/download"
  ];
  if (publicPaths.includes(path)) {
    const state = await getServerMode(env);
    const unavailable = serverUnavailable(state.mode, state.message);
    if (unavailable) return unavailable;
  }

  if (path === "/v2/challenge" && method === "POST") return issueChallenge(req, env);
  if (path === "/v2/device/register" && method === "POST") return registerDevice(req, env);
  if (path === "/v2/device/verify" && method === "POST") return verifyDevice(req, env);
  if (path === "/v2/patches" && method === "GET") return listPatches(req, env);
  if (path === "/v2/patch/authorize-download" && method === "POST") return authorizeDownload(req, env);
  if (path === "/v2/patch/download" && method === "GET") return downloadPatch(req, env);
  if (path === "/v2/patch/authorize-apply" && method === "POST") return authorizePatchApply(req, env);
  if (path === "/v2/replacement-files" && method === "GET") return listReplacementFiles(req, env);
  if (path === "/v2/replacement/authorize-download" && method === "POST") return authorizeReplacementDownload(req, env);
  if (path === "/v2/replacement/authorize-apply" && method === "POST") return authorizeReplacementApply(req, env);
  if (path === "/v2/replacement/download" && method === "GET") return downloadReplacementFile(req, env);

  if (path.startsWith("/admin/api/")) {
    if (!(await admin(req, env))) return json({ error: "unauthorized" }, 401);

    if (path === "/admin/api/audit-log" && method === "GET") {
      const requested = Number(url.searchParams.get("limit") || 50);
      const limit = Number.isInteger(requested) ? Math.max(1, Math.min(100, requested)) : 50;
      const { results } = await env.DB.prepare(
        "SELECT id,action,resource,status,created_at FROM admin_audit_log ORDER BY created_at DESC LIMIT ?"
      ).bind(limit).all();
      return json({ ok: true, entries: results || [] });
    }

    if (path === "/admin/api/ui-config" && method === "GET") {
      const row = await env.DB.prepare("SELECT config_json,updated_at FROM ui_config WHERE id='default'").first();
      let config = {};
      try { config = row?.config_json ? JSON.parse(row.config_json) : {}; } catch {}
      return json({config,updatedAt:row?.updated_at || null});
    }
    if (path === "/admin/api/ui-config" && method === "PUT") {
      const b = await body(req);
      if (!b || typeof b !== "object" || Array.isArray(b)) return json({error:"invalid_config"},400);
      const keys = ["loadVideoURL","loadImageURL","loadLogoURL","keyVideoURL","keyImageURL","keyLogoURL"];
      const config = {};
      for (const key of keys) {
        const value = String(b[key] || "").trim();
        if (value && (value.length > 2048 || !/^https:\/\//i.test(value))) return json({error:"invalid_https_url",field:key},400);
        config[key] = value;
      }
      for (const key of ["loadOverlayOpacity","keyOverlayOpacity","keyCardOpacity"]) {
        const value = Number(b[key]);
        const maxOpacity = key === "keyCardOpacity" ? 1 : 0.95;
        if (!Number.isFinite(value) || value < 0 || value > maxOpacity) return json({error:"invalid_opacity",field:key},400);
        config[key] = value;
      }
      await env.DB.prepare("INSERT INTO ui_config(id,config_json,updated_at) VALUES('default',?,?) ON CONFLICT(id) DO UPDATE SET config_json=excluded.config_json,updated_at=excluded.updated_at")
        .bind(JSON.stringify(config),now()).run();
      return json({ok:true,config});
    }
    if (path === "/admin/api/theme/upload" && method === "POST") {
      const filenameRaw = url.searchParams.get("filename") || "background";
      const filename = filenameRaw.replace(/[^A-Za-z0-9._-]/g, "_").slice(0,100);
      const contentType = String(req.headers.get("Content-Type") || "application/octet-stream").toLowerCase();
      const allowed = {
        "image/jpeg": [".jpg", ".jpeg"], "image/png": [".png"], "image/webp": [".webp"],
        "video/mp4": [".mp4"], "audio/mpeg": [".mp3"], "audio/mp3": [".mp3"]
      };
      if (!allowed[contentType]) return json({error:"unsupported_media_type",allowed:Object.keys(allowed)},415);
      if (!allowed[contentType].some(ext => filename.toLowerCase().endsWith(ext))) return json({error:"file_extension_mismatch"},400);
      const bytes = new Uint8Array(await req.arrayBuffer());
      if (!bytes.byteLength || bytes.byteLength > 90 * 1024 * 1024) return json({error:"file_too_large",maxBytes:90*1024*1024},413);
      try {
        const tag = "theme-bg-" + uuid();
        const release = await ghCreateRelease(env, tag, "App background " + filename, "Uploaded from authenticated Admin theme editor");
        const asset = await ghUploadAsset(env, release.upload_url, filename, bytes, contentType);
        return json({ok:true,url:asset.browser_download_url,filename:asset.name,size:asset.size,contentType});
      } catch (e) {
        console.error("THEME_BACKGROUND_UPLOAD_ERROR",e?.stack||String(e));
        return json({error:"theme_background_upload_failed",detail:String(e?.message||e)},502);
      }
    }
    if (path === "/admin/api/theme/history" && method === "GET") {
      const [publishedRow, historyRow] = await Promise.all([
        env.DB.prepare("SELECT setting_value FROM server_settings WHERE setting_key='theme_published'").first(),
        env.DB.prepare("SELECT setting_value FROM server_settings WHERE setting_key='theme_history'").first()
      ]);
      let history = [], published = null;
      try { history = historyRow?.setting_value ? JSON.parse(historyRow.setting_value) : []; } catch {}
      try { published = publishedRow?.setting_value ? JSON.parse(publishedRow.setting_value) : null; } catch {}
      if (!Array.isArray(history)) history = [];
      return json({ok:true,currentVersion:Number(published?.version || 0),history:history.slice().reverse().map(({version,publishedAt,label,rollbackOf})=>({version,publishedAt,label:label || "",rollbackOf:rollbackOf || null}))});
    }
    if (path === "/admin/api/theme" && method === "GET") {
      const rows = await env.DB.prepare("SELECT setting_key,setting_value FROM server_settings WHERE setting_key IN ('theme_draft','theme_published')").all();
      const values = Object.fromEntries((rows.results || []).map(x => [x.setting_key,x.setting_value]));
      const parse = value => { try { return value ? JSON.parse(value) : null; } catch { return null; } };
      const draft = parse(values.theme_draft);
      const published = parse(values.theme_published);
      return json({ok:true,draft:draft?.config || null,published:published?.config || null,publishedVersion:Number(published?.version || 0),hasDraft:!!draft});
    }
    if (path === "/admin/api/theme" && method === "POST") {
      const b = await body(req);
      const action = String(b?.action || "");
      const t = b?.theme;
      if (action === "rollback") {
        const targetVersion = Number(b?.version);
        if (!Number.isInteger(targetVersion) || targetVersion < 1) return json({error:"invalid_theme_version"},400);
        const [publishedRow, historyRow] = await Promise.all([
          env.DB.prepare("SELECT setting_value FROM server_settings WHERE setting_key='theme_published'").first(),
          env.DB.prepare("SELECT setting_value FROM server_settings WHERE setting_key='theme_history'").first()
        ]);
        let published = null, history = [];
        try { published = publishedRow?.setting_value ? JSON.parse(publishedRow.setting_value) : null; } catch {}
        try { history = historyRow?.setting_value ? JSON.parse(historyRow.setting_value) : []; } catch {}
        if (!Array.isArray(history)) history = [];
        const target = history.find(item => Number(item.version) === targetVersion);
        if (!target?.config) return json({error:"theme_version_not_found"},404);
        const stamp = now();
        const nextVersion = Number(published?.version || 0) + 1;
        if (published?.config) history.push({version:Number(published.version || 0),config:published.config,publishedAt:Number(published.publishedAt || stamp),label:"Snapshot trước rollback"});
        const restored = {version:nextVersion,config:target.config,publishedAt:stamp,rollbackOf:targetVersion};
        history = history.slice(-30);
        await env.DB.batch([
          env.DB.prepare("INSERT INTO server_settings(setting_key,setting_value,updated_at) VALUES('theme_published',?,?) ON CONFLICT(setting_key) DO UPDATE SET setting_value=excluded.setting_value,updated_at=excluded.updated_at").bind(JSON.stringify(restored),stamp),
          env.DB.prepare("INSERT INTO server_settings(setting_key,setting_value,updated_at) VALUES('theme_draft',?,?) ON CONFLICT(setting_key) DO UPDATE SET setting_value=excluded.setting_value,updated_at=excluded.updated_at").bind(JSON.stringify({config:target.config,updatedAt:stamp}),stamp),
          env.DB.prepare("INSERT INTO server_settings(setting_key,setting_value,updated_at) VALUES('theme_history',?,?) ON CONFLICT(setting_key) DO UPDATE SET setting_value=excluded.setting_value,updated_at=excluded.updated_at").bind(JSON.stringify(history),stamp)
        ]);
        return json({ok:true,publishedVersion:nextVersion,rollbackOf:targetVersion});
      }
      if (!["draft","publish"].includes(action) || !t || typeof t !== "object") return json({error:"invalid_theme_payload"},400);
      const clean = {
        showDeviceStatus:t.showDeviceStatus !== false,
        showLaunchGame:t.showLaunchGame !== false,
        showCleaner:t.showCleaner !== false,
        showSystemFooter:t.showSystemFooter !== false,
        showGameCard:t.showGameCard !== false,
        showAimCategory:t.showAimCategory !== false,
        showModCategory:t.showModCategory !== false,
        showLocationCategory:t.showLocationCategory !== false,
        gameTitle:String(t.gameTitle || "Free Fire VN").slice(0,40),
        gameBundleLabel:String(t.gameBundleLabel || "com.garena.ffvn").slice(0,100),
        gameURLScheme:/^[a-z][a-z0-9+.-]{0,63}$/i.test(String(t.gameURLScheme || "freefirevn")) ? String(t.gameURLScheme || "freefirevn").toLowerCase() : "freefirevn",
        title:String(t.title || "TIENDAT").slice(0,40),
        musicEnabled:t.musicEnabled !== false,
        announcementEnabled:t.announcementEnabled === true,
        announcement:String(t.announcement || "").slice(0,240),
        musicVolume:Math.max(0,Math.min(1,Number(t.musicVolume ?? 0.5))),
        musicURL:String(t.musicURL || "").slice(0,2048),
        subtitle:String(t.subtitle || "").slice(0,80),
        backgroundURL:String(t.backgroundURL || "").slice(0,2048),
        backgroundType:t.backgroundType === "video" ? "video" : "image",
        homeBackgroundURL:String(t.homeBackgroundURL || "").slice(0,2048),
        homeBackgroundType:t.homeBackgroundType === "video" ? "video" : "image",
        featuresBackgroundURL:String(t.featuresBackgroundURL || "").slice(0,2048),
        featuresBackgroundType:t.featuresBackgroundType === "video" ? "video" : "image",
        settingsBackgroundURL:String(t.settingsBackgroundURL || "").slice(0,2048),
        settingsBackgroundType:t.settingsBackgroundType === "video" ? "video" : "image",
        accent:/^#[0-9a-f]{6}$/i.test(String(t.accent || "")) ? String(t.accent) : "#ffffff",
        overlay:Math.max(0,Math.min(0.9,Number(t.overlay)||0)),
        cardOpacity:Math.max(0.05,Math.min(0.5,Number(t.cardOpacity)||0.1)),
        tabHome:String(t.tabHome || "Trang chủ").slice(0,20),
        tabFeatures:String(t.tabFeatures || "Tính năng").slice(0,20),
        tabSettings:String(t.tabSettings || "Cài đặt").slice(0,20),
        patchTitle:String(t.patchTitle || "PATCH").slice(0,40),
        cardColor:/^#[0-9a-f]{6}$/i.test(String(t.cardColor||""))?String(t.cardColor):"#ffffff",
        cardBorderColor:/^#[0-9a-f]{6}$/i.test(String(t.cardBorderColor||""))?String(t.cardBorderColor):"#ffffff",
        primaryTextColor:/^#[0-9a-f]{6}$/i.test(String(t.primaryTextColor||""))?String(t.primaryTextColor):"#ffffff",
        secondaryTextColor:/^#[0-9a-f]{6}$/i.test(String(t.secondaryTextColor||""))?String(t.secondaryTextColor):"#b3b3b3",
        patchOffTrackColor:/^#[0-9a-f]{6}$/i.test(String(t.patchOffTrackColor||""))?String(t.patchOffTrackColor):"#ffffff",
        patchOffKnobColor:/^#[0-9a-f]{6}$/i.test(String(t.patchOffKnobColor||""))?String(t.patchOffKnobColor):"#ffffff",
        patchOnTrackColor:/^#[0-9a-f]{6}$/i.test(String(t.patchOnTrackColor||""))?String(t.patchOnTrackColor):"#ffffff",
        patchOnKnobColor:/^#[0-9a-f]{6}$/i.test(String(t.patchOnKnobColor||""))?String(t.patchOnKnobColor):"#000000",
        cardCornerRadius:Math.max(0,Math.min(36,Number(t.cardCornerRadius??16))),
        cardBorderWidth:Math.max(0,Math.min(6,Number(t.cardBorderWidth??0.7))),
        patchSwitchWidth:Math.max(42,Math.min(90,Number(t.patchSwitchWidth??50))),
        patchSwitchHeight:Math.max(24,Math.min(48,Number(t.patchSwitchHeight??30))),
        backgroundColor:/^#[0-9a-f]{6}$/i.test(String(t.backgroundColor||""))?String(t.backgroundColor):"#000000",
        backgroundOverlayColor:/^#[0-9a-f]{6}$/i.test(String(t.backgroundOverlayColor||""))?String(t.backgroundOverlayColor):"#000000",
        buttonColor:/^#[0-9a-f]{6}$/i.test(String(t.buttonColor||""))?String(t.buttonColor):"#22c55e",
        buttonTextColor:/^#[0-9a-f]{6}$/i.test(String(t.buttonTextColor||""))?String(t.buttonTextColor):"#000000",
        iconColor:/^#[0-9a-f]{6}$/i.test(String(t.iconColor||""))?String(t.iconColor):"#ffffff",
        tabBarColor:/^#[0-9a-f]{6}$/i.test(String(t.tabBarColor||""))?String(t.tabBarColor):"#000000",
        tabBarBorderColor:/^#[0-9a-f]{6}$/i.test(String(t.tabBarBorderColor||""))?String(t.tabBarBorderColor):"#333333",
        cardShape:["rounded","square","capsule"].includes(t.cardShape)?t.cardShape:"rounded",
        buttonCornerRadius:Math.max(0,Math.min(48,Number(t.buttonCornerRadius??16))),
        sectionSpacing:Math.max(4,Math.min(40,Number(t.sectionSpacing??18))),
        cardShadowRadius:Math.max(0,Math.min(30,Number(t.cardShadowRadius??0))),
        cardShadowColor:/^#[0-9a-f]{6}$/i.test(String(t.cardShadowColor||""))?String(t.cardShadowColor):"#000000",
        cardPadding:Math.max(4,Math.min(32,Number(t.cardPadding??16))),
        patchAimNote:String(t.patchAimNote || "").slice(0,100),
        patchModNote:String(t.patchModNote || "").slice(0,100),
        patchLocationNote:String(t.patchLocationNote || "").slice(0,100),
        patchNames:Object.fromEntries(Object.entries(t.patchNames && typeof t.patchNames === "object" ? t.patchNames : {}).filter(([id,value]) => /^[0-9a-f-]{36}$/i.test(id) && typeof value === "string" && value.trim()).slice(0,200).map(([id,value]) => [id,value.trim().slice(0,120)])),
        order:Array.isArray(t.order) ? Array.from(new Set(t.order.filter(x => ["status","launch","clean","footer"].includes(x)))).slice(0,4) : ["status","launch","clean","footer"],
        screenLayouts:Object.fromEntries(["loading","license","home","features","settings","info"].map(screen=>{const raw=t.screenLayouts?.[screen]||{};return [screen,{x:Math.max(-300,Math.min(300,Number(raw.x)||0)),y:Math.max(-500,Math.min(500,Number(raw.y)||0)),scale:Math.max(50,Math.min(150,Number(raw.scale)||100)),width:Math.max(0,Math.min(1000,Number(raw.width)||0)),height:Math.max(0,Math.min(1000,Number(raw.height)||0))}]})),componentLayouts:Object.fromEntries(["home.header","home.announcement","home.status","home.launch","home.clean","home.footer","features.aim","features.mod","features.location","features.patchList","features.gameCard","settings.audio","settings.appearanceMode","settings.customize","settings.security","settings.device","info.details","info.developer","info.contact","license.panel","loading.content"].map(key=>{const raw=t.componentLayouts?.[key]||{};return [key,{x:Math.max(-300,Math.min(300,Number(raw.x)||0)),y:Math.max(-500,Math.min(500,Number(raw.y)||0)),scale:Math.max(50,Math.min(150,Number(raw.scale)||100)),width:Math.max(0,Math.min(1000,Number(raw.width)||0))}]}))
      };
      for (const key of ["backgroundURL","homeBackgroundURL","featuresBackgroundURL","settingsBackgroundURL","musicURL"]) {
        if (clean[key] && !clean[key].toLowerCase().startsWith("https://")) return json({error:"url_must_be_https",field:key},400);
      }
      for (const [urlKey,typeKey] of [["backgroundURL","backgroundType"],["homeBackgroundURL","homeBackgroundType"],["featuresBackgroundURL","featuresBackgroundType"],["settingsBackgroundURL","settingsBackgroundType"]]) {
        if (clean[typeKey] === "video" && clean[urlKey] && !/\.mp4(?:$|[?#])/i.test(clean[urlKey])) return json({error:"background_video_must_be_mp4",field:urlKey},400);
      }
      const stamp = now();
      if (action === "draft") {
        await env.DB.prepare("INSERT INTO server_settings(setting_key,setting_value,updated_at) VALUES('theme_draft',?,?) ON CONFLICT(setting_key) DO UPDATE SET setting_value=excluded.setting_value,updated_at=excluded.updated_at").bind(JSON.stringify({config:clean,updatedAt:stamp}),stamp).run();
        return json({ok:true,saved:"draft"});
      }
      const [previous, historyRow] = await Promise.all([
        env.DB.prepare("SELECT setting_value FROM server_settings WHERE setting_key='theme_published'").first(),
        env.DB.prepare("SELECT setting_value FROM server_settings WHERE setting_key='theme_history'").first()
      ]);
      let oldPublished = null, history = [];
      try { oldPublished = previous?.setting_value ? JSON.parse(previous.setting_value) : null; } catch {}
      try { history = historyRow?.setting_value ? JSON.parse(historyRow.setting_value) : []; } catch {}
      if (!Array.isArray(history)) history = [];
      let oldVersion = Number(oldPublished?.version || 0);
      if (oldPublished?.config) history.push({version:oldVersion,config:oldPublished.config,publishedAt:Number(oldPublished.publishedAt || stamp),label:"Phiên bản đã xuất bản"});
      const version = oldVersion + 1;
      history = history.slice(-30);
      await env.DB.batch([
        env.DB.prepare("INSERT INTO server_settings(setting_key,setting_value,updated_at) VALUES('theme_published',?,?) ON CONFLICT(setting_key) DO UPDATE SET setting_value=excluded.setting_value,updated_at=excluded.updated_at").bind(JSON.stringify({version,config:clean,publishedAt:stamp}),stamp),
        env.DB.prepare("INSERT INTO server_settings(setting_key,setting_value,updated_at) VALUES('theme_draft',?,?) ON CONFLICT(setting_key) DO UPDATE SET setting_value=excluded.setting_value,updated_at=excluded.updated_at").bind(JSON.stringify({config:clean,updatedAt:stamp}),stamp),
        env.DB.prepare("INSERT INTO server_settings(setting_key,setting_value,updated_at) VALUES('theme_history',?,?) ON CONFLICT(setting_key) DO UPDATE SET setting_value=excluded.setting_value,updated_at=excluded.updated_at").bind(JSON.stringify(history),stamp)
      ]);
      return json({ok:true,publishedVersion:version});
    }
    if (path === "/admin/api/server-mode" && method === "GET") return json(await getServerMode(env));
    if (path === "/admin/api/server-mode" && method === "POST") {
      const b = await body(req);
      const mode = String(b?.mode || '');
      if (!['normal', 'maintenance', 'locked'].includes(mode)) return json({ error: 'invalid_server_mode' }, 400);
      return json({ ok: true, ...await setServerMode(env, mode, b?.message) });
    }

    if (path === "/admin/api/devices" && method === "GET") return adminGetDevices(req, env);

    if (path === "/admin/api/licenses" && method === "GET") return adminGetLicenses(req, env);
    if (path === "/admin/api/licenses" && method === "POST") return adminCreateLicense(req, env);
    if (path === "/admin/api/licenses/reencrypt" && method === "POST") return adminReencryptAll(env);

    if (path === "/admin/api/official-ipa" && method === "GET") return adminGetOfficialIPA(env);
    if (path === "/admin/api/official-ipa/upload" && method === "POST") return adminUploadOfficialIPA(req, env);
    if (path === "/admin/api/official-ipa/disable" && method === "POST") return adminDisableOfficialIPA(env);
    const officialIPAMode = path.match(/^\/admin\/api\/official-ipa\/([^/]+)\/mode$/);
    if (officialIPAMode && method === "POST") return adminSetOfficialIPAMode(req, env, decodeURIComponent(officialIPAMode[1]));
    const officialIPADelete = path.match(/^\/admin\/api\/official-ipa\/([^/]+)\/delete$/);
    if (officialIPADelete && method === "POST") return adminDeleteOfficialIPA(env, decodeURIComponent(officialIPADelete[1]));

    if (path === "/admin/api/replacement-files" && method === "GET") return adminListReplacementFiles(env);
    if (path === "/admin/api/replacement-files/upload" && method === "POST") return adminUploadReplacementFile(req, env);
    const replacementAssign = path.match(/^\/admin\/api\/replacement-files\/([^/]+)\/assign$/);
    if (replacementAssign && method === "POST") return adminAssignReplacementFileToIPA(req, env, decodeURIComponent(replacementAssign[1]));
    const replacementToggle = path.match(/^\/admin\/api\/replacement-files\/([^/]+)\/toggle$/);
    if (replacementToggle && method === "POST") return adminToggleReplacementFile(req, env, decodeURIComponent(replacementToggle[1]));
    const replacementDelete = path.match(/^\/admin\/api\/replacement-files\/([^/]+)\/delete$/);
    if (replacementDelete && method === "POST") return adminDeleteReplacementFile(env, decodeURIComponent(replacementDelete[1]));

    if (path === "/admin/api/patches" && method === "GET") return adminListPatches(env);
    if (path === "/admin/api/patches/upload" && method === "POST") return adminUploadPatch(req, env);

    const patchCompatibility = path.match(/^\/admin\/api\/patches\/([^/]+)\/compatibility$/);
    if (patchCompatibility && method === "POST") return adminUpdatePatchCompatibility(req, env, decodeURIComponent(patchCompatibility[1]));

    const patchAssign = path.match(/^\/admin\/api\/patches\/([^/]+)\/assign$/);
    if (patchAssign && method === "POST") return adminAssignPatchToIPA(req, env, decodeURIComponent(patchAssign[1]));

    const patchToggle = path.match(/^\/admin\/api\/patches\/([^/]+)\/toggle$/);
    if (patchToggle && method === "POST") return adminTogglePatch(req, env, decodeURIComponent(patchToggle[1]));

    const patchDelete = path.match(/^\/admin\/api\/patches\/([^/]+)\/delete$/);
    if (patchDelete && method === "POST") return adminDeletePatch(env, decodeURIComponent(patchDelete[1]));

    const changeKeyMatch = path.match(/^\/admin\/api\/devices\/([^/]+)\/change-key$/);
    if (changeKeyMatch && method === "POST") {
      const deviceId = decodeURIComponent(changeKeyMatch[1]);
      const b = await body(req);
      const licenseKey = String(b?.licenseKey || "").trim();
      if (!validLicenseKey(licenseKey)) return json({ error: "invalid_license_key" }, 400);
      const device = await env.DB.prepare("SELECT id,license_id FROM devices WHERE id=?").bind(deviceId).first();
      if (!device) return json({ error: "device_not_found" }, 404);
      const target = await env.DB.prepare("SELECT id,status,expires_at,max_devices FROM licenses WHERE key_hash=?").bind(await sha256(licenseKey)).first();
      if (!target || target.status !== "active") return json({ error: "target_license_invalid" }, 403);
      if (target.expires_at && Number(target.expires_at) < now()) return json({ error: "target_license_expired" }, 403);
      if (target.id === device.license_id) return json({ ok: true, unchanged: true });
      const count = await env.DB.prepare("SELECT COUNT(*) AS n FROM devices WHERE license_id=? AND status='active'").bind(target.id).first();
      if (Number(count?.n || 0) >= Number(target.max_devices || 1)) return json({ error: "target_device_limit_reached" }, 409);
      await env.DB.prepare("UPDATE devices SET license_id=?,status='active',last_seen=? WHERE id=?").bind(target.id, now(), deviceId).run();
      return json({ ok: true, deviceId, licenseId: target.id });
    }

    const deviceMatch = path.match(/^\/admin\/api\/devices\/([^/]+)\/(block|unblock|delete)$/);
    if (deviceMatch && method === "POST") {
      const deviceId = decodeURIComponent(deviceMatch[1]);
      const action = deviceMatch[2];
      if (action === "delete") {
        await env.DB.prepare("DELETE FROM devices WHERE id=?").bind(deviceId).run();
      } else {
        await env.DB.prepare("UPDATE devices SET status=? WHERE id=?")
          .bind(action === "block" ? "blocked" : "active", deviceId).run();
      }
      return json({ ok: true });
    }

    const logoutAllMatch = path.match(/^\/admin\/api\/licenses\/([^/]+)\/logout-all$/);
    if (logoutAllMatch && method === "POST") {
      const id = decodeURIComponent(logoutAllMatch[1]);
      const license = await env.DB.prepare("SELECT id FROM licenses WHERE id=?").bind(id).first();
      if (!license) return json({ error: "license_not_found" }, 404);
      const count = await env.DB.prepare("SELECT COUNT(*) AS n FROM devices WHERE license_id=?").bind(id).first();
      const removed = Number(count?.n || 0);
      if (removed > 0) {
        await env.DB.batch([
          env.DB.prepare("DELETE FROM license_challenges WHERE device_id IN (SELECT id FROM devices WHERE license_id=?)").bind(id),
          env.DB.prepare("DELETE FROM devices WHERE license_id=?").bind(id)
        ]);
      }
      console.log("admin-license-logout-all", JSON.stringify({ licenseId: id, removed }));
      return json({ ok: true, removed });
    }

    const renameMatch = path.match(/^\/admin\/api\/licenses\/([^/]+)\/rename$/);
    if (renameMatch && method === "POST") {
      const id = decodeURIComponent(renameMatch[1]);
      const b = await body(req);
      const label = String(b?.label || "").trim().slice(0, 100);
      if (!label) return json({ error: "label_required" }, 400);
      await env.DB.prepare("UPDATE licenses SET label=? WHERE id=?").bind(label, id).run();
      return json({ ok: true });
    }

    const extendMatch = path.match(/^\/admin\/api\/licenses\/([^/]+)\/extend$/);
    if (extendMatch && method === "POST") {
      const id = decodeURIComponent(extendMatch[1]);
      const b = await body(req);
      const days = Number(b?.days);
      if (!Number.isInteger(days) || days < 1 || days > 3650) return json({ error: "invalid_days" }, 400);
      const license = await env.DB.prepare("SELECT expires_at FROM licenses WHERE id=?").bind(id).first();
      if (!license) return json({ error: "license_not_found" }, 404);
      if (license.expires_at === null || license.expires_at === undefined) {
        return json({ ok: true, expiresAt: null, unlimited: true });
      }
      const base = Math.max(now(), Number(license.expires_at));
      const expiresAt = base + days * 86400;
      await env.DB.prepare("UPDATE licenses SET expires_at=? WHERE id=?").bind(expiresAt, id).run();
      return json({ ok: true, expiresAt, unlimited: false });
    }

    const licenseMatch = path.match(/^\/admin\/api\/licenses\/([^/]+)\/(revoke|activate)$/);
    if (licenseMatch && method === "POST") {
      const id = decodeURIComponent(licenseMatch[1]);
      const action = licenseMatch[2];
      await env.DB.prepare("UPDATE licenses SET status=? WHERE id=?")
        .bind(action === "revoke" ? "blocked" : "active", id).run();
      return json({ ok: true });
    }

    return json({ error: "not_found" }, 404);
  }

  return json({ error: "not_found" }, 404);
}

export default {
  async fetch(req, env) {
    try {
      const response = await handle(req, env);
      await recordAdminAudit(env, req, response);
      return withCors(response, req, env);
    } catch (e) {
      console.error("license-worker-error", e);
      return withCors(json({ ok: false, error: "internal_error" }, 500), req, env);
    }
  },
  async scheduled(controller, env, ctx) {
    const cleanup = (async () => {
      await schemasReady(env);
      const timestamp = now();
      const results = await env.DB.batch([
        env.DB.prepare("DELETE FROM license_challenges WHERE expires_at < ? OR (consumed_at IS NOT NULL AND consumed_at < ?)").bind(timestamp, timestamp - 7 * 86400),
        env.DB.prepare("DELETE FROM download_tickets WHERE expires_at < ? OR (consumed_at IS NOT NULL AND consumed_at < ?)").bind(timestamp, timestamp - 86400),
        env.DB.prepare("DELETE FROM admin_auth_attempts WHERE created_at < ?").bind(timestamp - 86400),
        env.DB.prepare("DELETE FROM admin_audit_log WHERE created_at < ?").bind(timestamp - 180 * 86400)
      ]);
      console.log("scheduled-cleanup-complete", JSON.stringify({ tables: 4, statements: results.length }));
    })().catch(error => console.error("scheduled-cleanup-failed", String(error)));
    ctx.waitUntil(cleanup);
  }
};