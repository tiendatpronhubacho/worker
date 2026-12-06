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
const SCHEMA_VERSION = 10;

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
  const allowed = env.ALLOWED_ORIGIN || requestOrigin;
  const h = new Headers();
  if (origin && (allowed === "*" || origin === allowed)) {
    h.set("Access-Control-Allow-Origin", allowed === "*" ? "*" : origin);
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

async function body(req) {
  try { return await req.json(); } catch { return null; }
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
      action         TEXT NOT NULL CHECK(action IN ('register','verify','patch_download','patch_apply')),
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

  if (hasActionCheck && (!supportsPatchDownload || !supportsPatchApply)) {
    console.warn("challenge-schema-migration-start", JSON.stringify({
      oldSchemaHasPatchDownload: supportsPatchDownload,
      oldSchemaHasPatchApply: supportsPatchApply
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
          action         TEXT NOT NULL CHECK(action IN ('register','verify','patch_download','patch_apply')),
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

  // Store only a one-way digest of the Cloudflare source IP for challenge throttling.
  await env.DB.prepare(`
    CREATE TABLE IF NOT EXISTS challenge_ip_attempts (
      ip_hash TEXT NOT NULL,
      created_at INTEGER NOT NULL
    )
  `).run();
  await env.DB.prepare(
    "CREATE INDEX IF NOT EXISTS idx_challenge_ip_attempts_recent ON challenge_ip_attempts(ip_hash, created_at)"
  ).run();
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
      active INTEGER NOT NULL DEFAULT 1,
      created_at INTEGER NOT NULL
    )
  `).run();
  await env.DB.prepare("CREATE INDEX IF NOT EXISTS idx_replacement_files_active ON replacement_files(active, bundle_id, created_at)").run();
}

async function ensureAllSchemas(env) {

  try {
    await ensureLicensesSchema(env);
    await ensureLicenseMetadata(env);
    await ensureDevicesSchema(env);
    await ensureChallengesSchema(env);
    await ensureServerSettings(env);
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

async function issueChallenge(req, env) {
  const b = await body(req);
  if (!b || !validDeviceId(b.deviceId) ||
      !["register", "verify", "patch_download", "patch_apply"].includes(b.action)) {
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

  // Additional per-IP limit: 60 challenges per rolling 60 seconds.
  // Cloudflare supplies CF-Connecting-IP; persist only its SHA-256 digest.
  const sourceIP = req.headers.get("CF-Connecting-IP") || "unknown";
  const ipHash = await sha256("license-challenge-ip:" + sourceIP);
  const recentByIP = await env.DB.prepare(
    "SELECT COUNT(*) AS n FROM challenge_ip_attempts WHERE ip_hash=? AND created_at>?"
  ).bind(ipHash, t - 60).first();
  if (Number(recentByIP?.n || 0) >= 60) {
    return json({ ok: false, error: "rate_limited_ip" }, 429);
  }
  await env.DB.prepare(
    "INSERT INTO challenge_ip_attempts(ip_hash,created_at) VALUES(?,?)"
  ).bind(ipHash, t).run();

  // Opportunistically prune old hashed-IP records during a wider window each minute.
  // Cleanup is best-effort; old rows do not affect the rolling 60-second limit.
  if (t % 60 < 10) {
    await env.DB.prepare("DELETE FROM challenge_ip_attempts WHERE created_at<?")
      .bind(t - 3600).run();
  }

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
  if (patchAction && (typeof b.patchId !== "string" || !b.patchId.trim() || b.patchId.length > 128)) {
    return "patch_id_required";
  }
  const patchBinding = patchAction ? `\n${b.patchId}` : "";
  const message = `${b.challenge}\n${action}\n${b.deviceId}\n${b.licenseKey}\n${b.buildHash}${patchBinding}`;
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
    const count = await env.DB.prepare(
      "SELECT COUNT(*) AS n FROM devices WHERE license_id=? AND status='active'"
    ).bind(license.id).first();
    if ((count?.n || 0) >= license.max_devices) return json({ ok: false, error: "device_limit_reached" }, 403);
    await env.DB.prepare(
      "INSERT INTO devices(id,license_id,status,app_version,first_seen,last_seen,public_key) VALUES(?,?,'active',?,?,?,?)"
    ).bind(b.deviceId, license.id, String(b.appVersion || "").slice(0, 40), t, t, b.publicKey).run();
  } else {
    await env.DB.prepare(
      "UPDATE devices SET last_seen=?,app_version=?,public_key=COALESCE(public_key,?) WHERE id=? AND license_id=?"
    ).bind(t, String(b.appVersion || "").slice(0, 40), b.publicKey, b.deviceId, license.id).run();
  }

  return json({ ok: true, status: "active", expiresAt: license.expires_at, label: license.label, deviceId: b.deviceId });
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
  return json({ ok: true, status: "active", expiresAt: row.expires_at, label: row.label });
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

async function signPatchManifest(env, payload) {
  if (typeof env.PATCH_MANIFEST_PRIVATE_KEY !== "string" || !env.PATCH_MANIFEST_PRIVATE_KEY) {
    throw new Error("patch_manifest_signing_key_missing");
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
  return json({
    ok: true,
    signedPayload: b64url(signedPayload),
    signature: b64url(signature)
  });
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
    "SELECT id,name,version,channel,target,category,size_bytes,sha256,notes,created_at FROM patches WHERE active=1 AND target=? AND channel=? AND (EXISTS (SELECT 1 FROM patch_ipa_targets t WHERE t.patch_id=patches.id AND t.official_ipa_id=?) OR (NOT EXISTS (SELECT 1 FROM patch_ipa_targets t WHERE t.patch_id=patches.id) AND official_ipa_id IS NULL)) ORDER BY created_at DESC LIMIT 50"
  ).bind(target, channel, official.id).all();

  try {
    return await signPatchManifest(env, { ok: true, patches: results });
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

  const challengeError = await consumeAndVerifyChallenge(env, b, "patch_download", row.public_key);
  if (challengeError) return json({ ok: false, error: challengeError }, 403);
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

  const buffer = await gh.arrayBuffer();
  const bytes = new Uint8Array(buffer);

  if (bytes.byteLength !== patch.size_bytes) {
    console.error("patch-size-mismatch", JSON.stringify({
      patchId: patch.id, expected: patch.size_bytes, actual: bytes.byteLength
    }));
    await rollbackDownloadTicket(env, peek.id);
    return json({
      ok: false, error: "patch_integrity_size_mismatch",
      expected: patch.size_bytes, actual: bytes.byteLength
    }, 502);
  }

  const actualHash = await sha256(bytes);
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
  return json({ patches: results });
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

  if (!name || !version) return json({ error: "name_and_version_required" }, 400);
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
        "UPDATE patches SET name=?,version=?,channel=?,target=?,category=?,release_tag=?,asset_id=?,asset_name=?,size_bytes=?,sha256=?,notes=?,official_ipa_id=?,active=1,created_at=? WHERE id=?"
      ).bind(
        name, version, channel, target, category, tag, asset.id, asset.name,
        bytes.byteLength, digest, notes, officialIPAId, now(), id
      ).run();
    } else {
      await env.DB.prepare(
        "INSERT INTO patches(id,name,version,channel,target,category,release_tag,asset_id,asset_name,size_bytes,sha256,notes,official_ipa_id,active,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,1,?)"
      ).bind(
        id, name, version, channel, target, category, tag, asset.id, asset.name,
        bytes.byteLength, digest, notes, officialIPAId, now()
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
    tag
  });
}


async function adminListReplacementFiles(env) {
  const { results } = await env.DB.prepare(
    "SELECT id,name,bundle_id,relative_path,asset_name,size_bytes,sha256,active,created_at FROM replacement_files ORDER BY created_at DESC LIMIT 300"
  ).all();
  return json({ ok: true, files: results || [] });
}

async function adminUploadReplacementFile(req, env) {
  const url = new URL(req.url);
  const name = String(url.searchParams.get("name") || "").trim().slice(0, 120);
  const bundleId = String(url.searchParams.get("bundleId") || "").trim().slice(0, 180);
  const relativePath = String(url.searchParams.get("relativePath") || "").trim().replace(/\\/g, "/");
  const filenameRaw = String(url.searchParams.get("filename") || "").trim();
  const filename = filenameRaw.replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 180);
  if (!name) return json({ error: "name_required" }, 400);
  if (!/^[A-Za-z0-9-]+(?:\\.[A-Za-z0-9-]+)+$/.test(bundleId)) return json({ error: "invalid_bundle_id" }, 400);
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
      "INSERT INTO replacement_files(id,name,bundle_id,relative_path,release_tag,asset_id,asset_name,size_bytes,sha256,active,created_at) VALUES(?,?,?,?,?,?,?,?,?,1,?)"
    ).bind(id, name, bundleId, relativePath, tag, asset.id, asset.name, bytes.byteLength, digest, now()).run();
  } catch (e) {
    await ghDeleteAsset(env, asset.id).catch(() => {});
    await ghDeleteRelease(env, release.id).catch(() => {});
    console.error("replacement-file-db-insert-failed", String(e));
    return json({ error: "db_insert_failed", detail: String(e) }, 500);
  }
  return json({ ok: true, id, name, bundleId, relativePath, filename: asset.name, size: bytes.byteLength, sha256: digest });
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
button{background:rgba(255,255,255,.03);color:#fff;border:1px solid rgba(255,255,255,.12);backdrop-filter:none;-webkit-backdrop-filter:none;box-shadow:none;cursor:pointer}
button:disabled{opacity:.5;cursor:not-allowed}
.secondary{background:rgba(255,255,255,.02);color:#fff}
.danger{background:rgba(159,18,57,.08)}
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
.theme-grid{display:grid;grid-template-columns:1fr 1fr;gap:12px}.theme-grid section{margin:0 0 12px}.theme-grid label{display:block;margin:10px 0}.theme-grid label input{display:block;width:100%}.phone-frame{width:280px;max-width:100%;margin:10px auto;padding:8px;border-radius:32px;background:#111827}.phone-screen{height:520px;border-radius:25px;padding:25px 15px;color:white;background:linear-gradient(#18202c,#050505);overflow:hidden}.theme-preview-wrap{grid-column:1/-1}@media(max-width:700px){.theme-grid{grid-template-columns:1fr}.theme-preview-wrap{grid-column:auto}}
</style>
</head>
<body>
<main>
<header><div><h1>IPA License + Patch Control Center</h1><div class="muted">License · Thiết bị · Patch Store (GitHub Releases)</div></div></header>

<section>
  <div class="row">
    <input id="token" type="password" autocomplete="current-password" placeholder="ADMIN_TOKEN" style="flex:1;min-width:220px">
    <button onclick="window.login()">Đăng nhập</button>
    <button class="secondary" onclick="logout()">Đăng xuất</button>
    <span id="auth" class="small"></span>
  </div>
</section>

<nav class="tab-nav" aria-label="Admin sections">
  <button class="tab-btn active" id="tabBtn-system" onclick="showTab('system')">⚙️ Hệ thống</button>
  <button class="tab-btn" id="tabBtn-keys" onclick="showTab('keys')">🔑 License Key</button>
  <button class="tab-btn" id="tabBtn-patch" onclick="showTab('patch')">📦 Upload Patch</button>
  <button class="tab-btn" id="tabBtn-ipa" onclick="showTab('ipa')">🛡️ IPA chính thức</button>
<button class="tab-btn" id="tabBtn-theme" onclick="showTab('theme')">🎨 Quản lý giao diện</button>
</nav>

<div id="tab-system" class="tab-panel active">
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
<div class="stats">
  <div class="stat"><span class="muted">Tổng License</span><strong id="statTotal">—</strong></div>
  <div class="stat"><span class="muted">Đang hoạt động</span><strong id="statActive">—</strong></div>
  <div class="stat"><span class="muted">Đã khóa</span><strong id="statBlocked">—</strong></div>
  <div class="stat"><span class="muted">Đã hết hạn</span><strong id="statExpired">—</strong></div>
  <div class="stat"><span class="muted">Thiết bị liên kết</span><strong id="statDevices">—</strong></div>
</div>

<section>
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

<section>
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

<section>
  <div class="row spread"><h2>Thiết bị đã liên kết</h2><span class="small">Khóa, mở khóa hoặc gỡ liên kết từng thiết bị</span></div>
  <div class="toolbar"><input id="deviceSearch" placeholder="Tìm Device ID, tên License..." oninput="renderDevices()"></div>
  <div id="devices" class="muted">Đăng nhập để tải dữ liệu.</div>
</section>
</div>

<div id="tab-patch" class="tab-panel">
<section>
  <div class="row spread"><h2>Patch Manager (GitHub Releases)</h2>
    <button class="secondary" onclick="loadPatches()">Làm mới</button></div>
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
    <input id="pFile" type="file" accept=".3105,.3106">
    <button onclick="uploadPatch()">Upload lên GitHub</button>
  </div>
  <div class="small">Chọn IPA đã duyệt mà Patch này được phép hoạt động. Giới hạn file: 95 MB (giới hạn body của Cloudflare Workers).</div>
  <h3>Chọn Patch đã upload để gán sang IPA khác</h3>
  <div class="row"><select id="pReuseIPA" style="flex:2;min-width:220px"><option value="">Chọn IPA đích</option></select><button onclick="setAllReusePatches(true)" class="secondary">Chọn tất cả</button><button onclick="setAllReusePatches(false)" class="secondary">Bỏ chọn</button><button onclick="assignExistingPatch()">Gán Patch đã chọn</button></div>
  <div class="small">Đánh dấu từng Patch muốn dùng trên IPA đích. Có thể chọn nhiều Patch; file GitHub được dùng lại, không upload lại.</div>
  <div id="pReusePatchList" class="item-list"><div class="small">Đang tải danh sách Patch...</div></div>
  <div id="pUploadStatus" class="small"></div>
  <h3>Danh sách Patch</h3>
  <div id="patchList" class="muted">Đăng nhập để tải dữ liệu.</div>
</section>


<section>
  <div class="row spread"><h2>Thay thế File trong App (độc lập Patch)</h2><button class="secondary" onclick="loadReplacementFiles()">Làm mới</button></div>
  <p class="small">Upload file thay thế riêng, không dùng định dạng .3105/.3106. App sẽ ghép Bundle ID với đường dẫn tương đối bên trong thư mục .app; không nhập UUID thư mục cài đặt vì UUID có thể đổi sau khi cài lại game.</p>
  <div class="row">
    <input id="rName" placeholder="Tên hiển thị (vd: Free Fire Assets)" style="flex:2;min-width:180px">
    <input id="rBundleId" placeholder="Bundle ID (vd: com.example.game)" style="flex:2;min-width:220px">
  </div>
  <div class="row">
    <input id="rPath" placeholder="Đường dẫn trong .app (vd: Data/globalgamemanagers.assets)" style="flex:2;min-width:260px">
    <input id="rFile" type="file">
    <button onclick="uploadReplacementFile()">Upload File thay thế</button>
  </div>
  <div class="small">Giới hạn 95 MB. Đường dẫn phải nằm bên trong app bundle, không chấp nhận đường dẫn tuyệt đối hoặc thành phần ../.</div>
  <div id="rUploadStatus" class="small"></div>
  <h3>Danh sách File thay thế</h3>
  <div id="replacementFileList" class="muted">Đăng nhập để tải dữ liệu.</div>
</section>

</div>

<div id="tab-theme" class="tab-panel"><section><h2>Trình thiết kế giao diện App</h2><p class="small">Các thông số nền, màu chủ đạo, độ tối và độ trong suốt thẻ áp dụng đồng thời cho Trang chủ và màn hình Patch. Xem trước cả hai màn hình trước khi xuất bản.</p><div class="row"><button onclick="setThemeEditorMode('design')">Kéo thả</button><button class="secondary" onclick="setThemeEditorMode('style')">Tùy chỉnh</button></div></section><div class="theme-grid"><section id="themeDesignPanel"><h3>Thành phần – kéo để sắp xếp</h3><div id="themeComponents"></div></section><section id="themeStylePanel"><h3>Vị trí & kích thước theo màn hình</h3><p class="small">Giá trị X/Y tính bằng điểm iPhone; Scale là tỷ lệ; Width là chiều rộng tối đa (0 = tự động). Thay đổi được áp dụng khi App đồng bộ cấu hình.</p><div id="screenLayoutControls" class="theme-grid"></div><h3>Thông số</h3><label>Tiêu đề<input id="themeTitle" oninput="previewTheme()"></label><label>Mô tả<input id="themeSubtitle" oninput="previewTheme()"></label><h3>Hình nền từng trang</h3><p class="small">Mỗi trang có URL riêng hoặc tải file trực tiếp. Hỗ trợ JPG, PNG, WebP và MP4 (H.264), tối đa 90 MB mỗi file.</p><div class="theme-background-editor"><h3>Trang chủ</h3><label>Loại nền<select id="homeBackgroundType" onchange="previewTheme()"><option value="image">Ảnh tĩnh</option><option value="video">Video nền</option></select></label><label>URL ảnh/video HTTPS<input id="homeBackgroundURL" type="url" placeholder="Dán URL HTTPS hoặc tải file bên dưới" oninput="previewTheme()"></label><label>Chọn file ảnh/video<input id="homeBackgroundFile" type="file" accept="image/jpeg,image/png,image/webp,video/mp4"></label><button type="button" class="secondary" onclick="uploadThemeBackground('home')">Tải file lên</button><span id="homeUploadStatus" class="small"></span></div><div class="theme-background-editor"><h3>Trang chức năng</h3><label>Loại nền<select id="featuresBackgroundType" onchange="previewTheme()"><option value="image">Ảnh tĩnh</option><option value="video">Video nền</option></select></label><label>URL ảnh/video HTTPS<input id="featuresBackgroundURL" type="url" placeholder="Dán URL HTTPS hoặc tải file bên dưới" oninput="previewTheme()"></label><label>Chọn file ảnh/video<input id="featuresBackgroundFile" type="file" accept="image/jpeg,image/png,image/webp,video/mp4"></label><button type="button" class="secondary" onclick="uploadThemeBackground('features')">Tải file lên</button><span id="featuresUploadStatus" class="small"></span></div><div class="theme-background-editor"><h3>Trang cài đặt</h3><label>Loại nền<select id="settingsBackgroundType" onchange="previewTheme()"><option value="image">Ảnh tĩnh</option><option value="video">Video nền</option></select></label><label>URL ảnh/video HTTPS<input id="settingsBackgroundURL" type="url" placeholder="Dán URL HTTPS hoặc tải file bên dưới" oninput="previewTheme()"></label><label>Chọn file ảnh/video<input id="settingsBackgroundFile" type="file" accept="image/jpeg,image/png,image/webp,video/mp4"></label><button type="button" class="secondary" onclick="uploadThemeBackground('settings')">Tải file lên</button><span id="settingsUploadStatus" class="small"></span></div><p class="small">Video tự chạy, tắt tiếng và lặp lại. iPhone có thể không tự phát khi chế độ tiết kiệm pin đang bật.</p><h3>Thông báo từ xa trong ứng dụng</h3><label><input id="themeAnnouncementEnabled" type="checkbox"> Hiện thông báo</label><label>Nội dung thông báo<input id="themeAnnouncement" maxlength="240" placeholder="Thông báo sẽ cập nhật tới app mà không cần build IPA"></label><p class="small">Chỉ thay đổi nội dung/hiển thị thông báo; xuất bản để áp dụng ngay khi app đồng bộ.</p><h3>Nhạc nền ứng dụng</h3><label><input id="themeMusicEnabled" type="checkbox" checked> Bật nhạc nền</label><label>Âm lượng nhạc <span id="themeMusicVolumeValue">50%</span><input id="themeMusicVolume" type="range" min="0" max="100" step="1" value="50" oninput="document.getElementById('themeMusicVolumeValue').textContent=this.value+'%'"></label><label>URL nhạc MP3 HTTPS<input id="themeMusicURL" type="url" placeholder="Dán link MP3 HTTPS"></label><label>Tải file nhạc MP3<input id="musicBackgroundFile" type="file" accept="audio/mpeg,.mp3"></label><button type="button" class="secondary" onclick="uploadThemeBackground('music')">Tải nhạc lên</button><span id="musicUploadStatus" class="small"></span><p class="small">Nhạc nền phát lặp lại. Hỗ trợ MP3, tối đa 90 MB. Xuất bản để áp dụng cho app.</p><label>Màu chủ đạo<input id="themeAccent" type="color" oninput="previewTheme()"></label><label>Độ tối nền<input id="themeOverlay" type="range" min="0" max="0.9" step="0.05" oninput="previewTheme()"></label><label>Độ trong suốt thẻ<input id="themeCardOpacity" type="range" min="0.05" max="0.5" step="0.05" oninput="previewTheme()"></label><h3>Màu công tắc Chams · ĐỊNH VỊ</h3><label>Màu nền khi tắt<input id="themeChamsOffTrackColor" type="color" oninput="previewTheme()"></label><p class="small">Chỉ đổi màu nền công tắc Chams khi đang tắt; không ảnh hưởng trạng thái bật hoặc công tắc khác.</p><label>Tab Trang chủ<input id="themeTabHome" oninput="previewTheme()"></label><label>Tab Tính năng<input id="themeTabFeatures" oninput="previewTheme()"></label><label>Tab Cài đặt<input id="themeTabSettings" oninput="previewTheme()"></label><label>Tên tiêu đề màn hình Patch<input id="themePatchTitle" oninput="previewTheme()"></label><h3>Ghi chú hướng dẫn dưới danh mục Patch</h3><label>Dòng nhỏ dưới AIM<textarea id="themePatchAimNote" rows="2" maxlength="100" oninput="previewTheme()" placeholder="Ví dụ: Hướng dẫn cài đặt và sử dụng AIM"></textarea></label><label>Dòng nhỏ dưới MOD<textarea id="themePatchModNote" rows="2" maxlength="100" oninput="previewTheme()" placeholder="Ví dụ: Ghi chú các bản MOD và cách bật"></textarea></label><label>Dòng nhỏ dưới ĐỊNH VỊ<textarea id="themePatchLocationNote" rows="2" maxlength="100" oninput="previewTheme()" placeholder="Ví dụ: Hướng dẫn sử dụng tính năng định vị"></textarea></label><h3>Đổi tên Patch hiển thị</h3><p class="small">Tên mới chỉ áp dụng trong App, không đổi file gốc.</p><div id="themePatchNames" class="small">Đang tải...</div></section><section class="theme-preview-wrap"><h3>Xem trước iPhone</h3><div class="phone-frame"><div id="themePreview" class="phone-screen" style="position:relative"><video id="themePreviewVideo" class="hidden" muted autoplay loop playsinline style="position:absolute;inset:0;width:100%;height:100%;object-fit:cover;z-index:0;pointer-events:none"></video><div style="position:relative;z-index:1"><h2 id="previewTitle">TIENDAT</h2><p id="previewSubtitle">PATCH CONTROL CENTER</p><div id="previewCards" style="padding:10px;border-radius:12px;background:rgba(255,255,255,.1)">DEVICE STATUS<br><br>LAUNCH GAME<br><br>Clean Cache &amp; Temp</div><div id="previewPatch" style="margin-top:12px;padding:10px;border:1px solid #fff;border-radius:12px;background:rgba(255,255,255,.1);text-align:left"><b>PATCH · AIM</b><div style="margin-top:8px;padding:10px;border-radius:9px;background:rgba(255,255,255,.1)">AIM CONFIG <span style="float:right">●</span></div><div style="margin-top:6px;padding:10px;border-radius:9px;background:rgba(255,255,255,.1)">MOD PATCH <span style="float:right">●</span></div><div style="margin-top:6px;padding:10px;border-radius:9px;background:rgba(255,255,255,.1)">CHAMS · ĐỊNH VỊ <span data-chams-preview style="float:right;display:inline-block;width:28px;height:14px;border-radius:10px;background:#fff"></span></div></div><footer id="previewTabs">Trang chủ　 Tính năng　 Cài đặt</footer></div></div></div></section></div><section><button class="secondary" onclick="loadTheme()">Tải lại</button><button class="secondary" onclick="saveTheme(false)">Lưu bản nháp</button><button onclick="saveTheme(true)">Xuất bản</button><span id="themeStatus" class="small"></span><h3>Lịch sử cấu hình · tối đa 30 phiên bản</h3><p class="small">Rollback sẽ tạo phiên bản mới từ cấu hình cũ, không xóa lịch sử.</p><button class="secondary" onclick="loadThemeHistory()">Làm mới lịch sử</button><div id="themeHistory" class="small">Chưa tải lịch sử.</div></section></div>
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
  const allowed=['system','keys','patch','ipa','theme'];
  if(!allowed.includes(name))name='system';
  for(const tab of allowed){
    document.getElementById('tab-'+tab).classList.toggle('active',tab===name);
    document.getElementById('tabBtn-'+tab).classList.toggle('active',tab===name);
  }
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
    await loadReplacementFiles();
    await loadOfficialIPA();
    await loadTheme();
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
        '<p class="small">SHA-256: <code>'+esc(p.sha256)+'</code></p>'+
        '<p class="small">Release tag: <code>'+esc(p.release_tag)+'</code></p>'+
        (p.notes?'<p class="small">Ghi chú: '+esc(p.notes)+'</p>':'')+
        '<div class="actions">'+
        '<button data-action="toggle" class="'+(p.active?'danger':'')+'">'+(p.active?'Tắt':'Bật')+'</button>'+
        '<button class="secondary" data-action="copysha">Sao chép SHA-256</button>'+
        '<button class="danger" data-action="delete">Xóa</button></div>';
      div.querySelector('[data-action="toggle"]').onclick=async()=>{
        try{await api('/admin/api/patches/'+encodeURIComponent(p.id)+'/toggle','POST',{active:!p.active});await loadPatches();}
        catch(e){alert(e.message);}
      };
      div.querySelector('[data-action="copysha"]').onclick=()=>copyText(p.sha256);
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
    if(/^Payload\/[^/]+\.app\/Info\.plist$/.test(name)){found={name,method,compressedSize,uncompressedSize,localOffset};break;}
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
      meta.textContent=f.bundle_id+' · '+f.relative_path+' · '+bytes(f.size_bytes)+' · '+new Date(Number(f.created_at)*1000).toLocaleString();
      const state=document.createElement('span');state.className='pill '+(f.active?'active':'blocked');state.textContent=f.active?'ĐANG BẬT':'ĐÃ TẮT';
      info.append(title,meta,state);head.append(info);
      const actions=document.createElement('div');actions.className='actions';
      const toggle=document.createElement('button');toggle.className='secondary';toggle.textContent=f.active?'Tắt':'Bật';
      toggle.onclick=async()=>{try{await api('/admin/api/replacement-files/'+encodeURIComponent(f.id)+'/toggle','POST',{active:!f.active});await loadReplacementFiles();}catch(e){alert('Không đổi được trạng thái: '+e.message);}};
      const del=document.createElement('button');del.className='danger';del.textContent='Xóa';
      del.onclick=async()=>{if(!confirm('Xóa File thay thế "'+f.name+'" khỏi danh sách và GitHub?'))return;try{await api('/admin/api/replacement-files/'+encodeURIComponent(f.id)+'/delete','POST',{});await loadReplacementFiles();}catch(e){alert('Không xóa được: '+e.message);}};
      actions.append(toggle,del);head.append(actions);div.append(head);el.append(div);
    }
  }catch(e){el.textContent='Lỗi tải danh sách: '+e.message;}
}

async function uploadReplacementFile(){
  const file=document.getElementById('rFile').files[0];
  const name=document.getElementById('rName').value.trim();
  const bundleId=document.getElementById('rBundleId').value.trim();
  const relativePath=document.getElementById('rPath').value.trim();
  const status=document.getElementById('rUploadStatus');
  if(!file){alert('Chọn file cần thay thế.');return;}
  if(!name||!bundleId||!relativePath){alert('Nhập tên, Bundle ID và đường dẫn trong app.');return;}
  if(file.size>95*1024*1024){alert('File vượt 95 MB — không thể upload qua Workers.');return;}
  const qs=new URLSearchParams({name,bundleId,relativePath,filename:file.name});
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
  if(!officialIPAId){alert('Hãy duyệt IPA trước và chọn IPA áp dụng cho Patch.');return;}
  if(!f){alert('Chọn file .3105 hoặc .3106');return;}
  if(!/\.(3105|3106)$/i.test(f.name)){alert('File phải có đuôi .3105 hoặc .3106');return;}
  if(!name||!version){alert('Nhập tên và phiên bản');return;}
  if(f.size>95*1024*1024){alert('File vượt 95 MB — không thể upload qua Workers.');return;}
  const qs=new URLSearchParams({name,version,channel,target,category,notes,filename:f.name,officialIPAId});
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
async function uploadThemeBackground(page){const input=document.getElementById(page+'BackgroundFile');const file=input.files&&input.files[0];const status=document.getElementById(page+'UploadStatus');if(!file){status.textContent='Hãy chọn file trước.';return;}const ext=(file.name.split('.').pop()||'').toLowerCase();const types={jpg:'image/jpeg',jpeg:'image/jpeg',png:'image/png',webp:'image/webp',mp4:'video/mp4',mp3:'audio/mpeg'};const type=types[ext];if(!type){status.textContent='Chỉ hỗ trợ JPG, PNG, WebP, MP4, MP3.';return;}if(file.size>90*1024*1024){status.textContent='File vượt quá 90 MB.';return;}status.textContent='Đang tải '+file.name+'...';try{const result=await api('/admin/api/theme/upload?filename='+encodeURIComponent(file.name),'POST',undefined,file);if(page==='music'){document.getElementById('themeMusicURL').value=result.url;status.textContent='Đã tải nhạc lên · '+bytes(result.size);}else{document.getElementById(page+'BackgroundURL').value=result.url;document.getElementById(page+'BackgroundType').value=type==='video/mp4'?'video':'image';status.textContent='Tải lên thành công · '+bytes(result.size);previewTheme();}}catch(e){status.textContent='Lỗi tải lên: '+e.message;}}window.uploadThemeBackground=uploadThemeBackground;const screenLayoutNames={loading:'Màn hình Load',license:'Màn hình Key / Kích hoạt License',home:'Trang chủ',features:'Tính năng / Patch',settings:'Cài đặt',info:'Thông tin'};const screenLayoutFields=['x','y','scale','width'];function renderScreenLayoutControls(saved){const root=document.getElementById('screenLayoutControls');if(!root)return;root.replaceChildren();Object.entries(screenLayoutNames).forEach(([key,title])=>{const box=document.createElement('section');box.style.cssText='border:1px solid #334155;border-radius:10px;padding:10px;margin:6px 0';const h=document.createElement('b');h.textContent=title;box.append(h);const row=document.createElement('div');row.className='theme-grid';screenLayoutFields.forEach(field=>{const label=document.createElement('label');label.textContent=({x:'X',y:'Y',scale:'Tỷ lệ %',width:'Rộng tối đa'})[field];const input=document.createElement('input');input.type='number';input.step=field==='scale'?1:1;input.dataset.screen=key;input.dataset.layoutField=field;input.value=(saved&&saved[key]&&saved[key][field]!==undefined)?saved[key][field]:(field==='scale'?100:0);input.oninput=previewTheme;label.append(input);row.append(label);});box.append(row);root.append(box);});}function readScreenLayouts(){const result={};document.querySelectorAll('[data-screen][data-layout-field]').forEach(input=>{const key=input.dataset.screen,field=input.dataset.layoutField;(result[key]||(result[key]={}))[field]=Number(input.value)||0;});return result;}
function readThemeConfig(){const patchNames={};document.querySelectorAll('[data-theme-patch-id]').forEach(el=>{const value=el.value.trim();if(value)patchNames[el.dataset.themePatchId]=value;});return {announcementEnabled:document.getElementById('themeAnnouncementEnabled').checked,announcement:document.getElementById('themeAnnouncement').value.trim(),musicEnabled:document.getElementById('themeMusicEnabled').checked,musicVolume:Number(document.getElementById('themeMusicVolume').value)/100,musicURL:document.getElementById('themeMusicURL').value.trim(),title:document.getElementById('themeTitle').value,subtitle:document.getElementById('themeSubtitle').value,backgroundURL:document.getElementById('homeBackgroundURL').value,backgroundType:document.getElementById('homeBackgroundType').value,homeBackgroundURL:document.getElementById('homeBackgroundURL').value,homeBackgroundType:document.getElementById('homeBackgroundType').value,featuresBackgroundURL:document.getElementById('featuresBackgroundURL').value,featuresBackgroundType:document.getElementById('featuresBackgroundType').value,settingsBackgroundURL:document.getElementById('settingsBackgroundURL').value,settingsBackgroundType:document.getElementById('settingsBackgroundType').value,accent:document.getElementById('themeAccent').value,overlay:Number(document.getElementById('themeOverlay').value),cardOpacity:Number(document.getElementById('themeCardOpacity').value),chamsOffTrackColor:document.getElementById('themeChamsOffTrackColor').value,tabHome:document.getElementById('themeTabHome').value,tabFeatures:document.getElementById('themeTabFeatures').value,tabSettings:document.getElementById('themeTabSettings').value,patchTitle:document.getElementById('themePatchTitle').value,patchAimNote:document.getElementById('themePatchAimNote').value,patchModNote:document.getElementById('themePatchModNote').value,patchLocationNote:document.getElementById('themePatchLocationNote').value,patchNames,order:themeOrder.slice(),screenLayouts:readScreenLayouts()};}
function fillThemeConfig(t){t=t||{};document.getElementById('themeAnnouncementEnabled').checked=t.announcementEnabled===true;document.getElementById('themeAnnouncement').value=t.announcement||'';document.getElementById('themeMusicEnabled').checked=t.musicEnabled!==false;document.getElementById('themeMusicVolume').value=Math.round((t.musicVolume===undefined?0.5:t.musicVolume)*100);document.getElementById('themeMusicVolumeValue').textContent=document.getElementById('themeMusicVolume').value+'%';document.getElementById('themeMusicURL').value=t.musicURL||'';document.getElementById('themeTitle').value=t.title||'TIENDAT';document.getElementById('themeSubtitle').value=t.subtitle||'PATCH CONTROL CENTER';document.getElementById('homeBackgroundURL').value=t.homeBackgroundURL||t.backgroundURL||'';document.getElementById('homeBackgroundType').value=(t.homeBackgroundType||t.backgroundType)==='video'?'video':'image';document.getElementById('featuresBackgroundURL').value=t.featuresBackgroundURL||t.homeBackgroundURL||t.backgroundURL||'';document.getElementById('featuresBackgroundType').value=(t.featuresBackgroundType||t.homeBackgroundType||t.backgroundType)==='video'?'video':'image';document.getElementById('settingsBackgroundURL').value=t.settingsBackgroundURL||'';document.getElementById('settingsBackgroundType').value=t.settingsBackgroundType==='video'?'video':'image';document.getElementById('themeAccent').value=t.accent||'#ffffff';document.getElementById('themeOverlay').value=t.overlay===undefined?0.2:t.overlay;document.getElementById('themeCardOpacity').value=t.cardOpacity===undefined?0.1:t.cardOpacity;document.getElementById('themeChamsOffTrackColor').value=/^#[0-9a-f]{6}$/i.test(t.chamsOffTrackColor||'')?t.chamsOffTrackColor:'#ffffff';document.getElementById('themeTabHome').value=t.tabHome||'Trang chủ';document.getElementById('themeTabFeatures').value=t.tabFeatures||'Tính năng';document.getElementById('themeTabSettings').value=t.tabSettings||'Cài đặt';document.getElementById('themePatchTitle').value=t.patchTitle||'PATCH';document.getElementById('themePatchAimNote').value=t.patchAimNote||'';document.getElementById('themePatchModNote').value=t.patchModNote||'';document.getElementById('themePatchLocationNote').value=t.patchLocationNote||'';themeOrder=Array.isArray(t.order)?t.order.filter(k=>themeLabels[k]):['status','launch','clean','footer'];renderThemeOrder();renderThemePatchNames(t.patchNames||{});renderScreenLayoutControls(t.screenLayouts||{});previewTheme();}
function renderThemeOrder(){const box=document.getElementById('themeComponents');box.replaceChildren();themeOrder.forEach((key,index)=>{const el=document.createElement('div');el.textContent='☰  '+themeLabels[key]+'  ·  '+(index+1);el.draggable=true;el.dataset.key=key;el.style.cssText='padding:12px;margin:6px 0;border:1px solid #cbd5e1;border-radius:10px;background:#f8fafc;cursor:grab';el.addEventListener('dragstart',()=>el.style.opacity='.4');el.addEventListener('dragend',()=>el.style.opacity='1');el.addEventListener('dragover',e=>e.preventDefault());el.addEventListener('drop',e=>{e.preventDefault();const moving=box.querySelector('[style*=opacity]');if(!moving||moving===el)return;const from=themeOrder.indexOf(moving.dataset.key),to=themeOrder.indexOf(key);themeOrder.splice(from,1);themeOrder.splice(to,0,moving.dataset.key);renderThemeOrder();previewTheme();});box.appendChild(el);});}
function previewTheme(){const t=readThemeConfig();const p=document.getElementById('themePreview');if(!p)return;document.getElementById('previewTitle').textContent=t.title;document.getElementById('previewSubtitle').textContent=t.subtitle;document.getElementById('previewTabs').textContent=t.tabHome+'　'+t.tabFeatures+'　'+t.tabSettings;const previewVideo=document.getElementById('themePreviewVideo');if(t.backgroundType==='video'&&t.backgroundURL){p.style.backgroundImage='linear-gradient(rgba(0,0,0,'+t.overlay+'),rgba(0,0,0,'+t.overlay+'))';previewVideo.src=t.backgroundURL;previewVideo.classList.remove('hidden');previewVideo.play().catch(()=>{});}else{previewVideo.pause();previewVideo.removeAttribute('src');previewVideo.load();previewVideo.classList.add('hidden');p.style.backgroundImage=t.backgroundURL?'linear-gradient(rgba(0,0,0,'+t.overlay+'),rgba(0,0,0,'+t.overlay+')),url('+JSON.stringify(t.backgroundURL)+')':'linear-gradient(#18202c,#050505)';}const homeLayout=t.screenLayouts&&t.screenLayouts.home||{};p.style.transform='translate('+Number(homeLayout.x||0)+'px,'+Number(homeLayout.y||0)+'px) scale('+Math.max(.5,Math.min(1.5,Number(homeLayout.scale||100)/100))+')';p.style.transformOrigin='center center';p.style.width=Number(homeLayout.width)>0?Math.min(1000,Number(homeLayout.width))+'px':'';p.style.borderColor=t.accent;document.getElementById('previewCards').style.background='rgba(255,255,255,'+t.cardOpacity+')';const patch=document.getElementById('previewPatch');patch.style.background='rgba(255,255,255,'+t.cardOpacity+')';patch.style.borderColor=t.accent;patch.querySelectorAll('div').forEach(el=>el.style.background='rgba(255,255,255,'+t.cardOpacity+')');const chamsPreview=patch.querySelector('[data-chams-preview]');if(chamsPreview)chamsPreview.style.background=t.chamsOffTrackColor;patch.querySelector('b').textContent=(t.patchTitle||'PATCH')+' · AIM';patch.querySelector('b').style.color=t.accent;}
function setThemeEditorMode(mode){document.getElementById('themeDesignPanel').classList.toggle('hidden',mode!=='design');document.getElementById('themeStylePanel').classList.toggle('hidden',mode!=='style');}
async function loadTheme(){try{const j=await api('/admin/api/theme');fillThemeConfig(j.draft||j.published||{});document.getElementById('themeStatus').textContent=j.hasDraft?'Có bản nháp':'Đã tải cấu hình';}catch(e){document.getElementById('themeStatus').textContent='Lỗi tải: '+e.message;}}
async function loadThemeHistory(){const box=document.getElementById('themeHistory');try{const j=await api('/admin/api/theme/history');box.replaceChildren();if(!j.history.length){box.textContent='Chưa có phiên bản cũ.';return;}j.history.forEach(item=>{const row=document.createElement('div');row.style.cssText='display:flex;gap:8px;align-items:center;justify-content:space-between;padding:8px 0;border-bottom:1px solid #e5e7eb';const info=document.createElement('span');info.textContent='v'+item.version+' · '+new Date(item.publishedAt*1000).toLocaleString('vi-VN')+(item.rollbackOf?' · rollback từ v'+item.rollbackOf:'');const btn=document.createElement('button');btn.className='secondary';btn.textContent='Khôi phục';btn.onclick=async()=>{if(!confirm('Khôi phục cấu hình v'+item.version+'? Hệ thống sẽ tạo phiên bản mới.'))return;try{const result=await api('/admin/api/theme','POST',{action:'rollback',version:item.version});document.getElementById('themeStatus').textContent='Đã rollback thành v'+result.publishedVersion;await loadTheme();await loadThemeHistory();alert('Đã khôi phục cấu hình. App sẽ nhận ở lần đồng bộ tiếp theo.');}catch(e){alert('Rollback lỗi: '+e.message);}};row.append(info,btn);box.appendChild(row);});}catch(e){box.textContent='Lỗi tải lịch sử: '+e.message;}}window.loadThemeHistory=loadThemeHistory;async function saveTheme(publish){try{const t=readThemeConfig();for(const key of ['homeBackgroundURL','featuresBackgroundURL','settingsBackgroundURL'])if(t[key]&&!t[key].toLowerCase().startsWith('https://'))throw Error('Ảnh/video nền phải dùng HTTPS');for(const [u,k] of [['homeBackgroundURL','homeBackgroundType'],['featuresBackgroundURL','featuresBackgroundType'],['settingsBackgroundURL','settingsBackgroundType']])if(t[k]==='video'&&t[u]&&!/\.mp4(?:$|[?#])/i.test(t[u]))throw Error('Video nền cần URL MP4');const j=await api('/admin/api/theme','POST',{action:publish?'publish':'draft',theme:t});document.getElementById('themeStatus').textContent=publish?'Đã xuất bản phiên bản '+j.publishedVersion:'Đã lưu bản nháp';alert(publish?'Đã xuất bản giao diện.':'Đã lưu bản nháp.');}catch(e){alert('Lỗi: '+e.message);}}
window.loadTheme=loadTheme;window.saveTheme=saveTheme;window.loadThemeHistory=loadThemeHistory;window.previewTheme=previewTheme;window.setThemeEditorMode=setThemeEditorMode;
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

    // Theme videos are stored as assets in a private GitHub repository.
    // Validate the canonical release URL, then resolve/download the asset
    // through the authenticated GitHub API instead of fetching browser_download_url anonymously.
    const repoParts = ghRepo(env).split("/");
    const pathParts = mediaURL.pathname.split("/").filter(Boolean);
    let decodedParts;
    try { decodedParts = pathParts.map(part => decodeURIComponent(part)); }
    catch { return json({error:"invalid_media_url"},400); }
    if (
      mediaURL.protocol !== "https:" ||
      mediaURL.hostname !== "github.com" ||
      mediaURL.port ||
      mediaURL.username ||
      mediaURL.password ||
      decodedParts.length !== 6 ||
      decodedParts[0].toLowerCase() !== repoParts[0].toLowerCase() ||
      decodedParts[1].toLowerCase() !== repoParts[1].toLowerCase() ||
      decodedParts[2] !== "releases" ||
      decodedParts[3] !== "download" ||
      !/^theme-bg-[0-9a-f-]{36}$/i.test(decodedParts[4]) ||
      !/\.mp4$/i.test(decodedParts[5] || "")
    ) {
      return json({error:"media_url_not_allowed"},400);
    }

    const tag = decodedParts[4];
    const filename = decodedParts[5];
    const releaseResponse = await fetch(
      `https://api.github.com/repos/${ghRepo(env)}/releases/tags/${encodeURIComponent(tag)}`,
      { headers: await ghHeaders(env) }
    );
    if (releaseResponse.status === 404) return json({error:"media_release_not_found"},404);
    if (!releaseResponse.ok) {
      console.error("theme-media-release-lookup-failed", releaseResponse.status);
      return json({error:"media_release_lookup_failed"},502);
    }
    const release = await releaseResponse.json();
    const asset = Array.isArray(release.assets)
      ? release.assets.find(item => item.name === filename)
      : null;
    if (!asset || !Number.isSafeInteger(Number(asset.id))) return json({error:"media_asset_not_found"},404);

    const downloadHeaders = await ghHeaders(env, "application/octet-stream");
    const range = req.headers.get("Range");
    if (range) downloadHeaders["Range"] = range;
    downloadHeaders["Accept-Encoding"] = "identity";
    const upstream = await fetch(
      `https://api.github.com/repos/${ghRepo(env)}/releases/assets/${Number(asset.id)}`,
      { method:"GET", headers:downloadHeaders, redirect:"follow" }
    );
    if (!upstream.ok && upstream.status !== 206) {
      console.error("theme-media-download-failed", upstream.status);
      return new Response(null,{status:upstream.status === 416 ? 416 : 502});
    }

    const responseHeaders = new Headers();
    for (const key of ["content-length","content-range","accept-ranges","last-modified","etag"]) {
      const value = upstream.headers.get(key);
      if (value) responseHeaders.set(key,value);
    }
    responseHeaders.set("Content-Type", asset.content_type || "video/mp4");
    responseHeaders.set("Content-Disposition", "inline");
    responseHeaders.set("Cache-Control", "public, max-age=3600");
    responseHeaders.set("Access-Control-Allow-Origin", "*");
    responseHeaders.set("Accept-Ranges", "bytes");
    return new Response(upstream.body,{status:upstream.status,headers:responseHeaders});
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
    "/v2/patch/authorize-apply"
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

  if (path.startsWith("/admin/api/")) {
    if (!(await admin(req, env))) return json({ error: "unauthorized" }, 401);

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
        patchAimNote:String(t.patchAimNote || "").slice(0,100),
        patchModNote:String(t.patchModNote || "").slice(0,100),
        patchLocationNote:String(t.patchLocationNote || "").slice(0,100),
        chamsOffTrackColor:/^#[0-9a-f]{6}$/i.test(String(t.chamsOffTrackColor||''))?String(t.chamsOffTrackColor):"#ffffff",
        patchNames:Object.fromEntries(Object.entries(t.patchNames && typeof t.patchNames === "object" ? t.patchNames : {}).filter(([id,value]) => /^[0-9a-f-]{36}$/i.test(id) && typeof value === "string" && value.trim()).slice(0,200).map(([id,value]) => [id,value.trim().slice(0,120)])),
        order:Array.isArray(t.order) ? t.order.filter(x => ["status","launch","clean","footer"].includes(x)).slice(0,4) : ["status","launch","clean","footer"],
        screenLayouts:Object.fromEntries(["loading","license","home","features","settings","info"].map(screen=>{const raw=t.screenLayouts?.[screen]||{};return [screen,{x:Math.max(-300,Math.min(300,Number(raw.x)||0)),y:Math.max(-500,Math.min(500,Number(raw.y)||0)),scale:Math.max(50,Math.min(150,Number(raw.scale)||100)),width:Math.max(0,Math.min(1000,Number(raw.width)||0))}]}))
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
    const replacementToggle = path.match(/^\/admin\/api\/replacement-files\/([^/]+)\/toggle$/);
    if (replacementToggle && method === "POST") return adminToggleReplacementFile(req, env, decodeURIComponent(replacementToggle[1]));
    const replacementDelete = path.match(/^\/admin\/api\/replacement-files\/([^/]+)\/delete$/);
    if (replacementDelete && method === "POST") return adminDeleteReplacementFile(env, decodeURIComponent(replacementDelete[1]));

    if (path === "/admin/api/patches" && method === "GET") return adminListPatches(env);
    if (path === "/admin/api/patches/upload" && method === "POST") return adminUploadPatch(req, env);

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
      return withCors(await handle(req, env), req, env);
    } catch (e) {
      console.error("license-worker-error", e);
      return withCors(json({ ok: false, error: "internal_error" }, 500), req, env);
    }
  }
};