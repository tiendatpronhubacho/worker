#!/usr/bin/env node
import { readFileSync, writeFileSync } from "node:fs";
import { createDecipheriv } from "node:crypto";
import { basename } from "node:path";

const [input, output] = process.argv.slice(2);
if (!input) {
  console.error("Usage: D1_BACKUP_ENCRYPTION_KEY='<base64-key>' node scripts/decrypt-d1-backup.mjs <backup.sql.enc> [output.sql]");
  process.exit(2);
}

const keyText = (process.env.D1_BACKUP_ENCRYPTION_KEY ?? "").trim();
if (!keyText) throw new Error("Set D1_BACKUP_ENCRYPTION_KEY in the environment; never put it in this script.");

const key = Buffer.from(keyText, "base64");
if (key.length !== 32 || key.toString("base64") !== keyText) {
  throw new Error("D1_BACKUP_ENCRYPTION_KEY must be canonical Base64 for exactly 32 random bytes.");
}

const data = readFileSync(input);
const magic = Buffer.from("IPAD1ENC", "ascii");
const headerLength = 8 + 12 + 16;
if (data.length <= headerLength || !data.subarray(0, 8).equals(magic)) {
  throw new Error("Not a supported encrypted D1 backup (IPAD1ENC header missing).");
}

const iv = data.subarray(8, 20);
const tag = data.subarray(20, 36);
const ciphertext = data.subarray(36);
const decipher = createDecipheriv("aes-256-gcm", key, iv);
decipher.setAuthTag(tag);

// GCM authentication is checked by final(); no plaintext is written if the key/file is wrong.
const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
const outputPath = output ?? `${basename(input, ".enc")}.decrypted.sql`;
writeFileSync(outputPath, plaintext, { mode: 0o600, flag: "wx" });
console.log(`Decrypted and authenticated backup written to: ${outputPath}`);
