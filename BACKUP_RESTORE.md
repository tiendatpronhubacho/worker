# D1 backup recovery

The scheduled GitHub Actions workflow stores **only AES-256-GCM encrypted** D1 exports.
It requires the repository Actions secret `D1_BACKUP_ENCRYPTION_KEY`, which must be
a base64-encoded 32-byte random key. Generate one locally with:

```sh
openssl rand -base64 32
```

Save it as a GitHub Actions secret. Keep a separate offline copy in a password manager;
losing this key makes every retained backup unrecoverable. Never commit the key.

To decrypt an artifact after downloading it, save the following as `decrypt-backup.mjs`
and run `D1_BACKUP_ENCRYPTION_KEY='…' node decrypt-backup.mjs backup.sql.enc`:

```js
import { createDecipheriv } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
const key = Buffer.from(process.env.D1_BACKUP_ENCRYPTION_KEY || "", "base64");
if (key.length !== 32) throw new Error("Invalid backup key");
const input = readFileSync(process.argv[2]);
if (input.subarray(0, 5).toString() !== "IPAD1") throw new Error("Unknown backup format");
const nonce = input.subarray(5, 17);
const tag = input.subarray(17, 33);
const decipher = createDecipheriv("aes-256-gcm", key, nonce);
decipher.setAuthTag(tag);
const plain = Buffer.concat([decipher.update(input.subarray(33)), decipher.final()]);
writeFileSync("ipa-device-db-backup.sql", plain, { mode: 0o600 });
```

Before restoring production, inspect the SQL and test import into a separate D1 database.
A successful export/upload does not prove that a restore works; schedule and document
a restore drill before relying on these backups for disaster recovery.
