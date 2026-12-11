/**
 * Source: a Vaultwarden /data directory (for people who run the server themselves).
 *
 * Takes a consistent online copy of db.sqlite3 (sqlite backup API, safe while
 * Vaultwarden is running) plus attachments, sends, the RSA signing keys and
 * config.json — i.e. everything Vaultwarden's own backup docs list.
 */
import { cp, mkdir, stat } from "node:fs/promises";
import { existsSync } from "node:fs";
import { join } from "node:path";
import type { VaultwardenDataSource } from "../config.js";
import { log } from "../log.js";
import type { SourceResult } from "./index.js";

const EXTRA = ["attachments", "sends", "rsa_key.pem", "rsa_key.pub.pem", "rsa_key.der", "rsa_key.pub.der", "config.json"];

export async function collectVaultwardenData(src: VaultwardenDataSource, outDir: string): Promise<SourceResult> {
  const dbPath = join(src.path, "db.sqlite3");
  if (!existsSync(dbPath)) throw new Error(`${dbPath} not found — is "path" Vaultwarden's /data directory?`);
  await mkdir(outDir, { recursive: true, mode: 0o700 });

  const sqlite = await import("node:sqlite");
  const db = new sqlite.DatabaseSync(dbPath, { readOnly: true });
  let items = 0;
  try {
    const dest = join(outDir, "db.sqlite3");
    if (typeof (sqlite as any).backup === "function") {
      await (sqlite as any).backup(db, dest);
    } else {
      db.exec(`VACUUM INTO '${dest.replace(/'/g, "''")}'`);
    }
    try {
      items = Number((db.prepare("SELECT COUNT(*) AS n FROM ciphers").get() as { n: number }).n);
    } catch {
      /* schema differences — count is informational only */
    }
  } finally {
    db.close();
  }

  let files = 1;
  for (const name of EXTRA) {
    const p = join(src.path, name);
    if (!existsSync(p)) continue;
    await cp(p, join(outDir, name), { recursive: true, preserveTimestamps: true });
    files += (await stat(p)).isDirectory() ? 0 : 1;
  }
  log.info(`[${src.name}] copied Vaultwarden data (${items} ciphers)`);
  return { items, files, meta: { path: src.path } };
}
