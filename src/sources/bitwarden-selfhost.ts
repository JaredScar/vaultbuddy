/**
 * Source: an official self-hosted Bitwarden installation.
 *
 * Copies the newest MSSQL .BAK (nightly, or one just triggered via
 * `docker exec bitwarden-mssql /backup-db.sh`) plus the bwdata pieces
 * Bitwarden's own backup guide says you need: env, attachments, and the
 * ASP.NET data-protection keys. Live database files are not copied.
 */
import { cp, mkdir, readdir, stat, writeFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import { join } from "node:path";
import type { BitwardenSelfhostSource } from "../config.js";
import { log } from "../log.js";
import { runCommand } from "../proc.js";
import type { SourceResult } from "./index.js";

const RESTORE = `VaultBuddy copy of an official Bitwarden self-hosted backup
=============================================================

This folder holds a SQL .BAK plus the bwdata files Bitwarden documents for
disaster recovery. It is plaintext only inside VaultBuddy's work directory;
the snapshot that leaves this machine is AES-256-GCM encrypted.

Restore outline (https://bitwarden.com/help/backup-on-premise/):
  1. On the new host, stop Bitwarden:  ./bitwarden.sh stop
  2. Restore the newest file in mssql/backups into the mssql container.
  3. Copy env/, core/attachments/ and core/aspnet-dataprotection/ into ./bwdata.
  4. ./bitwarden.sh start

env/ contains the database password. Delete this decrypted folder when you are done.
`;

export async function collectBitwardenSelfhost(src: BitwardenSelfhostSource, outDir: string): Promise<SourceResult> {
  if (src.triggerBackup) {
    const docker = src.dockerPath ?? "docker";
    const container = src.mssqlContainer ?? "bitwarden-mssql";
    log.info(`[${src.name}] triggering MSSQL backup via ${docker} exec ${container} /backup-db.sh`);
    await runCommand(docker, ["exec", "-i", container, "/backup-db.sh"], {}, { timeoutMs: 600_000 });
  }

  const { root, backups } = findBackups(src.path);
  const baks = (await readdir(backups)).filter((f) => /\.bak$/i.test(f));
  if (!baks.length) {
    throw new Error(`no .BAK files in ${backups}. Nightly backups write them there, or set triggerBackup to run /backup-db.sh first.`);
  }
  const ranked = await Promise.all(baks.map(async (f) => ({ f, mtime: (await stat(join(backups, f))).mtimeMs })));
  ranked.sort((a, b) => b.mtime - a.mtime);
  const newest = ranked[0].f;

  await mkdir(join(outDir, "mssql", "backups"), { recursive: true, mode: 0o700 });
  await cp(join(backups, newest), join(outDir, "mssql", "backups", newest));
  let files = 1;
  for (const rel of ["env", "core/attachments", "core/aspnet-dataprotection"]) {
    const from = join(root, rel);
    if (!existsSync(from)) continue;
    await cp(from, join(outDir, rel), { recursive: true });
    files++;
  }
  await writeFile(join(outDir, "RESTORE.txt"), RESTORE, { mode: 0o600 });
  files++;
  log.info(`[${src.name}] copied Bitwarden self-hosted backup ${newest} from ${root}`);
  return { files, meta: { backup: newest, path: root } };
}

function findBackups(path: string): { root: string; backups: string } {
  const roots: string[] = [];
  if (existsSync(join(path, "bitwarden.sh")) || existsSync(join(path, "bitwarden.ps1"))) roots.push(join(path, "bwdata"));
  roots.push(path);
  if (existsSync(join(path, "bwdata"))) roots.push(join(path, "bwdata"));
  for (const root of roots) {
    const backups = join(root, "mssql", "backups");
    if (existsSync(backups)) return { root, backups };
  }
  throw new Error(`no mssql/backups directory under ${path}. Point path at the Bitwarden install (the folder with bitwarden.sh) or at bwdata.`);
}
