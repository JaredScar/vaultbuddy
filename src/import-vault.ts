/**
 * Push a restored Bitwarden export into an account with `bw import`, then
 * re-upload attachments. The file password goes through `--passwordenv`.
 * Item ids change on import, so attachments are matched by item name.
 */
import { readdir, readFile } from "node:fs/promises";
import { mkdtemp } from "node:fs/promises";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { shred } from "./archive.js";
import type { Manifest } from "./archive.js";
import { runCommand } from "./proc.js";
import { readSecret } from "./secrets.js";

interface BwItem { id: string; name: string }
interface AttRow { itemId: string; itemName: string; attachmentId: string; fileName: string; path: string }

export interface ImportResult {
  imported: string[];
  attachments: number;
  /** Attachment problems. These are failures. */
  warnings: string[];
  /** Expected follow-ups, such as an organization export left for a manual import. */
  notes: string[];
}

export async function importBitwardenExports(opts: {
  outDir: string;
  manifest: Manifest;
  exportPassword: string;
  server?: string;
  bwPath?: string;
  organizationId?: string;
  clientIdEnv?: string;
  clientSecretEnv?: string;
  passwordEnv?: string;
  workDir?: string;
}): Promise<ImportResult> {
  const sources = opts.manifest.sources.filter((s) => s.type === "bitwarden-cli");
  if (!sources.length) return { imported: [], attachments: 0, warnings: [], notes: ["no Bitwarden CLI export in this snapshot"] };

  const clientId = readSecret(opts.clientIdEnv, "BW_CLIENTID");
  const clientSecret = readSecret(opts.clientSecretEnv, "BW_CLIENTSECRET");
  const password = readSecret(opts.passwordEnv, "BW_PASSWORD");
  const secrets = [clientId, clientSecret, password, opts.exportPassword];
  const appData = await mkdtemp(join(opts.workDir ?? tmpdir(), "bwimp-"));
  const imported: string[] = [];
  const warnings: string[] = [];
  const notes: string[] = [];
  let attachments = 0;

  const guard = (args: string[]) => {
    if (args.some((a) => secrets.includes(a))) throw new Error("refusing to put a secret on the bw command line");
  };

  try {
    for (const src of sources) {
      const server = opts.server || String(src.meta?.server ?? "");
      if (!server) throw new Error(`source ${src.name} has no server in the snapshot; pass --server`);
      const bin = opts.bwPath || String(src.meta?.bwPath ?? "") || process.env.VAULTBUDDY_BW_PATH || "bw";
      const env: NodeJS.ProcessEnv = {
        PATH: process.env.PATH,
        HOME: appData,
        NODE_EXTRA_CA_CERTS: process.env.NODE_EXTRA_CA_CERTS,
        BITWARDENCLI_APPDATA_DIR: appData,
        BW_NOINTERACTION: "true",
        BW_CLIENTID: clientId,
        BW_CLIENTSECRET: clientSecret,
        VB_BW_PASSWORD: password,
        VB_IMPORT_FILE_PASSWORD: opts.exportPassword,
      };
      const bw = async (args: string[], timeoutMs = 120_000) => {
        guard(args);
        return runCommand(bin, args, env, { timeoutMs });
      };

      await bw(["config", "server", server]);
      await bw(["login", "--apikey"]);
      const session = (await bw(["unlock", "--passwordenv", "VB_BW_PASSWORD", "--raw"])).trim();
      if (!session) throw new Error("bw unlock returned no session");
      env.BW_SESSION = session;
      await bw(["sync"]);

      const dir = join(opts.outDir, src.name);
      const vault = join(dir, "vault.json");
      if (!existsSync(vault)) throw new Error(`missing ${vault}`);
      await bw(["import", "bitwardenjson", vault, "--passwordenv", "VB_IMPORT_FILE_PASSWORD"], 600_000);
      imported.push(vault);

      const orgFiles = existsSync(dir) ? (await readdir(dir)).filter((f) => /^org-.+\.json$/i.test(f)) : [];
      if (orgFiles.length && !opts.organizationId) {
        notes.push(`${src.name}: ${orgFiles.length} organization export(s) left on disk. Re-run with --organizationid <target org> to import them.`);
      }
      if (opts.organizationId) {
        for (const f of orgFiles) {
          const p = join(dir, f);
          await bw(["import", "bitwardenjson", p, "--passwordenv", "VB_IMPORT_FILE_PASSWORD", "--organizationid", opts.organizationId], 600_000);
          imported.push(p);
        }
      }

      const indexPath = join(dir, "attachments-index.json");
      if (existsSync(indexPath)) {
        const index = JSON.parse(await readFile(indexPath, "utf8")) as AttRow[];
        const items = JSON.parse(await bw(["list", "items"], 600_000)) as BwItem[];
        const byName = new Map<string, string[]>();
        for (const item of items) {
          const ids = byName.get(item.name) ?? [];
          ids.push(item.id);
          byName.set(item.name, ids);
        }
        for (const row of index) {
          const ids = byName.get(row.itemName) ?? [];
          if (ids.length !== 1) {
            warnings.push(`${src.name}: attachment "${row.fileName}" for "${row.itemName}" skipped (${ids.length} items share that name)`);
            continue;
          }
          const file = join(dir, ...row.path.split(/[\\/]/));
          if (!existsSync(file)) {
            warnings.push(`${src.name}: attachment file missing: ${row.path}`);
            continue;
          }
          await bw(["create", "attachment", "--file", file, "--itemid", ids[0]], 600_000);
          attachments++;
        }
      }
      await bw(["lock"]).catch(() => {});
      await bw(["logout"]).catch(() => {});
    }
    return { imported, attachments, warnings, notes };
  } finally {
    await shred(appData);
  }
}
