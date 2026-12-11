/**
 * Source: the official Bitwarden CLI (`bw`).
 *
 * Works against bitwarden.com, bitwarden.eu, official self-hosted, and Vaultwarden.
 * Produces password-protected encrypted_json exports, which import into any
 * Bitwarden account — not only the one that created them.
 *
 * The export password is not placed on bw's command line. CLI 2026.11.1 only
 * accepts it as `--password <value>`, which shows up in the process list, so a
 * preload reads the password from a mode-0600 file and inserts it into bw's
 * in-memory argv after the process has started. The file is unlinked before bw
 * runs. If a future CLI adds `--passwordenv` or `--passwordfile`, those are used
 * instead. The session key is passed as BW_SESSION, not `--session`.
 */
import { mkdtemp, mkdir, writeFile } from "node:fs/promises";
import { join, posix } from "node:path";
import { tmpdir } from "node:os";
import type { BitwardenCliSource } from "../config.js";
import { shred } from "../archive.js";
import { log } from "../log.js";
import { isNodeScript, runCommand, type RunOpts } from "../proc.js";
import { readSecret } from "../secrets.js";
import type { SourceContext, SourceResult } from "./index.js";

interface BwAttachment { id: string; fileName: string; size?: string }
interface BwItem { id: string; name: string; organizationId?: string | null; attachments?: BwAttachment[] }

const helpCache = new Map<string, string>();

/** `bw export` arguments. The password is intentionally not one of them. */
export function exportArgv(output: string, orgId?: string): string[] {
  const args = ["export", "--format", "encrypted_json", "--output", output, "--password"];
  if (orgId) args.push("--organizationid", orgId);
  return args;
}

const BW_PRELOAD = `"use strict";
const { readFileSync, unlinkSync } = require("fs");
const file = process.env.VB_EXPORT_PW_FILE;
if (file) {
  try {
    const pw = readFileSync(file, "utf8").replace(/\\r?\\n$/, "");
    try { unlinkSync(file); } catch (e) {}
    delete process.env.VB_EXPORT_PW_FILE;
    const i = process.argv.indexOf("--password");
    if (pw && i >= 0) {
      const next = process.argv[i + 1];
      if (next == null || String(next).startsWith("--")) process.argv.splice(i + 1, 0, pw);
    }
  } catch (e) {}
}
`;

export async function runBwExport(
  bin: string,
  output: string,
  password: string,
  workDir: string,
  env: NodeJS.ProcessEnv,
  orgId?: string,
): Promise<void> {
  const guarded = exportArgv(output, orgId);
  if (guarded.some((a) => a === password)) throw new Error("refusing to put the export password on the command line");
  const help = await exportHelp(bin, env);
  const base = ["export", "--format", "encrypted_json", "--output", output];
  if (orgId) base.push("--organizationid", orgId);

  if (/--passwordenv\b/.test(help)) {
    await runCommand(bin, [...base, "--passwordenv", "VB_EXPORT_PASSWORD"], { ...env, VB_EXPORT_PASSWORD: password }, { timeoutMs: 600_000 });
    return;
  }
  if (/--passwordfile\b/.test(help)) {
    const file = join(workDir, `.export-password-${process.pid}`);
    await writeFile(file, password + "\n", { mode: 0o600 });
    try {
      await runCommand(bin, [...base, "--passwordfile", file], env, { timeoutMs: 600_000 });
    } finally {
      await shred(file);
    }
    return;
  }
  if (!isNodeScript(bin)) {
    log.warn(`${bin} has no --passwordenv and is not a Node script; passing the export password on stdin`);
    await runCommand(bin, [...base, "--password"], env, { stdin: password + "\n", timeoutMs: 600_000, unset: ["BW_NOINTERACTION"] });
    return;
  }
  const preload = join(workDir, "bw-preload.cjs");
  const pwFile = join(workDir, `.export-password-${process.pid}-${Date.now()}`);
  await writeFile(preload, BW_PRELOAD, { mode: 0o600 });
  await writeFile(pwFile, password, { mode: 0o600 });
  try {
    await runCommand(bin, [...base, "--password"], { ...env, VB_EXPORT_PW_FILE: pwFile }, {
      nodePrefix: ["--require", preload],
      timeoutMs: 600_000,
    });
  } finally {
    await shred(pwFile);
  }
}

async function exportHelp(bin: string, env: NodeJS.ProcessEnv): Promise<string> {
  const hit = helpCache.get(bin);
  if (hit !== undefined) return hit;
  try {
    const text = await runCommand(bin, ["export", "--help"], { ...env, BW_NOINTERACTION: "true" }, { timeoutMs: 60_000 });
    helpCache.set(bin, text);
    return text;
  } catch {
    helpCache.set(bin, "");
    return "";
  }
}

export async function collectBitwardenCli(src: BitwardenCliSource, outDir: string, ctx: SourceContext): Promise<SourceResult> {
  const bin = src.bwPath ?? process.env.VAULTBUDDY_BW_PATH ?? "bw";
  const clientId = readSecret(src.clientIdEnv, "BW_CLIENTID");
  const clientSecret = readSecret(src.clientSecretEnv, "BW_CLIENTSECRET");
  const password = readSecret(src.passwordEnv, "BW_PASSWORD");
  const secrets = [clientId, clientSecret, password, ctx.exportPassword];

  const appData = await mkdtemp(join(ctx.workDir ?? tmpdir(), "bwcli-"));
  const env: NodeJS.ProcessEnv = {
    PATH: process.env.PATH,
    HOME: appData,
    NODE_EXTRA_CA_CERTS: process.env.NODE_EXTRA_CA_CERTS,
    BITWARDENCLI_APPDATA_DIR: appData,
    BW_NOINTERACTION: "true",
    BW_CLIENTID: clientId,
    BW_CLIENTSECRET: clientSecret,
    VB_BW_PASSWORD: password,
  };
  const bw = (args: string[], e: NodeJS.ProcessEnv = env, opts?: RunOpts) => {
    if (args.some((a) => secrets.includes(a))) throw new Error("refusing to put a secret on the bw command line");
    return runCommand(bin, args, e, opts);
  };

  let files = 0;
  let items = 0;
  try {
    await mkdir(outDir, { recursive: true, mode: 0o700 });
    await bw(["config", "server", src.server]);
    await bw(["login", "--apikey"]);
    const session = (await bw(["unlock", "--passwordenv", "VB_BW_PASSWORD", "--raw"], env, { timeoutMs: 120_000 })).trim();
    if (!session) throw new Error("bw unlock returned no session");
    const authed: NodeJS.ProcessEnv = { ...env, BW_SESSION: session };

    await bw(["sync"], authed);
    await runBwExport(bin, join(outDir, "vault.json"), ctx.exportPassword, ctx.workDir ?? appData, authed);
    files++;

    for (const orgId of src.organizationIds ?? []) {
      await runBwExport(bin, join(outDir, `org-${orgId}.json`), ctx.exportPassword, ctx.workDir ?? appData, authed, orgId);
      files++;
    }

    const list: BwItem[] = JSON.parse(await bw(["list", "items"], authed, { timeoutMs: 600_000 }));
    items = list.length;
    if (src.includeAttachments !== false) {
      const index: { itemId: string; itemName: string; attachmentId: string; fileName: string; path: string }[] = [];
      for (const item of list) {
        for (const att of item.attachments ?? []) {
          const safe = att.fileName.replace(/[\\/]/g, "_");
          const rel = posix.join("attachments", item.id, `${att.id}-${safe}`);
          const dest = join(outDir, ...rel.split("/"));
          await mkdir(join(outDir, "attachments", item.id), { recursive: true, mode: 0o700 });
          await bw(["get", "attachment", att.id, "--itemid", item.id, "--output", dest], authed, { timeoutMs: 600_000 });
          index.push({ itemId: item.id, itemName: item.name, attachmentId: att.id, fileName: att.fileName, path: rel });
          files++;
        }
      }
      if (index.length) {
        await writeFile(join(outDir, "attachments-index.json"), JSON.stringify(index, null, 2), { mode: 0o600 });
        files++;
      }
    }
    list.length = 0;

    await bw(["lock"], authed).catch(() => {});
    await bw(["logout"], authed).catch(() => {});
    log.info(`[${src.name}] exported ${items} items, ${files} files from ${src.server}`);
    return { items, files, meta: { server: src.server, organizations: src.organizationIds?.length ?? 0, bwPath: bin } };
  } finally {
    await shred(appData);
  }
}
