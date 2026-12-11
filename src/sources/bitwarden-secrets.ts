/**
 * Source: Bitwarden Secrets Manager, via the `bws` CLI.
 *
 * Machine-account token comes from the environment (or *_FILE), never the config.
 * `bws` returns decrypted secret values; they exist as plaintext only in the work
 * directory and are then wrapped in the encrypted snapshot.
 */
import { mkdir, writeFile } from "node:fs/promises";
import { join } from "node:path";
import type { BitwardenSecretsSource } from "../config.js";
import { log } from "../log.js";
import { runCommand } from "../proc.js";
import { readSecret } from "../secrets.js";
import type { SourceContext, SourceResult } from "./index.js";

interface Project { id: string; name?: string }
interface Secret { id: string; key?: string; value?: string; projectId?: string }

export async function collectBitwardenSecrets(src: BitwardenSecretsSource, outDir: string, ctx: SourceContext): Promise<SourceResult> {
  const token = readSecret(src.accessTokenEnv, "BWS_ACCESS_TOKEN");
  if (process.argv.includes(token)) throw new Error("refusing to put the Secrets Manager token on a command line");
  const bin = src.bwsPath ?? process.env.VAULTBUDDY_BWS_PATH ?? "bws";
  const env: NodeJS.ProcessEnv = {
    BWS_ACCESS_TOKEN: token,
    PATH: process.env.PATH,
    HOME: ctx.workDir ?? process.env.HOME,
  };
  const configFile = join(ctx.workDir ?? outDir, "bws-config");
  const cfgArgs = src.server ? ["--config-file", configFile] : [];
  if (src.server) {
    await runCommand(bin, ["config", "server-base", src.server, "--config-file", configFile], env, { timeoutMs: 60_000 });
  }

  const projects = parseArray<Project>(await runCommand(bin, ["project", "list", "--output", "json", ...cfgArgs], env), "project list");
  const wanted = src.projectIds?.length
    ? src.projectIds.map((id) => {
        const hit = projects.find((p) => p.id === id);
        if (!hit) throw new Error(`Secrets Manager project ${id} is not visible to this machine account`);
        return hit;
      })
    : projects;

  const secrets: Secret[] = [];
  for (const project of wanted) {
    const list = parseArray<Secret>(
      await runCommand(bin, ["secret", "list", project.id, "--output", "json", ...cfgArgs], env, { timeoutMs: 600_000 }),
      `secret list ${project.id}`,
    );
    secrets.push(...list);
  }

  await mkdir(outDir, { recursive: true, mode: 0o700 });
  await writeFile(join(outDir, "projects.json"), JSON.stringify(wanted, null, 2), { mode: 0o600 });
  await writeFile(join(outDir, "secrets.json"), JSON.stringify(secrets, null, 2), { mode: 0o600 });
  await writeFile(
    join(outDir, "RESTORE.txt"),
    "These are decrypted Secrets Manager values, protected by the VaultBuddy snapshot encryption.\nRecreate them in the web app or with `bws secret create`. Delete this folder when you are done.\n",
    { mode: 0o600 },
  );
  log.info(`[${src.name}] exported ${secrets.length} secrets across ${wanted.length} project(s)`);
  return { items: secrets.length, files: 3, meta: { server: src.server ?? "https://vault.bitwarden.com", projects: wanted.length } };
}

function parseArray<T>(stdout: string, what: string): T[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(stdout);
  } catch {
    throw new Error(`bws ${what} did not return JSON`);
  }
  if (!Array.isArray(parsed)) throw new Error(`bws ${what} did not return a JSON array`);
  return parsed as T[];
}
