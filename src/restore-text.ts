import { existsSync } from "node:fs";
import { join } from "node:path";
import type { Manifest } from "./archive.js";

/** Human instructions printed by `restore` and the dashboard wizard. */
export function describeRestore(out: string, manifest: Manifest, exportPassword: string | null): string {
  const lines: string[] = [];
  for (const s of manifest.sources) {
    if (s.type === "bitwarden-cli") {
      lines.push(`[${s.name}] Bitwarden export (${s.items ?? "?"} items):`);
      lines.push(`  Import ${join(out, s.name, "vault.json")} via Web vault → Tools → Import data → "Bitwarden (json)",`);
      lines.push(`  or: bw import bitwardenjson ${join(out, s.name, "vault.json")}`);
      lines.push(exportPassword ? `  File password: ${exportPassword}` : `  File password: run "vaultbuddy restore" in a terminal on this machine to print it`);
      if (existsSync(join(out, s.name, "attachments-index.json"))) {
        lines.push(`  Attachments are in ${join(out, s.name, "attachments")} (see attachments-index.json) — re-attach manually, or re-run with --import.`);
      }
    } else if (s.type === "vaultwarden-data") {
      lines.push(`[${s.name}] Vaultwarden data (${s.items ?? "?"} ciphers): stop Vaultwarden and copy ${join(out, s.name)}/* into its /data volume.`);
    } else if (s.type === "bitwarden-selfhost") {
      lines.push(`[${s.name}] Official Bitwarden server backup. Follow ${join(out, s.name, "RESTORE.txt")}.`);
    } else if (s.type === "bitwarden-secrets") {
      lines.push(`[${s.name}] Secrets Manager export (${s.items ?? "?"} secrets) in ${join(out, s.name, "secrets.json")}.`);
      lines.push(`  Values are decrypted. Recreate them with bws or the web app, then delete this folder.`);
    } else {
      lines.push(`[${s.name}] ${s.type}: files are in ${join(out, s.name)}.`);
    }
    lines.push("");
  }
  lines.push("Attachments, Vaultwarden keys, server env files and secret values in this folder are sensitive. Delete it when you're done.");
  return lines.join("\n");
}
