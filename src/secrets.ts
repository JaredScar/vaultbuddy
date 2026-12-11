import { readFileSync } from "node:fs";

/**
 * Read a secret from the environment.
 * If `<NAME>_FILE` is set, that file is used (Docker secrets / NAS secret files)
 * and a single trailing newline is stripped. A set-but-unreadable file is an error.
 */
export function readSecret(name: string | undefined, fallback: string): string {
  const key = name || fallback;
  const fileEnv = `${key}_FILE`;
  const file = process.env[fileEnv];
  if (file) {
    let text: string;
    try {
      text = readFileSync(file, "utf8");
    } catch (e) {
      throw new Error(`cannot read ${fileEnv} (${file}): ${(e as Error).message}`);
    }
    const v = text.replace(/\r?\n$/, "");
    if (!v) throw new Error(`${fileEnv} (${file}) is empty`);
    return v;
  }
  const v = process.env[key];
  if (!v) throw new Error(`environment variable ${key} is not set (or ${fileEnv} for a file / Docker secret)`);
  return v;
}
