import { readdir, stat, writeFile, readFile, rm, open } from "node:fs/promises";
import { join, relative, sep } from "node:path";
import * as tar from "tar";
import { sha256File } from "./crypto.js";

export interface ManifestFile { path: string; size: number; sha256: string }
export interface Manifest {
  v: 1;
  tool: "vaultbuddy";
  snapshotId: string;
  nodeId: string;
  nodeName: string;
  createdAt: string;
  sources: { name: string; type: string; items?: number; files: number; meta?: Record<string, unknown> }[];
  files: ManifestFile[];
}

async function walk(dir: string, base = dir, out: string[] = []): Promise<string[]> {
  for (const e of await readdir(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (e.isDirectory()) await walk(p, base, out);
    else if (e.isFile()) out.push(relative(base, p).split(sep).join("/"));
  }
  return out;
}

export async function writeManifest(dir: string, m: Omit<Manifest, "files">): Promise<Manifest> {
  const files: ManifestFile[] = [];
  for (const rel of (await walk(dir)).sort()) {
    if (rel === "manifest.json") continue;
    const p = join(dir, rel);
    files.push({ path: rel, size: (await stat(p)).size, sha256: await sha256File(p) });
  }
  const manifest: Manifest = { ...m, files };
  await writeFile(join(dir, "manifest.json"), JSON.stringify(manifest, null, 2), { mode: 0o600 });
  return manifest;
}

export async function pack(dir: string, outFile: string): Promise<void> {
  const entries = await readdir(dir);
  await tar.create({ gzip: true, file: outFile, cwd: dir, portable: true, mode: 0o600 } as any, entries);
}

export async function unpack(file: string, outDir: string): Promise<void> {
  await tar.extract({
    file,
    cwd: outDir,
    strict: true,
    // refuse anything weird: absolute paths / .. are already stripped by node-tar; also drop links
    filter: (_p: string, entry: any) => entry.type === "File" || entry.type === "Directory",
  } as any);
}

/** Verify every file in an unpacked snapshot against its manifest. */
export async function verifyUnpacked(dir: string): Promise<{ manifest: Manifest; problems: string[] }> {
  const manifest: Manifest = JSON.parse(await readFile(join(dir, "manifest.json"), "utf8"));
  const problems: string[] = [];
  for (const f of manifest.files) {
    const p = join(dir, f.path);
    try {
      const h = await sha256File(p);
      if (h !== f.sha256) problems.push(`hash mismatch: ${f.path}`);
    } catch {
      problems.push(`missing: ${f.path}`);
    }
  }
  for (const f of manifest.files.filter((f) => f.path.endsWith(".json") && !f.path.includes("attachments"))) {
    // Bitwarden exports must parse and be encrypted (never plaintext).
    if (!/(^|\/)(vault|org-[^/]+)\.json$/.test(f.path)) continue;
    try {
      const j = JSON.parse(await readFile(join(dir, f.path), "utf8"));
      if (j.encrypted !== true) problems.push(`${f.path} is not an encrypted Bitwarden export`);
    } catch {
      problems.push(`${f.path} is not valid JSON`);
    }
  }
  return { manifest, problems };
}

/** Best-effort overwrite-then-delete for plaintext temp material. Use tmpfs for real guarantees. */
export async function shred(path: string): Promise<void> {
  try {
    const s = await stat(path);
    if (s.isDirectory()) {
      for (const e of await readdir(path)) await shred(join(path, e));
      await rm(path, { recursive: true, force: true });
      return;
    }
    if (s.size > 0 && s.size < 512 * 1024 * 1024) {
      const fh = await open(path, "r+");
      const zero = Buffer.alloc(Math.min(s.size, 1024 * 1024));
      for (let off = 0; off < s.size; off += zero.length) await fh.write(zero, 0, Math.min(zero.length, s.size - off), off);
      await fh.close();
    }
    await rm(path, { force: true });
  } catch {
    await rm(path, { recursive: true, force: true }).catch(() => {});
  }
}
