/**
 * Lay out a self-contained VaultBuddy directory for an installer.
 * Bundles the official Node.js binary so the machine does not need Node installed.
 *
 *   node packaging/assemble.mjs --runtime win-x64 --out build/payload
 *   node packaging/assemble.mjs --runtime linux-x64 --out build/payload
 *   node packaging/assemble.mjs --runtime linux-arm64 --out build/payload
 *
 * Run `npm run build` first. Production dependencies must already be in node_modules
 * (`npm ci` then `npm prune --omit=dev`).
 */
import { createWriteStream, chmodSync, cpSync, existsSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { spawnSync } from "node:child_process";
import { basename, dirname, join } from "node:path";
import { platform } from "node:os";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
export const NODE_VERSION = process.env.NODE_VERSION || "22.24.0";

const RUNTIMES = {
  "win-x64": { archive: "win-x64.zip", inner: "win-x64/node.exe", destName: "node.exe" },
  "linux-x64": { archive: "linux-x64.tar.xz", inner: "linux-x64/bin/node", destName: "node" },
  "linux-arm64": { archive: "linux-arm64.tar.xz", inner: "linux-arm64/bin/node", destName: "node" },
};

function arg(name) {
  const i = process.argv.indexOf(`--${name}`);
  if (i === -1 || !process.argv[i + 1]) throw new Error(`--${name} is required`);
  return process.argv[i + 1];
}

async function download(url, dest) {
  const res = await fetch(url);
  if (!res.ok || !res.body) throw new Error(`download failed ${res.status} ${url}`);
  await pipeline(Readable.fromWeb(res.body), createWriteStream(dest));
}

function extract(archive, dest) {
  mkdirSync(dest, { recursive: true });
  // Relative names avoid Windows tar treating "C:" as a remote host.
  // Git's GNU tar is often first on PATH and cannot read zip files, so use bsdtar.
  const tarBin = platform() === "win32" ? "C:\\Windows\\System32\\tar.exe" : "tar";
  const r = spawnSync(tarBin, ["-xf", basename(archive), "-C", basename(dest)], {
    cwd: dirname(archive),
    stdio: "inherit",
  });
  if (r.status !== 0) throw new Error(`tar could not extract ${archive}`);
}

const isDirectRun = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isDirectRun) {
  const runtime = arg("runtime");
  const out = arg("out");
  const spec = RUNTIMES[runtime];
  if (!spec) throw new Error(`unknown runtime ${runtime} (${Object.keys(RUNTIMES).join(", ")})`);
  if (!existsSync(join(ROOT, "dist", "cli.js"))) throw new Error("dist/cli.js is missing. Run npm run build.");
  if (!existsSync(join(ROOT, "node_modules", "tar"))) throw new Error("node_modules is missing. Run npm ci.");

  rmSync(out, { recursive: true, force: true });
  mkdirSync(out, { recursive: true });
  const stamp = `node-v${NODE_VERSION}`;
  const archiveName = `${stamp}-${spec.archive}`;
  const archivePath = join(out, archiveName);
  const url = `https://nodejs.org/dist/v${NODE_VERSION}/${archiveName}`;
  console.log(`downloading ${url}`);
  await download(url, archivePath);
  const extracted = join(out, "_node");
  extract(archivePath, extracted);
  const binary = join(extracted, stamp + "-" + spec.inner);
  if (!existsSync(binary)) throw new Error(`node binary not in archive: ${binary}`);
  cpSync(binary, join(out, spec.destName));
  if (spec.destName === "node") chmodSync(join(out, spec.destName), 0o755);
  rmSync(extracted, { recursive: true, force: true });
  rmSync(archivePath, { force: true });

  cpSync(join(ROOT, "dist"), join(out, "dist"), { recursive: true });
  cpSync(join(ROOT, "node_modules"), join(out, "node_modules"), { recursive: true, dereference: true });
  cpSync(join(ROOT, "package.json"), join(out, "package.json"));
  cpSync(join(ROOT, "LICENSE"), join(out, "LICENSE"));

  if (runtime.startsWith("win")) {
    writeFileSync(join(out, "vaultbuddy.cmd"), `@echo off\r\n"%~dp0node.exe" --no-warnings "%~dp0dist\\cli.js" %*\r\n`);
  } else {
    writeFileSync(
      join(out, "vaultbuddy"),
      `#!/bin/sh\nHERE=$(CDPATH= cd -- "$(dirname "$0")" && pwd)\nexec "$HERE/node" --no-warnings "$HERE/dist/cli.js" "$@"\n`,
    );
    chmodSync(join(out, "vaultbuddy"), 0o755);
  }
  console.log(`payload ready at ${out}`);
}
