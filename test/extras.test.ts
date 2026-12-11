import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, readFileSync, mkdirSync, rmSync, utimesSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { createHash } from "node:crypto";
import tls from "node:tls";
import { createSelfSigned } from "../src/cert.js";
import { readSecret } from "../src/secrets.js";
import { exportArgv, runBwExport } from "../src/sources/bitwarden-cli.js";
import { createKeyring } from "../src/keyring.js";
import { Store } from "../src/store.js";
import { loadConfig } from "../src/config.js";
import { runBackup, restoreSnapshot } from "../src/backup.js";
import { HEXOS_APP_BACKUP } from "../src/hexos.js";
import { spawnSync } from "node:child_process";

const dir = mkdtempSync(join(tmpdir(), "vb-extra-"));

test("readSecret prefers NAME_FILE and strips one trailing newline", () => {
  const f = join(dir, "pw");
  writeFileSync(f, "hunter2\n");
  const prev = process.env.BW_PASSWORD;
  const prevFile = process.env.BW_PASSWORD_FILE;
  process.env.BW_PASSWORD = "from-env";
  process.env.BW_PASSWORD_FILE = f;
  try {
    assert.equal(readSecret(undefined, "BW_PASSWORD"), "hunter2");
  } finally {
    if (prev === undefined) delete process.env.BW_PASSWORD;
    else process.env.BW_PASSWORD = prev;
    if (prevFile === undefined) delete process.env.BW_PASSWORD_FILE;
    else process.env.BW_PASSWORD_FILE = prevFile;
  }
});

test("self-signed certificate is a TLS server cert and matches its pin", async () => {
  const mat = createSelfSigned();
  const server = tls.createServer({ cert: mat.certPem, key: mat.keyPem }, (sock) => sock.end("ok"));
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const port = (server.address() as { port: number }).port;
  try {
    const peer = await new Promise<Buffer>((resolve, reject) => {
      const sock = tls.connect({ host: "127.0.0.1", port, ca: mat.certPem, servername: "localhost" }, () => {
        const raw = sock.getPeerCertificate().raw;
        sock.end();
        resolve(raw);
      });
      sock.on("error", reject);
    });
    assert.equal(createHash("sha256").update(peer).digest("hex"), mat.pin);
  } finally {
    server.close();
  }
});

test("bw export arguments do not contain the password; a preload injects it", async () => {
  const password = "hunter2-export";
  assert.deepEqual(exportArgv(join(dir, "out.json")), ["export", "--format", "encrypted_json", "--output", join(dir, "out.json"), "--password"]);
  assert.equal(exportArgv(join(dir, "out.json")).includes(password), false);

  const fixture = join(dir, "fake-bw.mjs");
  writeFileSync(fixture, `
const args = process.argv.slice(2);
if (args.includes("--help")) process.exit(0);
const pw = args[args.indexOf("--password") + 1];
if (pw !== ${JSON.stringify(password)}) {
  process.stderr.write("not injected: " + JSON.stringify(args) + "\\n");
  process.exit(1);
}
if (process.env.VB_EXPORT_PW_FILE) {
  process.stderr.write("password path still in env\\n");
  process.exit(1);
}
process.stdout.write("ok");
`);
  await runBwExport(fixture, join(dir, "vault.json"), password, dir, {});
});

test("hook manifest describes the HexOS pre-backup contract", () => {
  assert.equal(HEXOS_APP_BACKUP.schema, "hexos.app-backup/v1");
  assert.equal(HEXOS_APP_BACKUP.preBackup.command[2], "pre-backup");
  const cli = join(import.meta.dirname, "../../dist/cli.js");
  const r = spawnSync(process.execPath, ["--no-warnings", cli, "hook", "manifest"], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  const j = JSON.parse(r.stdout);
  assert.equal(j.schema, "hexos.app-backup/v1");
  assert.ok(j.output.include.includes("**/*.vbk"));
});

test("self-hosted Bitwarden and Secrets Manager sources round-trip inside an encrypted snapshot", async () => {
  const root = join(dir, "bwdata");
  const backups = join(root, "mssql", "backups");
  mkdirSync(backups, { recursive: true });
  const oldBak = join(backups, "vault_FULL_old.BAK");
  writeFileSync(oldBak, "old-bak");
  const past = new Date(Date.now() - 60_000);
  utimesSync(oldBak, past, past);
  mkdirSync(join(root, "env"), { recursive: true });
  writeFileSync(join(root, "env", "global.override.env"), "Password=db-password-plaintext\n");
  mkdirSync(join(root, "core", "attachments"), { recursive: true });
  writeFileSync(join(root, "core", "attachments", "a.bin"), "att");

  const folder = join(dir, "share");
  mkdirSync(folder);
  const dataDir = join(dir, "data");
  const cfgPath = join(dir, "cfg.json");
  const rootRepo = join(import.meta.dirname, "../..");
  const bws = join(rootRepo, "test/fixtures/mock-bws.mjs");
  const docker = join(rootRepo, "test/fixtures/mock-docker.mjs");
  writeFileSync(cfgPath, JSON.stringify({
    name: "extra",
    dataDir,
    dashboard: { enabled: false },
    receiver: { enabled: false },
    sources: [
      { type: "bitwarden-selfhost", name: "official", path: root, triggerBackup: true, dockerPath: docker },
      { type: "bitwarden-secrets", name: "sm", bwsPath: bws },
    ],
    targets: [{ type: "folder", path: folder }],
  }));
  const store = new Store(dataDir);
  store.saveKeyring(createKeyring("extra").keyring);
  process.env.BWS_ACCESS_TOKEN = "bws-test-token";
  process.env.MOCK_BAK_DIR = backups;
  try {
    const cfg = loadConfig(cfgPath);
    const rec = await runBackup(cfg, store);
    assert.equal(Object.values(rec.targets).every((t) => t.status === "ok"), true);
    const vbk = join(folder, `extra-${store.keyring().nodeId}`, `${rec.id}.vbk`);
    const bytes = readFileSync(vbk);
    assert.equal(bytes.subarray(0, 4).toString(), "VBK1");
    assert.equal(bytes.includes(Buffer.from("s3cret-value")), false);
    assert.equal(bytes.includes(Buffer.from("db-password-plaintext")), false);
    const out = join(dir, "restored");
    const restored = await restoreSnapshot(cfg, store, rec.id, out);
    assert.equal(restored.problems.length, 0);
    assert.equal(readFileSync(join(out, "sm", "secrets.json"), "utf8").includes("s3cret-value"), true);
    assert.ok(readFileSync(join(out, "official", "mssql", "backups", "vault_FULL_triggered.BAK"), "utf8").includes("BAK"));
  } finally {
    delete process.env.BWS_ACCESS_TOKEN;
    delete process.env.MOCK_BAK_DIR;
    rmSync(join(dir, "restored"), { recursive: true, force: true });
  }
});
