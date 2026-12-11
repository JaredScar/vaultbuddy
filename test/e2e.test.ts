/**
 * End-to-end: two nodes on localhost, the real CLI, a mock `bw`, and a fake
 * Vaultwarden data dir. Exercises pairing, backup to buddy + folder (HexOS
 * style), restore tests, tamper detection, append-only deletes, replay
 * protection, and full disaster recovery from a recovery code.
 */
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, readdirSync, existsSync, chmodSync } from "node:fs";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";
import { DatabaseSync } from "node:sqlite";
import { signRequest } from "../src/peer/auth.js";
import { generateIdentity } from "../src/crypto.js";

const ROOT = resolve(import.meta.dirname, "../..");
const CLI = join(ROOT, "dist/cli.js");
const MOCK_BW = join(ROOT, "test/fixtures/mock-bw.mjs");
const T = mkdtempSync(join(tmpdir(), "vb-e2e-"));
const PORT_B = 17000 + Math.floor(Math.random() * 2000);
const URL_B = `http://127.0.0.1:${PORT_B}`;

const env = {
  ...process.env,
  VAULTBUDDY_LOG: "info",
  BW_CLIENTID: "user.test-client",
  BW_CLIENTSECRET: "s3cret",
  BW_PASSWORD: "correct horse battery staple",
};

function writeCfg(name: string, cfg: object) {
  const p = join(T, `${name}.json`);
  writeFileSync(p, JSON.stringify(cfg, null, 2));
  return p;
}
function vb(cfgPath: string, ...args: string[]) {
  const r = spawnSync(process.execPath, ["--no-warnings", CLI, ...args, "--config", cfgPath], { env, encoding: "utf8", timeout: 60_000 });
  return { code: r.status, out: (r.stdout ?? "") + (r.stderr ?? "") };
}
function ok(cfgPath: string, ...args: string[]) {
  const r = vb(cfgPath, ...args);
  assert.equal(r.code, 0, `vaultbuddy ${args.join(" ")} failed:\n${r.out}`);
  return r.out;
}

let daemonB: ChildProcess;
let cfgA: string, cfgB: string;
let recoveryCode = "", nodeIdA = "";
const folderTarget = join(T, "hexos-buddy-share");
const vwData = join(T, "vw-data");

before(async () => {
  chmodSync(MOCK_BW, 0o755);
  // Fake Vaultwarden /data
  mkdirSync(join(vwData, "attachments", "cipher-9"), { recursive: true });
  const db = new DatabaseSync(join(vwData, "db.sqlite3"));
  db.exec("CREATE TABLE ciphers (uuid TEXT PRIMARY KEY, data TEXT); INSERT INTO ciphers VALUES ('a','2.enc'),('b','2.enc'),('c','2.enc'),('d','2.enc');");
  db.close();
  writeFileSync(join(vwData, "rsa_key.pem"), "-----BEGIN PRIVATE KEY-----\nfake\n-----END PRIVATE KEY-----\n");
  writeFileSync(join(vwData, "attachments", "cipher-9", "file1"), "encrypted-attachment-bytes");
  mkdirSync(folderTarget);

  cfgB = writeCfg("b", {
    name: "alex-nas", dataDir: join(T, "b-data"),
    listen: { host: "127.0.0.1", port: PORT_B },
    dashboard: { enabled: false },
    receiver: { enabled: true, appendOnlyDays: 7, defaultQuotaMB: 50, maxUploadMB: 50 },
  });
  cfgA = writeCfg("a", {
    name: "jared-nas", dataDir: join(T, "a-data"),
    listen: { host: "127.0.0.1", port: PORT_B + 1 },
    dashboard: { enabled: false },
    receiver: { enabled: false },
    sources: [
      { type: "bitwarden-cli", name: "personal", server: "https://vault.example.test", bwPath: MOCK_BW, organizationIds: ["org-1"] },
      { type: "vaultwarden-data", name: "vw", path: vwData },
    ],
    targets: [{ type: "folder", path: folderTarget }],
    retention: { keepLast: 1, keepDaily: 1, keepWeekly: 1, keepMonthly: 1 },
  });

  ok(cfgB, "init");
  daemonB = spawn(process.execPath, ["--no-warnings", CLI, "daemon", "--config", cfgB], { env, stdio: "pipe" });
  for (let i = 0; i < 50; i++) {
    try { if ((await fetch(`${URL_B}/v1/health`)).ok) break; } catch { /* starting */ }
    await new Promise((r) => setTimeout(r, 100));
  }
});

after(() => daemonB?.kill());

test("init prints a recovery kit", () => {
  const out = ok(cfgA, "init");
  recoveryCode = out.match(/Recovery code:\s+([0-9A-Z-]+)/)![1];
  nodeIdA = out.match(/Node ID:\s+([0-9a-f]+)/)![1];
  assert.ok(recoveryCode.length > 50);
  assert.equal(vb(cfgA, "init").code, 1, "second init must refuse");
});

test("invite + pair (with key pinning)", () => {
  const inv = ok(cfgB, "invite", "--name", "jared", "--url", URL_B, "--quota", "20MB").match(/(vb1\.[A-Za-z0-9_-]+)/)![1];
  // tampered invite (different pinned key) must fail
  const bad = JSON.parse(Buffer.from(inv.slice(4), "base64url").toString());
  bad.k = generateIdentity().publicKey;
  const badInv = "vb1." + Buffer.from(JSON.stringify(bad)).toString("base64url");
  assert.match(vb(cfgA, "pair", badInv).out, /not signed by the key in the invite/);
  // the real one (the bad attempt was rejected before burning the token? no — token is burned only on success)
  const out = ok(cfgA, "pair", inv);
  assert.match(out, /Paired with "alex-nas"/);
  assert.match(out, /recovery bundle stored/);
  assert.equal(vb(cfgA, "pair", inv).code, 1, "invite is single-use");
});

test("backup ships to buddy and HexOS-style folder", () => {
  const out = ok(cfgA, "backup");
  assert.match(out, /✓ buddy:/);
  assert.match(out, /✓ folder:/);
  const sub = readdirSync(folderTarget)[0];
  const files = readdirSync(join(folderTarget, sub));
  assert.ok(files.some((f) => f.endsWith(".vbk")));
  assert.ok(files.includes("recovery-bundle.enc") && files.includes("README.txt"));
  // nothing readable lands in the folder
  const vbk = readFileSync(join(folderTarget, sub, files.find((f) => f.endsWith(".vbk"))!));
  assert.equal(vbk.subarray(0, 4).toString(), "VBK1");
  assert.ok(!vbk.includes(Buffer.from("encrypted-attachment-bytes")));
  assert.ok(!vbk.includes(Buffer.from("ABCD-EFGH")));
});

test("restore test passes on every target", () => {
  const out = ok(cfgA, "verify");
  assert.equal((out.match(/✓/g) ?? []).length, 2, out);
  assert.match(out, /restore test passed \(7 items/);
});

test("restore produces importable, password-protected Bitwarden exports + Vaultwarden data", () => {
  const dest = join(T, "restore1");
  const out = ok(cfgA, "restore", "latest", "--out", dest);
  assert.match(out, /All files match the manifest/);
  const vault = JSON.parse(readFileSync(join(dest, "personal", "vault.json"), "utf8"));
  assert.equal(vault.encrypted, true);
  assert.equal(vault.passwordProtected, true);
  assert.ok(existsSync(join(dest, "personal", "org-org-1.json")));
  assert.equal(readFileSync(join(dest, "personal", "attachments", "item-2", "att-1-recovery codes.txt"), "utf8"), "ABCD-EFGH-IJKL-MNOP-QRST\n");
  const db = new DatabaseSync(join(dest, "vw", "db.sqlite3"), { readOnly: true });
  assert.equal((db.prepare("SELECT COUNT(*) n FROM ciphers").get() as { n: number }).n, 4);
  db.close();
  assert.ok(existsSync(join(dest, "vw", "rsa_key.pem")));
  // export password from the keyring is what the mock embedded
  const pw = out.match(/File password: (\S+)/)![1];
  assert.ok(Buffer.from(vault.data.slice(2), "base64").toString().endsWith("|pw=" + pw));
});

test("retention prunes the folder but the buddy's append-only window protects recent snapshots", async () => {
  await new Promise((r) => setTimeout(r, 1100)); // distinct second in ids
  ok(cfgA, "backup");
  await new Promise((r) => setTimeout(r, 1100));
  ok(cfgA, "backup");
  const out = ok(cfgA, "snapshots");
  const folderCount = Number(out.match(/folder .* — (\d+) snapshot/)![1]);
  const buddyCount = Number(out.match(/buddy alex-nas — (\d+) snapshot/)![1]);
  assert.equal(folderCount, 1);
  assert.equal(buddyCount, 3);
});

test("unpaired nodes and replayed requests are rejected", async () => {
  const stranger = generateIdentity();
  const h1 = signRequest("deadbeefdeadbeef", stranger.privateKey, "GET", "/v1/snapshots");
  assert.equal((await fetch(`${URL_B}/v1/snapshots`, { headers: h1 })).status, 403);

  const kr = JSON.parse(readFileSync(join(T, "a-data", "keyring.json"), "utf8"));
  const h2 = signRequest(kr.nodeId, kr.identity.privateKey, "GET", "/v1/snapshots");
  assert.equal((await fetch(`${URL_B}/v1/snapshots`, { headers: h2 })).status, 200);
  assert.equal((await fetch(`${URL_B}/v1/snapshots`, { headers: h2 })).status, 401, "replay must fail");

  // owner cannot delete inside the append-only window
  const list = await (await fetch(`${URL_B}/v1/snapshots`, { headers: signRequest(kr.nodeId, kr.identity.privateKey, "GET", "/v1/snapshots") })).json();
  const id = list.snapshots[0].id;
  const del = await fetch(`${URL_B}/v1/snapshots/${id}`, { method: "DELETE", headers: signRequest(kr.nodeId, kr.identity.privateKey, "DELETE", `/v1/snapshots/${id}`) });
  assert.equal(del.status, 423);
});

test("tampering at the buddy is detected by the restore test", () => {
  const dir = join(T, "b-data", "buddies", nodeIdA, "snapshots");
  const newest = readdirSync(dir).sort().at(-1)!;
  const p = join(dir, newest);
  const orig = readFileSync(p);
  const evil = Buffer.from(orig);
  evil[evil.length - 50] ^= 0xff;
  writeFileSync(p, evil);
  const r = vb(cfgA, "verify");
  assert.equal(r.code, 2);
  assert.match(r.out, /✗ buddy alex-nas/);
  assert.match(r.out, /✓ folder/);
  writeFileSync(p, orig);
});

test("disaster recovery from buddy with only the recovery code", () => {
  const cfgC = writeCfg("c", { name: "new-box", dataDir: join(T, "c-data"), dashboard: { enabled: false }, receiver: { enabled: false } });
  const wrong = recoveryCode.replace(/^./, (c) => (c === "A" ? "B" : "A"));
  assert.equal(vb(cfgC, "recover", "--buddy", URL_B, "--node-id", nodeIdA, "--code", wrong).code, 1);
  const out = ok(cfgC, "recover", "--buddy", URL_B, "--node-id", nodeIdA, "--code", recoveryCode.toLowerCase());
  assert.match(out, /Recovered node "jared-nas"/);
  const r = ok(cfgC, "restore", "latest", "--out", join(T, "restore-c"));
  assert.match(r, /from buddy alex-nas/);
  assert.match(r, /All files match the manifest/);
});

test("restore --import sends the file password via the environment and re-uploads attachments", () => {
  const dest = join(T, "restore-import");
  const out = ok(cfgA, "restore", "latest", "--import", "--out", dest, "--bw", MOCK_BW);
  assert.match(out, /Imported /);
  assert.match(out, /Re-uploaded 1 attachment/);
  assert.match(out, /organization export/);
  assert.equal(out.includes("correct horse battery staple"), false);
});

test("disaster recovery from a folder copy (e.g. pulled back from HexOS Buddy Backup)", () => {
  const cfgD = writeCfg("d", { name: "new-box-2", dataDir: join(T, "d-data"), dashboard: { enabled: false }, receiver: { enabled: false }, targets: [{ type: "folder", path: folderTarget }] });
  ok(cfgD, "recover", "--folder", folderTarget, "--code", recoveryCode);
  const r = ok(cfgD, "restore", "latest", "--out", join(T, "restore-d"));
  assert.match(r, /All files match the manifest/);
});
