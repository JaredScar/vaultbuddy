import { mkdtemp, stat, mkdir } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import type { Config } from "./config.js";
import type { Store, SnapshotRecord } from "./store.js";
import { collect } from "./sources/index.js";
import { pack, shred, writeManifest, unpack, verifyUnpacked, type Manifest } from "./archive.js";
import { decryptFile, encryptFile, fromB64u, randomId, sha256File } from "./crypto.js";
import { selectKeep, snapshotIdFor } from "./retention.js";
import { allTargets, type Target } from "./targets/index.js";
import { notify } from "./notify.js";
import { log } from "./log.js";
import { PeerError } from "./peer/client.js";

let running = false;

const fmtBytes = (n: number) => (n > 1048576 ? `${(n / 1048576).toFixed(1)} MiB` : `${(n / 1024).toFixed(1)} KiB`);

async function workdir(cfg: Config) {
  const base = cfg.workDir ?? process.env.VAULTBUDDY_WORK_DIR ?? tmpdir();
  await mkdir(base, { recursive: true });
  return mkdtemp(join(base, "vaultbuddy-"));
}

export async function runBackup(cfg: Config, store: Store): Promise<SnapshotRecord> {
  if (running) throw new Error("a backup is already running");
  running = true;
  const kr = store.keyring();
  const wd = await workdir(cfg);
  const startedAt = new Date();
  try {
    if (!cfg.sources.length) throw new Error("no sources configured");
    const targets = allTargets(cfg.targets, store);
    if (!targets.length) throw new Error("no targets: pair with a buddy or add a folder target");

    const id = snapshotIdFor(startedAt, randomId(3));
    const stage = join(wd, "stage");
    await mkdir(stage, { mode: 0o700 });

    // 1. Collect from every source (plaintext only ever lives in the work dir — use tmpfs).
    const results: Manifest["sources"] = [];
    for (const src of cfg.sources) {
      const r = await collect(src, join(stage, src.name), { exportPassword: kr.exportPassword, workDir: wd });
      results.push({ name: src.name, type: src.type, items: r.items, files: r.files, meta: r.meta });
    }
    await writeManifest(stage, {
      v: 1, tool: "vaultbuddy", snapshotId: id, nodeId: kr.nodeId, nodeName: kr.name, createdAt: startedAt.toISOString(), sources: results,
    });

    // 2. Pack + encrypt, then destroy the plaintext.
    const tarPath = join(wd, "snapshot.tar.gz");
    await pack(stage, tarPath);
    await shred(stage);
    const vbk = join(wd, `${id}.vbk`);
    await encryptFile(tarPath, vbk, fromB64u(kr.dataKey), { snapshotId: id, nodeId: kr.nodeId, createdAt: startedAt.toISOString() });
    await shred(tarPath);
    const size = (await stat(vbk)).size;
    const sha = await sha256File(vbk);

    // 3. Ship to every target independently.
    const record: SnapshotRecord = {
      id, createdAt: startedAt.toISOString(), size, sha256: sha,
      sources: results.map(({ name, type, items, files }) => ({ name, type, items, files })),
      targets: {},
    };
    for (const t of targets) {
      try {
        await t.put(id, vbk, sha);
        await t.syncRecoveryBundle();
        record.targets[t.key] = { status: "ok", at: new Date().toISOString() };
        log.info(`snapshot ${id} -> ${t.label} ✓`);
      } catch (e) {
        record.targets[t.key] = { status: "failed", at: new Date().toISOString(), error: (e as Error).message };
        log.error(`snapshot ${id} -> ${t.label} failed: ${(e as Error).message}`);
      }
    }

    // 4. Retention per target.
    for (const t of targets) {
      if (record.targets[t.key]?.status === "ok") await prune(t, cfg).catch((e) => log.warn(`prune on ${t.label}: ${(e as Error).message}`));
    }

    const okCount = Object.values(record.targets).filter((r) => r.status === "ok").length;
    const ok = okCount === targets.length;
    const items = results.reduce((a, r) => a + (r.items ?? 0), 0);
    const msg = `${id}: ${items} items, ${fmtBytes(size)}, ${okCount}/${targets.length} targets ok` +
      (ok ? "" : ` — failed: ${targets.filter((t) => record.targets[t.key]?.status !== "ok").map((t) => t.label).join(", ")}`);
    store.update((s) => {
      s.snapshots.push(record);
      s.snapshots = s.snapshots.slice(-500);
      s.lastRun = { at: new Date().toISOString(), ok, message: msg };
      s.health ??= [];
      for (const [key, r] of Object.entries(record.targets)) {
        s.health.push({ at: r.at, target: key, kind: "backup", ok: r.status === "ok", message: r.error ?? "shipped" });
      }
      s.health = s.health.slice(-200);
    });
    await notify(cfg, ok, ok ? "Backup complete" : "Backup partially failed", msg);
    if (okCount === 0) throw new Error(`backup failed on every target: ${msg}`);
    return record;
  } catch (e) {
    const msg = (e as Error).message;
    store.update((s) => {
      s.lastRun = { at: new Date().toISOString(), ok: false, message: msg };
      if (!msg.startsWith("backup failed on every target")) {
        s.health ??= [];
        s.health.push({ at: s.lastRun.at, target: "(backup)", kind: "backup", ok: false, message: msg });
        s.health = s.health.slice(-200);
      }
    });
    if (!msg.startsWith("backup failed on every target")) await notify(cfg, false, "Backup failed", msg);
    throw e;
  } finally {
    running = false;
    await shred(wd);
  }
}

async function prune(t: Target, cfg: Config) {
  const remote = await t.list();
  const keep = selectKeep(remote.map((r) => r.id), cfg.retention);
  for (const r of remote) {
    if (keep.has(r.id)) continue;
    try {
      await t.delete(r.id);
      log.info(`pruned ${r.id} from ${t.label}`);
    } catch (e) {
      if (e instanceof PeerError && e.status === 423) log.debug(`${r.id} still append-only on ${t.label}`);
      else throw e;
    }
  }
}

// ---------------- restore / verify ----------------

export async function findSnapshot(cfg: Config, store: Store, idOrLatest: string): Promise<{ target: Target; id: string }> {
  const errors: string[] = [];
  let best: { target: Target; id: string } | null = null;
  for (const t of allTargets(cfg.targets, store)) {
    try {
      const list = await t.list();
      const hit = idOrLatest === "latest" ? list.map((s) => s.id).sort().at(-1) : list.find((s) => s.id === idOrLatest)?.id;
      if (hit && (!best || hit > best.id)) best = { target: t, id: hit };
      if (hit && idOrLatest !== "latest") break;
    } catch (e) {
      errors.push(`${t.label}: ${(e as Error).message}`);
    }
  }
  if (!best) throw new Error(`snapshot "${idOrLatest}" not found${errors.length ? ` (errors: ${errors.join("; ")})` : ""}`);
  return best;
}

/** Download, decrypt, unpack and verify a snapshot into outDir. */
export async function restoreSnapshot(cfg: Config, store: Store, idOrLatest: string, outDir: string, from?: Target) {
  const kr = store.keyring();
  const { target, id } = from ? { target: from, id: idOrLatest } : await findSnapshot(cfg, store, idOrLatest);
  const wd = await workdir(cfg);
  try {
    const enc = join(wd, "dl.vbk");
    await target.get(id, enc);
    const tarPath = join(wd, "snap.tar.gz");
    const header = await decryptFile(enc, tarPath, fromB64u(kr.dataKey));
    if (header.snapshotId !== id) throw new Error(`snapshot id mismatch: asked for ${id}, got ${header.snapshotId} (possible substitution)`);
    await mkdir(outDir, { recursive: true, mode: 0o700 });
    await unpack(tarPath, outDir);
    const { manifest, problems } = await verifyUnpacked(outDir);
    return { id, target: target.label, manifest, problems };
  } finally {
    await shred(wd);
  }
}

/** Restore test: pull the newest snapshot from EVERY target, decrypt it, verify all hashes, discard. */
export async function verifyBackups(cfg: Config, store: Store) {
  const results: { target: string; id?: string; ok: boolean; message: string }[] = [];
  for (const t of allTargets(cfg.targets, store)) {
    const wd = await workdir(cfg);
    try {
      const latest = (await t.list()).map((s) => s.id).sort().at(-1);
      if (!latest) {
        results.push({ target: t.label, ok: false, message: "no snapshots stored" });
        continue;
      }
      const r = await restoreSnapshot(cfg, store, latest, join(wd, "out"), t);
      const items = r.manifest.sources.reduce((a, s) => a + (s.items ?? 0), 0);
      results.push({
        target: t.label, id: latest, ok: r.problems.length === 0,
        message: r.problems.length ? r.problems.join("; ") : `restore test passed (${items} items, ${r.manifest.files.length} files)`,
      });
      if (r.problems.length === 0) store.update((s) => { const rec = s.snapshots.find((x) => x.id === latest); if (rec) rec.verifiedAt = new Date().toISOString(); });
    } catch (e) {
      results.push({ target: t.label, ok: false, message: (e as Error).message });
    } finally {
      await shred(wd);
    }
  }
  const ok = results.length > 0 && results.every((r) => r.ok);
  const msg = results.map((r) => `${r.ok ? "✓" : "✗"} ${r.target}${r.id ? ` [${r.id}]` : ""}: ${r.message}`).join("\n");
  const at = new Date().toISOString();
  store.update((s) => {
    s.lastVerify = { at, ok, message: msg };
    s.health ??= [];
    for (const r of results) s.health.push({ at, target: r.target, kind: "verify", ok: r.ok, message: r.message });
    s.health = s.health.slice(-200);
  });
  await notify(cfg, ok, ok ? "Restore test passed" : "Restore test FAILED", msg);
  return { ok, results };
}

