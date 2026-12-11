#!/usr/bin/env -S node --no-warnings
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { loadConfig, configPath, type Config } from "./config.js";
import { Store } from "./store.js";
import { createKeyring, openRecoveryBundle, sealedRecoveryBundle } from "./keyring.js";
import { deriveRecoveryKeys, fingerprint } from "./crypto.js";
import { groupHex, loadOrCreateTls, normalizePin } from "./cert.js";
import { PeerServer, VERSION } from "./peer/server.js";
import { PeerClient, fetchRecoveryKeyring, pairWithInvite } from "./peer/client.js";
import { runBackup, restoreSnapshot, verifyBackups } from "./backup.js";
import { allTargets } from "./targets/index.js";
import { startScheduler } from "./scheduler.js";
import { startDashboard } from "./dashboard.js";
import { issueInvite, parseSize } from "./pairing.js";
import { importBitwardenExports } from "./import-vault.js";
import { describeRestore } from "./restore-text.js";
import { HEXOS_APP_BACKUP } from "./hexos.js";
import { log } from "./log.js";

// ---------- tiny arg parser ----------
const argv = process.argv.slice(2);
const cmd = argv[0];
const pos: string[] = [];
const flags: Record<string, string | true> = {};
for (let i = 1; i < argv.length; i++) {
  const a = argv[i];
  if (a.startsWith("--")) {
    const [k, v] = a.slice(2).split("=", 2);
    if (v !== undefined) flags[k] = v;
    else if (argv[i + 1] && !argv[i + 1].startsWith("--")) flags[k] = argv[++i];
    else flags[k] = true;
  } else pos.push(a);
}
const flag = (k: string) => (typeof flags[k] === "string" ? (flags[k] as string) : undefined);

const human = (n: number) => (n >= 1024 ** 3 ? `${(n / 1024 ** 3).toFixed(2)} GiB` : n >= 1024 ** 2 ? `${(n / 1024 ** 2).toFixed(1)} MiB` : `${(n / 1024).toFixed(1)} KiB`);

const HELP = `VaultBuddy ${VERSION} — encrypted buddy backups for Bitwarden & Vaultwarden

Setup
  init [--name my-nas]                 Create this node's keys and print your RECOVERY KIT
  invite --name <buddy> [--quota 1GB] [--url https://me.example:7787] [--hours 72]
                                       Let a friend back up to YOUR NAS (prints a vb1.… invite)
  pair <vb1.invite> [--url <my-url>]   Back up to a friend's NAS using their invite
  peers                                List buddies (with key fingerprints to compare)
  unpair <name>                        Forget a buddy

Everyday
  daemon                               Run the buddy endpoint + scheduler + dashboard
  backup                               Take a snapshot now and ship it to every target
  snapshots                            List snapshots on every target
  verify                               Restore test: pull, decrypt and hash-check the newest snapshot everywhere
  status                               Show last backup / restore test

Disaster
  restore <id|latest> --out <dir> [--import] [--server <url>] [--bw <path>] [--organizationid <id>]
                                       Decrypt a snapshot. --import runs bw import and re-uploads attachments
  recover --code <RECOVERY-CODE> (--buddy <url> --node-id <id> [--tls-pin <pin>] | --folder <path>)
                                       Rebuild this node's keys on a brand-new machine
  hook manifest | pre-backup           HexOS app-backup manifest, or the pre-backup hook itself

Options: --config <file> (default $VAULTBUDDY_CONFIG, /config/vaultbuddy.json, ./vaultbuddy.json)`;

async function main() {
  if (!cmd || cmd === "help" || flags.help) return console.log(HELP);
  if (cmd === "version" || flags.version) return console.log(VERSION);

  const cfg = loadConfig(flag("config"));
  const store = new Store(cfg.dataDir);

  switch (cmd) {
    case "init": {
      if (store.hasKeyring()) throw new Error(`already initialised (${store.keyringPath}). Delete it only if you really mean to start over.`);
      const name = flag("name") ?? cfg.name;
      const { keyring, recoveryCode } = createKeyring(name);
      store.saveKeyring(keyring);
      store.saveState(store.state());
      printRecoveryKit(keyring.name, keyring.nodeId, recoveryCode, fingerprint(keyring.identity.publicKey));
      return;
    }

    case "invite": {
      const kr = store.keyring();
      const name = flag("name");
      if (!name) throw new Error("--name <buddy name> is required");
      const url = flag("url") ?? cfg.listen.publicUrl;
      if (!url) throw new Error("--url is required (or set listen.publicUrl): the address your buddy will use to reach this NAS");
      const quota = parseSize(flag("quota") ?? `${cfg.receiver.defaultQuotaMB}MB`);
      const hours = Number(flag("hours") ?? 72);
      const tlsPin = cfg.listen.tls ? loadOrCreateTls(store.dataDir, cfg.listen.tls).pin : undefined;
      const invite = issueInvite(store, kr, { name, quotaBytes: quota, url, hours, tlsPin });
      console.log(`\nSend this invite to ${name} (valid ${hours}h, single use, ${human(quota)} quota):\n`);
      console.log(invite);
      console.log(`\nYour key fingerprint (read it to them over the phone): ${fingerprint(kr.identity.publicKey)}`);
      if (tlsPin) console.log(`TLS pin (write it next to your recovery kit): ${groupHex(tlsPin)}`);
      console.log(`Make sure "vaultbuddy daemon" is running and ${url} is reachable from their network.\n`);
      return;
    }

    case "pair": {
      const kr = store.keyring();
      const invite = pos[0];
      if (!invite) throw new Error("usage: vaultbuddy pair <vb1.invite>");
      const buddy = await pairWithInvite(invite, kr, flag("url") ?? cfg.listen.publicUrl);
      store.update((s) => {
        const existing = s.peers.find((p) => p.nodeId === buddy.nodeId);
        if (existing) {
          if (existing.publicKey !== buddy.publicKey) throw new Error("this buddy is already paired with a DIFFERENT key — refusing");
          existing.sendTo = true;
          existing.url = buddy.url;
          if (buddy.tlsPin) existing.tlsPin = buddy.tlsPin;
        } else {
          let n = flag("name") ?? buddy.name, i = 2;
          while (s.peers.some((p) => p.name === n)) n = `${buddy.name}-${i++}`;
          s.peers.push({ name: n, nodeId: buddy.nodeId, publicKey: buddy.publicKey, url: buddy.url, sendTo: true, receiveFrom: false, pairedAt: new Date().toISOString(), tlsPin: buddy.tlsPin });
        }
      });
      const peer = store.state().peers.find((p) => p.nodeId === buddy.nodeId)!;
      // Store the encrypted recovery bundle with them straight away.
      const { keyringEnc, authHash } = sealedRecoveryBundle(store);
      const client = new PeerClient(peer.url!, kr, peer.publicKey, peer.tlsPin);
      await client.putKeyring(keyringEnc, authHash);
      const info = await client.list();
      console.log(`✓ Paired with "${peer.name}" — key fingerprint ${fingerprint(peer.publicKey)} (confirm with them)`);
      console.log(`  Quota: ${human(info.quotaBytes)} · append-only window: ${info.appendOnlyDays} days · recovery bundle stored`);
      console.log(`  Your next backup will be sent there automatically. Run "vaultbuddy backup" to send one now.`);
      return;
    }

    case "peers": {
      const s = store.state();
      if (!s.peers.length) return console.log("No buddies yet. Use `vaultbuddy invite` or `vaultbuddy pair`.");
      for (const p of s.peers) {
        const roles = [p.sendTo && "I back up to them", p.receiveFrom && `they back up to me (${human(p.quotaBytes ?? 0)} quota)`].filter(Boolean).join(", ");
        console.log(`${p.name.padEnd(16)} ${fingerprint(p.publicKey)}  ${roles}${p.url ? `  ${p.url}` : ""}${p.tlsPin ? `  tls ${groupHex(p.tlsPin)}` : ""}`);
      }
      return;
    }

    case "unpair": {
      const name = pos[0];
      let found = false;
      store.update((s) => {
        found = s.peers.some((p) => p.name === name);
        s.peers = s.peers.filter((p) => p.name !== name);
      });
      console.log(found ? `Removed ${name}. Their stored data (if any) stays in ${store.buddiesDir} until you delete it.` : `No buddy named ${name}.`);
      return;
    }

    case "backup": {
      const r = await runBackup(cfg, store);
      for (const [k, v] of Object.entries(r.targets)) console.log(`${v.status === "ok" ? "✓" : "✗"} ${k}${v.error ? ` — ${v.error}` : ""}`);
      console.log(`Snapshot ${r.id} (${human(r.size)})`);
      if (Object.values(r.targets).some((t) => t.status !== "ok")) process.exitCode = 2;
      return;
    }

    case "snapshots": {
      for (const t of allTargets(cfg.targets, store)) {
        try {
          const list = await t.list();
          console.log(`\n${t.label} — ${list.length} snapshot(s)`);
          for (const s of list) console.log(`  ${s.id}  ${human(s.size).padStart(10)}  ${s.at ?? ""}`);
        } catch (e) {
          console.log(`\n${t.label} — ERROR: ${(e as Error).message}`);
        }
      }
      return;
    }

    case "verify": {
      const v = await verifyBackups(cfg, store);
      for (const r of v.results) console.log(`${r.ok ? "✓" : "✗"} ${r.target}${r.id ? ` [${r.id}]` : ""}: ${r.message}`);
      if (!v.ok) process.exitCode = 2;
      return;
    }

    case "restore": {
      const id = pos[0] ?? "latest";
      const out = resolve(flag("out") ?? `./vaultbuddy-restore-${Date.now()}`);
      if (existsSync(out) && readdirSync(out).length) throw new Error(`${out} is not empty`);
      const r = await restoreSnapshot(cfg, store, id, out);
      console.log(`✓ Restored ${r.id} from ${r.target} into ${out}`);
      if (r.problems.length) {
        console.log(`✗ Integrity problems:\n  - ${r.problems.join("\n  - ")}`);
        process.exitCode = 2;
      } else console.log("✓ All files match the manifest");
      const kr = store.keyring();
      console.log("");
      console.log(describeRestore(out, r.manifest, kr.exportPassword));
      if (flags.import) {
        if (r.problems.length) {
          console.log("Skipping import because the snapshot failed integrity checks.");
          return;
        }
        const imp = await importBitwardenExports({
          outDir: out,
          manifest: r.manifest,
          exportPassword: kr.exportPassword,
          server: flag("server"),
          bwPath: flag("bw"),
          organizationId: flag("organizationid"),
          workDir: cfg.workDir,
        });
        for (const f of imp.imported) console.log(`✓ Imported ${f}`);
        if (imp.attachments) console.log(`✓ Re-uploaded ${imp.attachments} attachment(s)`);
        for (const n of imp.notes) console.log(`⚠ ${n}`);
        for (const w of imp.warnings) console.log(`⚠ ${w}`);
        if (imp.warnings.length) process.exitCode = 2;
      }
      return;
    }

    case "recover": {
      const code = flag("code");
      if (!code) throw new Error("--code <RECOVERY-CODE> is required");
      if (store.hasKeyring() && !flags.force) throw new Error(`${store.keyringPath} already exists (use --force to overwrite)`);
      let enc: string;
      const buddyUrl = flag("buddy");
      if (buddyUrl) {
        const nodeId = flag("node-id");
        if (!nodeId) throw new Error("--node-id is required with --buddy (it's on your recovery kit)");
        const r = await fetchRecoveryKeyring(buddyUrl, nodeId, deriveRecoveryKeys(code).authToken, flag("tls-pin") ? normalizePin(flag("tls-pin")!) : undefined);
        enc = r.keyringEnc;
        const bundle = openRecoveryBundle(code, enc);
        const pinned = bundle.peers.find((p) => p.nodeId === r.buddy.nodeId);
        if (pinned && pinned.publicKey !== r.buddy.publicKey) throw new Error("buddy's key does not match the one pinned in your recovery bundle — refusing");
        finishRecover(store, bundle, enc);
      } else if (flag("folder")) {
        const base = resolve(flag("folder")!);
        const candidates = [join(base, "recovery-bundle.enc"), ...(existsSync(base) ? readdirSync(base).map((d) => join(base, d, "recovery-bundle.enc")) : [])].filter((p) => existsSync(p));
        if (!candidates.length) throw new Error(`no recovery-bundle.enc found in ${base}`);
        let lastErr: Error | null = null;
        for (const c of candidates) {
          try {
            enc = readFileSync(c, "utf8");
            finishRecover(store, openRecoveryBundle(code, enc), enc);
            lastErr = null;
            break;
          } catch (e) {
            lastErr = e as Error;
          }
        }
        if (lastErr) throw lastErr;
      } else throw new Error("give --buddy <url> --node-id <id>, or --folder <path>");
      return;
    }

    case "status": {
      const kr = store.keyring();
      const s = store.state();
      console.log(`Node: ${kr.name} (${kr.nodeId})  key ${fingerprint(kr.identity.publicKey)}`);
      console.log(`Config: ${configPath(flag("config"))}`);
      console.log(`Sources: ${cfg.sources.map((x) => `${x.name} (${x.type})`).join(", ") || "none"}`);
      console.log(`Targets: ${allTargets(cfg.targets, store).map((t) => t.label).join(", ") || "none"}`);
      console.log(`Last backup: ${s.lastRun ? `${s.lastRun.ok ? "OK" : "FAILED"} ${s.lastRun.at} — ${s.lastRun.message}` : "never"}`);
      console.log(`Last restore test: ${s.lastVerify ? `${s.lastVerify.ok ? "PASSED" : "FAILED"} ${s.lastVerify.at}` : "never"}`);
      if (cfg.listen.tls) console.log(`TLS pin: ${groupHex(loadOrCreateTls(store.dataDir, cfg.listen.tls).pin)}`);
      return;
    }

    case "hook": {
      const sub = pos[0];
      if (sub === "manifest") {
        console.log(JSON.stringify(HEXOS_APP_BACKUP, null, 2));
        return;
      }
      if (sub === "pre-backup") {
        const r = await runBackup(cfg, store);
        console.log(`Snapshot ${r.id} (${human(r.size)})`);
        if (Object.values(r.targets).some((t) => t.status !== "ok")) process.exitCode = 2;
        return;
      }
      throw new Error('usage: vaultbuddy hook manifest | vaultbuddy hook pre-backup');
    }

    case "daemon":
    case "serve": {
      store.keyring();
      const ps = cfg.receiver.enabled ? new PeerServer(cfg, store) : null;
      if (ps) await ps.listen();
      const sched = cmd === "daemon" && cfg.sources.length ? startScheduler(cfg, store) : null;
      if (cmd === "daemon" && !cfg.sources.length) log.info("no sources configured — running as a receive-only buddy");
      if (cfg.dashboard.enabled) startDashboard(cfg, store, ps, sched ? sched.next : () => new Date(NaN));
      const stop = async () => {
        sched?.stop();
        await ps?.close();
        process.exit(0);
      };
      process.on("SIGINT", stop);
      process.on("SIGTERM", stop);
      return;
    }

    default:
      throw new Error(`unknown command "${cmd}". Try "vaultbuddy help".`);
  }
}

function finishRecover(store: Store, bundle: ReturnType<typeof openRecoveryBundle>, enc: string) {
  store.saveKeyring(bundle.keyring);
  store.update((s) => {
    for (const p of bundle.peers) if (!s.peers.some((x) => x.nodeId === p.nodeId)) s.peers.push(p);
  });
  void enc;
  console.log(`✓ Recovered node "${bundle.keyring.name}" (${bundle.keyring.nodeId}) with ${bundle.peers.length} buddy/buddies.`);
  console.log(`  Next: vaultbuddy snapshots   then   vaultbuddy restore latest --out ./restored`);
}

function printRecoveryKit(name: string, nodeId: string, code: string, fp: string) {
  const line = "═".repeat(64);
  console.log(`\n${line}
  VAULTBUDDY RECOVERY KIT — print this or put it somewhere that is NOT this NAS
${line}
  Node name:    ${name}
  Node ID:      ${nodeId}
  Key:          ${fp}

  Recovery code:
    ${code}

  If this NAS dies, on any machine run:
    vaultbuddy recover --buddy <buddy-url> --node-id ${nodeId} --code <recovery code>
  or, with a copy of a folder target (e.g. restored from HexOS Buddy Backup):
    vaultbuddy recover --folder <path> --code <recovery code>

  This code is shown ONCE and is never stored. Treat it like a master
  password: together with a copy of your snapshots it decrypts everything.
${line}\n`);
}

main().catch((e) => {
  log.error((e as Error).message);
  process.exit(1);
});

export type { Config };
