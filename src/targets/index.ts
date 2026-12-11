import { copyFile, mkdir, readdir, rename, rm, stat, writeFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import { join } from "node:path";
import type { TargetConfig } from "../config.js";
import type { Store, Keyring } from "../store.js";
import { PeerClient } from "../peer/client.js";
import { sealedRecoveryBundle } from "../keyring.js";
import { atomicWrite } from "../store.js";

export interface RemoteSnapshot { id: string; size: number; at?: string }

export interface Target {
  key: string;
  label: string;
  put(id: string, file: string, sha: string): Promise<void>;
  list(): Promise<RemoteSnapshot[]>;
  get(id: string, dest: string): Promise<void>;
  delete(id: string): Promise<void>;
  /** Make sure the (encrypted) recovery bundle is stored alongside the snapshots. */
  syncRecoveryBundle(): Promise<void>;
}

const README = `VaultBuddy encrypted snapshots
==============================

Every .vbk file here is an AES-256-GCM encrypted backup of a Bitwarden/Vaultwarden
vault, made by VaultBuddy. Nothing in this folder is readable without the owner's
VaultBuddy keyring or recovery code.

If this folder is part of a HexOS Buddy Backup (or any other offsite replication),
the snapshots are therefore encrypted twice: once by VaultBuddy, once by the NAS.

To restore on a fresh machine:
  vaultbuddy recover --folder <this folder> --code <RECOVERY-CODE>
  vaultbuddy restore latest --out ./restored
`;

class FolderTarget implements Target {
  readonly key: string;
  readonly label: string;
  private dir: string;
  constructor(private base: string, private store: Store, kr: Keyring) {
    this.dir = join(base, `${kr.name.replace(/[^A-Za-z0-9_-]/g, "_")}-${kr.nodeId}`);
    this.key = `folder:${base}`;
    this.label = `folder ${base}`;
  }
  private async ensure() {
    if (!existsSync(this.base)) throw new Error(`folder target ${this.base} does not exist (is the share mounted?)`);
    await mkdir(this.dir, { recursive: true, mode: 0o700 });
    const r = join(this.dir, "README.txt");
    if (!existsSync(r)) await writeFile(r, README);
  }
  async put(id: string, file: string) {
    await this.ensure();
    const tmp = join(this.dir, `.${id}.partial`);
    await copyFile(file, tmp);
    await rename(tmp, join(this.dir, `${id}.vbk`));
  }
  async list() {
    if (!existsSync(this.dir)) return [];
    const out: RemoteSnapshot[] = [];
    for (const f of await readdir(this.dir)) {
      if (!f.endsWith(".vbk")) continue;
      const s = await stat(join(this.dir, f));
      out.push({ id: f.slice(0, -4), size: s.size, at: s.mtime.toISOString() });
    }
    return out.sort((a, b) => a.id.localeCompare(b.id));
  }
  async get(id: string, dest: string) {
    await copyFile(join(this.dir, `${id}.vbk`), dest);
  }
  async delete(id: string) {
    await rm(join(this.dir, `${id}.vbk`), { force: true });
  }
  async syncRecoveryBundle() {
    await this.ensure();
    const { keyringEnc } = sealedRecoveryBundle(this.store);
    atomicWrite(join(this.dir, "recovery-bundle.enc"), keyringEnc);
  }
}

class BuddyTarget implements Target {
  readonly key: string;
  readonly label: string;
  private client: PeerClient;
  constructor(peerName: string, private store: Store, kr: Keyring) {
    const peer = store.state().peers.find((p) => p.name === peerName && p.sendTo);
    if (!peer) throw new Error(`no paired buddy named "${peerName}" (run "vaultbuddy peers")`);
    if (!peer.url) throw new Error(`buddy "${peerName}" has no URL`);
    this.client = new PeerClient(peer.url, kr, peer.publicKey, peer.tlsPin);
    this.key = `buddy:${peer.nodeId}`;
    this.label = `buddy ${peer.name}`;
  }
  async put(id: string, file: string, sha: string) {
    await this.client.upload(id, file, sha);
  }
  async list() {
    return (await this.client.list()).snapshots.map((s) => ({ id: s.id, size: s.size, at: s.receivedAt }));
  }
  async get(id: string, dest: string) {
    await this.client.download(id, dest);
  }
  async delete(id: string) {
    await this.client.delete(id);
  }
  async syncRecoveryBundle() {
    const { keyringEnc, authHash } = sealedRecoveryBundle(this.store);
    await this.client.putKeyring(keyringEnc, authHash);
  }
  info() {
    return this.client.list();
  }
}

export function makeTarget(t: TargetConfig, store: Store): Target {
  const kr = store.keyring();
  if (t.type === "folder") return new FolderTarget(t.path, store, kr);
  if (t.type === "buddy") return new BuddyTarget(t.peer, store, kr);
  throw new Error(`unknown target type ${(t as { type: string }).type}`);
}

/** Every place we might find our snapshots: configured targets plus any sendTo peer. */
export function allTargets(cfgTargets: TargetConfig[], store: Store): Target[] {
  const list: TargetConfig[] = [...cfgTargets];
  for (const p of store.state().peers.filter((p) => p.sendTo)) {
    if (!list.some((t) => t.type === "buddy" && t.peer === p.name)) list.push({ type: "buddy", peer: p.name });
  }
  return list.map((t) => makeTarget(t, store));
}
