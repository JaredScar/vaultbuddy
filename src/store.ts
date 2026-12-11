import { mkdirSync, readFileSync, writeFileSync, renameSync, existsSync, chmodSync } from "node:fs";
import { join } from "node:path";
import type { Identity } from "./crypto.js";

/** Everything needed to read and send your backups. Never leaves this machine unencrypted. */
export interface Keyring {
  v: 1;
  nodeId: string;
  name: string;
  identity: Identity;
  dataKey: string; // base64url, 32 bytes
  /** Password used for Bitwarden "password protected" exports, so restores import into ANY account. */
  exportPassword: string;
  /** Derived from the recovery code (which itself is never stored). */
  recovery: { wrapKey: string; authHash: string };
  createdAt: string;
}

export interface Peer {
  name: string;
  nodeId: string;
  publicKey: string;
  /** URL we use to reach them (only needed if we send backups to them). */
  url?: string;
  /** We push our snapshots to this peer. */
  sendTo: boolean;
  /** This peer stores its snapshots on us. */
  receiveFrom: boolean;
  /** Bytes we let them store on us. */
  quotaBytes?: number;
  pairedAt: string;
  /** sha256 hex of the buddy's TLS certificate, when their URL is HTTPS with a pinned cert. */
  tlsPin?: string;
}

export interface Invite {
  tokenHash: string; // hex sha256 of invite token
  name: string;
  quotaBytes: number;
  expiresAt: string;
  used: boolean;
}

export type TargetResult = { status: "ok" | "failed"; at: string; error?: string };

export interface SnapshotRecord {
  id: string;
  createdAt: string;
  size: number;
  sha256: string;
  sources: { name: string; type: string; items?: number; files: number }[];
  targets: Record<string, TargetResult>;
  verifiedAt?: string;
}

export interface TargetHealth {
  at: string;
  target: string;
  kind: "backup" | "verify";
  ok: boolean;
  message: string;
}

export interface State {
  v: 1;
  peers: Peer[];
  invites: Invite[];
  snapshots: SnapshotRecord[];
  /** sha256 of the last recovery bundle plaintext we sealed, so we only re-upload on change. */
  recoveryBundleSha?: string;
  lastRun?: { at: string; ok: boolean; message: string };
  lastVerify?: { at: string; ok: boolean; message: string };
  /** Recent per-target backup and restore-test results. */
  health?: TargetHealth[];
}

export function atomicWrite(path: string, data: string | Buffer, mode = 0o600) {
  const tmp = `${path}.tmp-${process.pid}`;
  writeFileSync(tmp, data, { mode });
  renameSync(tmp, path);
  try {
    chmodSync(path, mode);
  } catch {
    /* windows / odd filesystems */
  }
}

export class Store {
  constructor(readonly dataDir: string) {
    mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  }

  get keyringPath() {
    return join(this.dataDir, "keyring.json");
  }
  get keyringEncPath() {
    return join(this.dataDir, "keyring.enc");
  }
  get statePath() {
    return join(this.dataDir, "state.json");
  }
  get buddiesDir() {
    return join(this.dataDir, "buddies");
  }

  hasKeyring() {
    return existsSync(this.keyringPath);
  }

  keyring(): Keyring {
    if (!this.hasKeyring()) throw new Error(`No keyring in ${this.dataDir}. Run "vaultbuddy init" (or "vaultbuddy recover").`);
    return JSON.parse(readFileSync(this.keyringPath, "utf8"));
  }

  saveKeyring(k: Keyring) {
    atomicWrite(this.keyringPath, JSON.stringify(k, null, 2));
  }

  state(): State {
    if (!existsSync(this.statePath)) return { v: 1, peers: [], invites: [], snapshots: [] };
    return JSON.parse(readFileSync(this.statePath, "utf8"));
  }

  saveState(s: State) {
    atomicWrite(this.statePath, JSON.stringify(s, null, 2));
  }

  update(fn: (s: State) => void): State {
    const s = this.state();
    fn(s);
    this.saveState(s);
    return s;
  }
}
