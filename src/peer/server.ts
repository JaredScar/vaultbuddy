/**
 * The "buddy" side: stores other people's encrypted snapshots.
 *
 * Guarantees the receiver gives its buddies:
 *  - Only paired nodes (pinned Ed25519 keys) can upload/list/download their own data.
 *  - Snapshots are immutable once stored (no overwrite).
 *  - Append-only window: snapshots younger than `appendOnlyDays` cannot be deleted,
 *    even by the owner — so ransomware on the sender's NAS can't wipe its offsite copies.
 *  - Quotas per buddy; uploads are hashed and checked against the signed hash.
 *  - Keyring history is kept, so a compromised sender can't brick disaster recovery
 *    by overwriting it.
 *
 * The receiver can never decrypt anything: it only sees sizes, ids and timestamps.
 */
import { createServer as createHttpServer, type IncomingMessage, type ServerResponse, type Server as HttpServer } from "node:http";
import { createServer as createHttpsServer, type Server as HttpsServer } from "node:https";
import { createHash, randomBytes } from "node:crypto";
import { createReadStream, createWriteStream, existsSync, mkdirSync, readFileSync, statSync } from "node:fs";
import { rename, rm, writeFile, readFile } from "node:fs/promises";
import { join } from "node:path";
import type { Config } from "../config.js";
import { Store, atomicWrite, type Peer } from "../store.js";
import { fromB64u, readHeader, sha256hex, signMessage, safeEqual, sha256 } from "../crypto.js";
import { H, NonceCache, responseString, verifyRequestSig } from "./auth.js";
import { RateLimiter } from "./ratelimit.js";
import { groupHex, loadOrCreateTls } from "../cert.js";
import { log } from "../log.js";

export const VERSION = "0.2.2";
const ID_RE = /^[A-Za-z0-9._-]{1,100}$/;

interface BuddySnapshot { id: string; size: number; sha256: string; receivedAt: string }
interface BuddyKeyring { at: string; authHash: string; file: string }
interface BuddyIndex { snapshots: BuddySnapshot[]; keyrings: BuddyKeyring[] }

class HttpError extends Error {
  constructor(readonly status: number, msg: string) {
    super(msg);
  }
}

export class PeerServer {
  private nonces = new NonceCache();
  private limits = new RateLimiter();
  private uploading = new Set<string>();
  private server?: HttpServer | HttpsServer;
  /** sha256 of the certificate presented on this endpoint, when TLS is on. */
  tlsPin?: string;

  constructor(private cfg: Config, private store: Store) {}

  // ---------- storage helpers ----------
  private dir(nodeId: string) {
    if (!ID_RE.test(nodeId)) throw new HttpError(400, "bad node id");
    const d = join(this.store.buddiesDir, nodeId);
    mkdirSync(join(d, "snapshots"), { recursive: true, mode: 0o700 });
    return d;
  }
  private index(nodeId: string): BuddyIndex {
    const p = join(this.dir(nodeId), "index.json");
    return existsSync(p) ? JSON.parse(readFileSync(p, "utf8")) : { snapshots: [], keyrings: [] };
  }
  private saveIndex(nodeId: string, idx: BuddyIndex) {
    atomicWrite(join(this.dir(nodeId), "index.json"), JSON.stringify(idx, null, 2));
  }
  usage(nodeId: string): number {
    const idx = this.index(nodeId);
    return idx.snapshots.reduce((a, s) => a + s.size, 0);
  }

  // ---------- response helpers ----------
  private sendJson(res: ServerResponse, status: number, body: unknown, nonce?: string) {
    const buf = Buffer.from(JSON.stringify(body));
    const headers: Record<string, string> = { "content-type": "application/json", "content-length": String(buf.length) };
    if (nonce) {
      const kr = this.store.keyring();
      headers[H.sig] = signMessage(kr.identity.privateKey, responseString(nonce, status, sha256hex(buf)));
    }
    res.writeHead(status, headers);
    res.end(buf);
  }

  private async readBody(req: IncomingMessage, limit = 1024 * 1024): Promise<Buffer> {
    const chunks: Buffer[] = [];
    let n = 0;
    for await (const c of req) {
      n += (c as Buffer).length;
      if (n > limit) throw new HttpError(413, "body too large");
      chunks.push(c as Buffer);
    }
    return Buffer.concat(chunks);
  }

  private authenticate(req: IncomingMessage, path: string): { peer: Peer; bodySha: string; nonce: string } {
    const nodeId = req.headers[H.node];
    if (typeof nodeId !== "string") throw new HttpError(401, "missing node id");
    const peer = this.store.state().peers.find((p) => p.nodeId === nodeId && p.receiveFrom);
    if (!peer) throw new HttpError(403, "unknown or unpaired node");
    const v = verifyRequestSig(peer.publicKey, req.method!, path, req.headers);
    if (!v.ok) throw new HttpError(401, v.why);
    if (!this.nonces.check(v.nonce)) throw new HttpError(401, "replayed request");
    return { peer, bodySha: v.bodySha, nonce: v.nonce };
  }

  // ---------- routes ----------
  async handle(req: IncomingMessage, res: ServerResponse) {
    const url = new URL(req.url ?? "/", "http://x");
    const path = url.pathname + url.search;
    const m = req.method ?? "GET";
    try {
      const ip = req.socket.remoteAddress ?? "unknown";
      const sensitive = url.pathname === "/v1/pair" || url.pathname === "/v1/recover";
      const base = this.cfg.receiver.rateLimitPerMinute;
      const limit = sensitive ? Math.min(10, base) : base;
      if (!this.limits.allow(`${ip} ${sensitive ? url.pathname : "api"}`, limit)) {
        const err = new HttpError(429, url.pathname === "/v1/recover" ? "too many recovery attempts, wait a minute" : "rate limit exceeded, wait a minute");
        throw err;
      }
      if (m === "GET" && url.pathname === "/v1/health") {
        const kr = this.store.keyring();
        return this.sendJson(res, 200, { ok: true, tool: "vaultbuddy", version: VERSION, nodeId: kr.nodeId, name: kr.name });
      }
      if (m === "POST" && url.pathname === "/v1/pair") return await this.pair(req, res, path);
      if (m === "POST" && url.pathname === "/v1/recover") return await this.recover(req, res);

      const auth = this.authenticate(req, path);
      const { peer, nonce } = auth;

      if (m === "GET" && url.pathname === "/v1/snapshots") {
        const idx = this.index(peer.nodeId);
        return this.sendJson(res, 200, {
          snapshots: idx.snapshots,
          usedBytes: this.usage(peer.nodeId),
          quotaBytes: peer.quotaBytes ?? this.cfg.receiver.defaultQuotaMB * 1024 * 1024,
          appendOnlyDays: this.cfg.receiver.appendOnlyDays,
          keyringStored: idx.keyrings.length > 0,
        }, nonce);
      }

      const sm = url.pathname.match(/^\/v1\/snapshots\/([^/]+)$/);
      if (sm) {
        const id = decodeURIComponent(sm[1]);
        if (!ID_RE.test(id)) throw new HttpError(400, "bad snapshot id");
        if (m === "PUT") return await this.upload(req, res, peer, id, auth.bodySha, nonce);
        if (m === "GET") return this.download(res, peer, id);
        if (m === "DELETE") return this.remove(res, peer, id, nonce);
      }
      if (m === "PUT" && url.pathname === "/v1/keyring") return await this.putKeyring(req, res, peer, auth.bodySha, nonce);

      throw new HttpError(404, "not found");
    } catch (e) {
      const status = e instanceof HttpError ? e.status : 500;
      if (status === 500) log.error("peer server:", e);
      else log.debug(`peer ${m} ${url.pathname} -> ${status} ${(e as Error).message}`);
      if (!res.headersSent) {
        if (status === 429) res.setHeader("retry-after", "60");
        this.sendJson(res, status, { error: (e as Error).message });
      }
      else res.destroy();
    }
  }

  private async pair(req: IncomingMessage, res: ServerResponse, path: string) {
    const body = await this.readBody(req, 16 * 1024);
    const j = JSON.parse(body.toString("utf8")) as { token: string; nodeId: string; name: string; publicKey: string; url?: string; expectNodeId?: string; expectKey?: string };
    if (!j.token || !j.nodeId || !j.publicKey || !ID_RE.test(j.nodeId)) throw new HttpError(400, "bad pairing request");
    // proof the joiner holds the private key it's registering
    const v = verifyRequestSig(j.publicKey, "POST", path, req.headers);
    if (!v.ok || v.bodySha !== sha256hex(body)) throw new HttpError(401, "pairing request not signed by the presented key");

    // The joiner tells us which node it thinks it's talking to; refuse (without burning the invite) if that isn't us.
    const me = this.store.keyring();
    if (j.expectNodeId !== me.nodeId || j.expectKey !== me.identity.publicKey) throw new HttpError(409, "this invite was not issued by this node");

    const tokenHash = sha256hex(j.token);
    let peerName = "";
    this.store.update((s) => {
      const inv = s.invites.find((i) => safeEqual(Buffer.from(i.tokenHash), Buffer.from(tokenHash)));
      if (!inv || inv.used || Date.parse(inv.expiresAt) < Date.now()) throw new HttpError(403, "invite is invalid, used, or expired");
      inv.used = true;
      peerName = inv.name;
      const existing = s.peers.find((p) => p.nodeId === j.nodeId);
      if (existing) {
        if (existing.publicKey !== j.publicKey) throw new HttpError(409, "node id already paired with a different key");
        existing.receiveFrom = true;
        existing.quotaBytes = inv.quotaBytes;
        if (j.url) existing.url ??= j.url;
      } else {
        s.peers.push({
          name: uniqueName(s.peers, inv.name),
          nodeId: j.nodeId,
          publicKey: j.publicKey,
          url: j.url,
          sendTo: false,
          receiveFrom: true,
          quotaBytes: inv.quotaBytes,
          pairedAt: new Date().toISOString(),
        });
      }
    });
    log.info(`paired with ${j.name} (${j.nodeId}) as "${peerName}" — they can now back up to this node`);
    const kr = this.store.keyring();
    this.sendJson(res, 200, { nodeId: kr.nodeId, name: kr.name, publicKey: kr.identity.publicKey }, v.nonce);
  }

  private async upload(req: IncomingMessage, res: ServerResponse, peer: Peer, id: string, bodySha: string, nonce: string) {
    const len = Number(req.headers["content-length"]);
    if (!Number.isFinite(len) || len <= 0) throw new HttpError(411, "content-length required");
    if (len > this.cfg.receiver.maxUploadMB * 1024 * 1024) throw new HttpError(413, "snapshot larger than this buddy's max upload size");
    const quota = peer.quotaBytes ?? this.cfg.receiver.defaultQuotaMB * 1024 * 1024;
    if (this.usage(peer.nodeId) + len > quota) throw new HttpError(507, "quota exceeded — prune old snapshots or ask your buddy for more space");
    const d = this.dir(peer.nodeId);
    const final = join(d, "snapshots", `${id}.vbk`);
    if (existsSync(final)) throw new HttpError(409, "snapshot already exists (snapshots are immutable)");
    if (this.uploading.has(peer.nodeId)) throw new HttpError(429, "an upload is already in progress");
    this.uploading.add(peer.nodeId);
    const tmp = join(d, `.upload-${randomBytes(6).toString("hex")}`);
    try {
      const hash = createHash("sha256");
      let n = 0;
      await new Promise<void>((resolve, reject) => {
        const out = createWriteStream(tmp, { mode: 0o600 });
        req.on("data", (c: Buffer) => {
          n += c.length;
          if (n > len) {
            req.destroy();
            reject(new HttpError(400, "body longer than content-length"));
            return;
          }
          hash.update(c);
        });
        req.pipe(out);
        out.on("finish", resolve);
        out.on("error", reject);
        req.on("error", reject);
      });
      const got = hash.digest("hex");
      if (n !== len || got !== bodySha) throw new HttpError(400, "upload hash mismatch");
      const { header } = await readHeader(tmp).catch(() => {
        throw new HttpError(400, "not a VaultBuddy snapshot");
      });
      if (header.nodeId !== peer.nodeId || header.snapshotId !== id) throw new HttpError(400, "snapshot header does not match uploader / id");
      await rename(tmp, final);
      const idx = this.index(peer.nodeId);
      idx.snapshots.push({ id, size: n, sha256: got, receivedAt: new Date().toISOString() });
      this.saveIndex(peer.nodeId, idx);
      log.info(`stored snapshot ${id} for ${peer.name} (${(n / 1024).toFixed(1)} KiB)`);
      this.sendJson(res, 201, { ok: true, id, size: n }, nonce);
    } finally {
      this.uploading.delete(peer.nodeId);
      await rm(tmp, { force: true });
    }
  }

  private download(res: ServerResponse, peer: Peer, id: string) {
    const p = join(this.dir(peer.nodeId), "snapshots", `${id}.vbk`);
    if (!existsSync(p)) throw new HttpError(404, "no such snapshot");
    res.writeHead(200, { "content-type": "application/octet-stream", "content-length": String(statSync(p).size) });
    createReadStream(p).pipe(res);
  }

  private remove(res: ServerResponse, peer: Peer, id: string, nonce: string) {
    const idx = this.index(peer.nodeId);
    const snap = idx.snapshots.find((s) => s.id === id);
    if (!snap) throw new HttpError(404, "no such snapshot");
    const ageDays = (Date.now() - Date.parse(snap.receivedAt)) / 86_400_000;
    if (ageDays < this.cfg.receiver.appendOnlyDays) {
      throw new HttpError(423, `snapshot is inside the ${this.cfg.receiver.appendOnlyDays}-day append-only window`);
    }
    rm(join(this.dir(peer.nodeId), "snapshots", `${id}.vbk`), { force: true }).catch(() => {});
    idx.snapshots = idx.snapshots.filter((s) => s.id !== id);
    this.saveIndex(peer.nodeId, idx);
    log.info(`deleted snapshot ${id} for ${peer.name}`);
    this.sendJson(res, 200, { ok: true }, nonce);
  }

  private async putKeyring(req: IncomingMessage, res: ServerResponse, peer: Peer, bodySha: string, nonce: string) {
    const body = await this.readBody(req, 64 * 1024);
    if (sha256hex(body) !== bodySha) throw new HttpError(400, "body hash mismatch");
    const j = JSON.parse(body.toString("utf8")) as { keyringEnc: string; recoveryAuthHash: string };
    if (!j.keyringEnc || !/^[0-9a-f]{64}$/.test(j.recoveryAuthHash)) throw new HttpError(400, "bad keyring upload");
    const idx = this.index(peer.nodeId);
    const last = idx.keyrings[idx.keyrings.length - 1];
    const d = this.dir(peer.nodeId);
    if (last && last.authHash === j.recoveryAuthHash && (await readFile(join(d, last.file), "utf8")) === j.keyringEnc) {
      return this.sendJson(res, 200, { ok: true, unchanged: true }, nonce);
    }
    if (idx.keyrings.length >= 20) throw new HttpError(429, "too many keyring versions stored");
    const file = `keyring-${Date.now()}.enc`;
    await writeFile(join(d, file), j.keyringEnc, { mode: 0o600 });
    idx.keyrings.push({ at: new Date().toISOString(), authHash: j.recoveryAuthHash, file });
    this.saveIndex(peer.nodeId, idx);
    this.sendJson(res, 200, { ok: true }, nonce);
  }

  /**
   * Disaster recovery: the sender's NAS is gone. They prove knowledge of their
   * recovery code (via an HKDF-derived auth token) and get back the *encrypted*
   * keyring, which only that same recovery code can open.
   */
  private async recover(req: IncomingMessage, res: ServerResponse) {
    const j = JSON.parse((await this.readBody(req, 4096)).toString("utf8")) as { nodeId: string; authToken: string };
    if (!j.nodeId || !ID_RE.test(j.nodeId) || !j.authToken) throw new HttpError(400, "bad request");
    const peer = this.store.state().peers.find((p) => p.nodeId === j.nodeId && p.receiveFrom);
    if (!peer) throw new HttpError(403, "recovery failed");
    const presented = sha256(fromB64u(j.authToken));
    const idx = this.index(peer.nodeId);
    const match = [...idx.keyrings].reverse().find((k) => safeEqual(Buffer.from(k.authHash, "hex"), presented));
    if (!match) throw new HttpError(403, "recovery failed");
    log.warn(`recovery keyring handed out for ${peer.name} (${peer.nodeId})`);
    const keyringEnc = await readFile(join(this.dir(peer.nodeId), match.file), "utf8");
    const kr = this.store.keyring();
    this.sendJson(res, 200, { keyringEnc, buddy: { nodeId: kr.nodeId, name: kr.name, publicKey: kr.identity.publicKey }, yourName: peer.name });
  }

  listen(): Promise<void> {
    const handler = (req: IncomingMessage, res: ServerResponse) => void this.handle(req, res);
    if (this.cfg.listen.tls) {
      const mat = loadOrCreateTls(this.store.dataDir, this.cfg.listen.tls);
      this.tlsPin = mat.pin;
      this.server = createHttpsServer({ cert: mat.certPem, key: mat.keyPem }, handler);
      log.info(`TLS certificate pin ${groupHex(mat.pin)}`);
      if (this.cfg.listen.publicUrl?.startsWith("http://")) {
        log.warn(`listen.tls is on but publicUrl is ${this.cfg.listen.publicUrl} — buddies will not use TLS until that URL is https`);
      }
    } else {
      this.server = createHttpServer(handler);
    }
    this.server.requestTimeout = 0; // large uploads over slow home uplinks
    this.server.headersTimeout = 30_000;
    return new Promise((resolve) =>
      this.server!.listen(this.cfg.listen.port, this.cfg.listen.host, () => {
        log.info(`buddy endpoint listening on ${this.cfg.listen.host}:${this.cfg.listen.port}${this.tlsPin ? " (tls)" : ""}`);
        resolve();
      }),
    );
  }

  close(): Promise<void> {
    return new Promise((r) => (this.server ? this.server.close(() => r()) : r()));
  }

  /** For dashboard: what we store for whom. */
  hosted(): { peer: Peer; used: number; count: number; newest?: string }[] {
    return this.store
      .state()
      .peers.filter((p) => p.receiveFrom)
      .map((peer) => {
        const idx = this.index(peer.nodeId);
        return { peer, used: this.usage(peer.nodeId), count: idx.snapshots.length, newest: idx.snapshots.at(-1)?.receivedAt };
      });
  }
}

function uniqueName(peers: Peer[], name: string) {
  let n = name, i = 2;
  while (peers.some((p) => p.name === n)) n = `${name}-${i++}`;
  return n;
}
