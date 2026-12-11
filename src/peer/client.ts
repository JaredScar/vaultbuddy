import { request as httpReq } from "node:http";
import { Agent, request as httpsReq } from "node:https";
import type { TLSSocket } from "node:tls";
import { isIP } from "node:net";
import { createReadStream, createWriteStream, statSync } from "node:fs";
import { rm } from "node:fs/promises";
import type { Keyring } from "../store.js";
import { b64u, sha256, sha256File, sha256hex, verifyMessage } from "../crypto.js";
import { normalizePin } from "../cert.js";
import { H, responseString, signRequest } from "./auth.js";
import { decodeInvite } from "./invite.js";

interface RawResponse { status: number; headers: Record<string, string | string[] | undefined>; body: Buffer }

function raw(
  url: string,
  method: string,
  headers: Record<string, string>,
  body?: Buffer | { file: string; size: number },
  saveTo?: string,
  timeoutMs = 120_000,
  tlsPin?: string,
): Promise<RawResponse> {
  const u = new URL(url);
  const fn = u.protocol === "https:" ? httpsReq : httpReq;
  const pin = u.protocol === "https:" && tlsPin ? normalizePin(tlsPin) : undefined;
  if (u.protocol === "https:" && tlsPin && pin?.length !== 64) return Promise.reject(new Error("TLS pin must be the sha256 of the buddy's certificate"));
  const agent = pin ? new Agent({ rejectUnauthorized: false, keepAlive: false }) : undefined;
  return new Promise((resolve, reject) => {
    let settled = false;
    const fail = (e: Error) => {
      if (settled) return;
      settled = true;
      agent?.destroy();
      reject(e);
    };
    const ok = (r: RawResponse) => {
      if (settled) return;
      settled = true;
      agent?.destroy();
      resolve(r);
    };
    const req = fn(
      u,
      {
        method,
        headers: {
          ...headers,
          ...(body ? { "content-length": String(Buffer.isBuffer(body) ? body.length : body.size) } : {}),
        },
        timeout: timeoutMs,
        ...(u.protocol === "https:" && !isIP(u.hostname) ? { servername: u.hostname } : {}),
        ...(pin
          ? { rejectUnauthorized: false, checkServerIdentity: () => undefined, agent }
          : {}),
      },
      (res) => {
        if (settled) {
          res.resume();
          return;
        }
        if (saveTo && res.statusCode === 200) {
          const out = createWriteStream(saveTo, { mode: 0o600 });
          res.pipe(out);
          out.on("finish", () => ok({ status: 200, headers: res.headers, body: Buffer.alloc(0) }));
          out.on("error", fail);
          res.on("error", fail);
          return;
        }
        const chunks: Buffer[] = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () => ok({ status: res.statusCode ?? 0, headers: res.headers, body: Buffer.concat(chunks) }));
        res.on("error", fail);
      },
    );
    const send = () => {
      if (!body) req.end();
      else if (Buffer.isBuffer(body)) req.end(body);
      else createReadStream(body.file).pipe(req);
    };
    req.on("timeout", () => req.destroy(new Error(`timeout talking to ${u.host}`)));
    req.on("error", fail);
    if (pin) {
      let sent = false;
      req.on("socket", (socket) => {
        const verify = () => {
          if (sent) return;
          const der = (socket as TLSSocket).getPeerCertificate?.()?.raw as Buffer | undefined;
          const got = der?.length ? sha256(der).toString("hex") : "";
          if (got !== pin) {
            req.destroy(new Error("TLS certificate pin mismatch — refusing to send"));
            return;
          }
          sent = true;
          send();
        };
        const tls = socket as TLSSocket;
        // The socket event can run after the protocol is negotiated and before
        // the peer certificate is readable. `authorized` stays false for a
        // self-signed cert, so the certificate itself is the ready signal.
        if (tls.getPeerCertificate?.()?.raw?.length) verify();
        else tls.once("secureConnect", verify);
      });
    } else send();
  });
}

export class PeerError extends Error {
  constructor(readonly status: number, msg: string) {
    super(msg);
  }
}

export class PeerClient {
  constructor(
    readonly baseUrl: string,
    private keyring: Keyring,
    /** Pinned public key of the buddy — used to verify signed JSON responses. */
    private peerPublicKey: string,
    /** Pinned sha256 of the buddy TLS certificate, for a self-signed HTTPS endpoint. */
    private tlsPin?: string,
  ) {}

  private url(path: string) {
    return this.baseUrl.replace(/\/+$/, "") + path;
  }

  private async call<T>(
    method: string,
    path: string,
    opts: { json?: unknown; file?: string; fileSha?: string; saveTo?: string; timeoutMs?: number } = {},
  ): Promise<T> {
    let body: Buffer | { file: string; size: number } | undefined;
    let bodySha = sha256hex("");
    const headers: Record<string, string> = {};
    if (opts.json !== undefined) {
      body = Buffer.from(JSON.stringify(opts.json));
      bodySha = sha256hex(body);
      headers["content-type"] = "application/json";
    } else if (opts.file) {
      body = { file: opts.file, size: statSync(opts.file).size };
      bodySha = opts.fileSha ?? (await sha256File(opts.file));
      headers["content-type"] = "application/octet-stream";
    }
    const signed = signRequest(this.keyring.nodeId, this.keyring.identity.privateKey, method, path, bodySha);
    const res = await raw(this.url(path), method, { ...headers, ...signed }, body, opts.saveTo, opts.timeoutMs, this.tlsPin);
    if (opts.saveTo && res.status === 200) return undefined as T;
    if (opts.saveTo) await rm(opts.saveTo, { force: true });

    // Verify the buddy signed this exact response to this exact request.
    const sig = res.headers[H.sig];
    if (typeof sig !== "string" || !verifyMessage(this.peerPublicKey, responseString(signed[H.nonce], res.status, sha256hex(res.body)), sig)) {
      throw new PeerError(res.status || 502, `response from ${this.baseUrl} failed signature check (status ${res.status})`);
    }
    const parsed = res.body.length ? JSON.parse(res.body.toString("utf8")) : {};
    if (res.status >= 400) throw new PeerError(res.status, parsed.error ?? `HTTP ${res.status}`);
    return parsed as T;
  }

  list() {
    return this.call<{
      snapshots: { id: string; size: number; sha256: string; receivedAt: string }[];
      usedBytes: number;
      quotaBytes: number;
      appendOnlyDays: number;
      keyringStored: boolean;
    }>("GET", "/v1/snapshots");
  }

  upload(id: string, file: string, fileSha: string) {
    return this.call<{ ok: boolean; size: number }>("PUT", `/v1/snapshots/${encodeURIComponent(id)}`, { file, fileSha, timeoutMs: 6 * 3600_000 });
  }

  download(id: string, saveTo: string) {
    return this.call<void>("GET", `/v1/snapshots/${encodeURIComponent(id)}`, { saveTo, timeoutMs: 6 * 3600_000 });
  }

  delete(id: string) {
    return this.call<{ ok: boolean }>("DELETE", `/v1/snapshots/${encodeURIComponent(id)}`);
  }

  putKeyring(keyringEnc: string, recoveryAuthHash: string) {
    return this.call<{ ok: boolean; unchanged?: boolean }>("PUT", "/v1/keyring", { json: { keyringEnc, recoveryAuthHash } });
  }
}

/** Joiner side of pairing. Returns the buddy's verified identity. */
export async function pairWithInvite(invite: string, kr: Keyring, myUrl?: string) {
  const inv = decodeInvite(invite);
  const body = Buffer.from(JSON.stringify({ token: inv.t, nodeId: kr.nodeId, name: kr.name, publicKey: kr.identity.publicKey, url: myUrl, expectNodeId: inv.n, expectKey: inv.k }));
  const signed = signRequest(kr.nodeId, kr.identity.privateKey, "POST", "/v1/pair", sha256hex(body));
  const res = await raw(inv.u.replace(/\/+$/, "") + "/v1/pair", "POST", { "content-type": "application/json", ...signed }, body, undefined, 120_000, inv.c);
  const sig = res.headers[H.sig];
  if (typeof sig !== "string" || !verifyMessage(inv.k, responseString(signed[H.nonce], res.status, sha256hex(res.body)), sig)) {
    throw new Error(`pairing response was not signed by the key in the invite — wrong URL or someone in the middle (HTTP ${res.status}: ${res.body.toString().slice(0, 200)})`);
  }
  const j = JSON.parse(res.body.toString("utf8"));
  if (res.status !== 200) throw new Error(j.error ?? `pairing failed (HTTP ${res.status})`);
  if (j.publicKey !== inv.k || j.nodeId !== inv.n) throw new Error("buddy identity does not match invite");
  return { url: inv.u, nodeId: inv.n, publicKey: inv.k, name: j.name as string, tlsPin: inv.c };
}

/** Disaster recovery: fetch our encrypted keyring from a buddy using the recovery auth token. */
export async function fetchRecoveryKeyring(buddyUrl: string, nodeId: string, authToken: Buffer, tlsPin?: string) {
  const body = Buffer.from(JSON.stringify({ nodeId, authToken: b64u(authToken) }));
  const res = await raw(buddyUrl.replace(/\/+$/, "") + "/v1/recover", "POST", { "content-type": "application/json" }, body, undefined, 120_000, tlsPin);
  const j = JSON.parse(res.body.toString("utf8") || "{}");
  if (res.status !== 200) throw new Error(j.error ?? `recovery failed (HTTP ${res.status})`);
  return j as { keyringEnc: string; buddy: { nodeId: string; name: string; publicKey: string }; yourName: string };
}
