/**
 * Request/response signing between paired nodes.
 *
 * Every request carries an Ed25519 signature over
 *   "VB1\n" METHOD "\n" PATH "\n" TS "\n" NONCE "\n" SHA256(body)
 * from a key pinned at pairing time. JSON responses are signed back over
 *   "VB1-RESP\n" NONCE "\n" STATUS "\n" SHA256(body)
 * so a MITM can't forge listings even without TLS. Snapshot payloads are
 * AES-GCM authenticated end-to-end, so they need no extra signature.
 */
import { randomBytes } from "node:crypto";
import { signMessage, verifyMessage, sha256hex } from "../crypto.js";

export const MAX_SKEW_MS = 5 * 60 * 1000;

export const H = {
  node: "x-vb-node",
  ts: "x-vb-ts",
  nonce: "x-vb-nonce",
  sha: "x-vb-sha256",
  sig: "x-vb-sig",
} as const;

export function requestString(method: string, path: string, ts: string, nonce: string, bodySha: string) {
  return `VB1\n${method.toUpperCase()}\n${path}\n${ts}\n${nonce}\n${bodySha}`;
}

export function responseString(nonce: string, status: number, bodySha: string) {
  return `VB1-RESP\n${nonce}\n${status}\n${bodySha}`;
}

export function signRequest(
  nodeId: string,
  privateKey: string,
  method: string,
  path: string,
  bodySha = sha256hex(""),
): Record<string, string> {
  const ts = Date.now().toString();
  const nonce = randomBytes(16).toString("hex");
  return {
    [H.node]: nodeId,
    [H.ts]: ts,
    [H.nonce]: nonce,
    [H.sha]: bodySha,
    [H.sig]: signMessage(privateKey, requestString(method, path, ts, nonce, bodySha)),
  };
}

/** Simple replay cache: remembers nonces for the skew window. */
export class NonceCache {
  private seen = new Map<string, number>();
  check(nonce: string): boolean {
    const now = Date.now();
    if (this.seen.size > 10_000) {
      for (const [k, t] of this.seen) if (now - t > MAX_SKEW_MS * 2) this.seen.delete(k);
    }
    if (this.seen.has(nonce)) return false;
    this.seen.set(nonce, now);
    return true;
  }
}

export function verifyRequestSig(
  publicKey: string,
  method: string,
  path: string,
  headers: Record<string, string | string[] | undefined>,
): { ok: true; bodySha: string; nonce: string } | { ok: false; why: string } {
  const g = (k: string) => {
    const v = headers[k];
    return Array.isArray(v) ? v[0] : v;
  };
  const ts = g(H.ts), nonce = g(H.nonce), sha = g(H.sha), sig = g(H.sig);
  if (!ts || !nonce || !sha || !sig) return { ok: false, why: "missing auth headers" };
  if (!/^[0-9a-f]{64}$/.test(sha)) return { ok: false, why: "bad body hash header" };
  if (Math.abs(Date.now() - Number(ts)) > MAX_SKEW_MS) return { ok: false, why: "clock skew too large (check NTP on both NAS boxes)" };
  if (!verifyMessage(publicKey, requestString(method, path, ts, nonce, sha), sig)) return { ok: false, why: "bad signature" };
  return { ok: true, bodySha: sha, nonce };
}
