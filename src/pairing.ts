import { randomBytes } from "node:crypto";
import { sha256hex } from "./crypto.js";
import { encodeInvite } from "./peer/invite.js";
import type { Keyring, Store } from "./store.js";

export function parseSize(s: string): number {
  const m = s.trim().match(/^(\d+(?:\.\d+)?)\s*(b|kb|mb|gb|tb)?$/i);
  if (!m) throw new Error(`bad size "${s}" (try 500MB or 2GB)`);
  const mult = { b: 1, kb: 1024, mb: 1024 ** 2, gb: 1024 ** 3, tb: 1024 ** 4 }[(m[2] ?? "mb").toLowerCase() as "b"];
  return Math.round(parseFloat(m[1]) * mult);
}

export function issueInvite(
  store: Store,
  kr: Keyring,
  opts: { name: string; quotaBytes: number; url: string; hours: number; tlsPin?: string },
): string {
  const token = randomBytes(24).toString("base64url");
  store.update((s) => {
    s.invites = s.invites.filter((i) => !i.used && Date.parse(i.expiresAt) > Date.now());
    s.invites.push({
      tokenHash: sha256hex(token),
      name: opts.name,
      quotaBytes: opts.quotaBytes,
      expiresAt: new Date(Date.now() + opts.hours * 3600_000).toISOString(),
      used: false,
    });
  });
  return encodeInvite({
    u: opts.url,
    n: kr.nodeId,
    k: kr.identity.publicKey,
    t: token,
    name: kr.name,
    ...(opts.tlsPin ? { c: opts.tlsPin } : {}),
  });
}
