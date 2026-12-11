export interface InvitePayload {
  /** URL the inviter's node is reachable at (Tailscale/WireGuard IP, DDNS + port, reverse proxy...). */
  u: string;
  /** Inviter node id + public key — pinned by the joiner. */
  n: string;
  k: string;
  /** One-time token. */
  t: string;
  /** Inviter display name. */
  name: string;
  /** sha256 of the inviter's TLS certificate, when the buddy endpoint is HTTPS. */
  c?: string;
}

export function encodeInvite(p: InvitePayload): string {
  return "vb1." + Buffer.from(JSON.stringify(p)).toString("base64url");
}

export function decodeInvite(s: string): InvitePayload {
  const m = s.trim().match(/^vb1\.([A-Za-z0-9_-]+)$/);
  if (!m) throw new Error("not a VaultBuddy invite (expected vb1.…)");
  const p = JSON.parse(Buffer.from(m[1], "base64url").toString("utf8")) as InvitePayload;
  if (!p.u || !p.n || !p.k || !p.t) throw new Error("invite is missing fields");
  if (p.c) {
    const pin = p.c.replace(/[^0-9a-fA-F]/g, "").toLowerCase();
    if (pin.length !== 64) throw new Error("invite has a bad TLS pin");
    p.c = pin;
  }
  return p;
}
