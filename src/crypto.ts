/**
 * Cryptographic primitives for VaultBuddy.
 *
 * Everything here uses node:crypto only — no third-party crypto.
 *
 *  - Identity:    Ed25519 keypair per node; signs every peer request.
 *  - Data key:    32 random bytes; wraps a fresh per-snapshot file key.
 *  - Snapshots:   chunked AES-256-GCM ("STREAM"-style) so large Vaultwarden
 *                 attachment sets never need to sit in memory, with the header
 *                 bound into every chunk and a final-chunk flag that detects
 *                 truncation.
 *  - Recovery:    a 256-bit recovery code -> HKDF -> (wrapKey, authToken).
 *                 wrapKey encrypts the keyring; sha256(authToken) lets a buddy
 *                 hand the encrypted keyring back after a disaster without
 *                 ever being able to read it.
 */
import {
  createCipheriv,
  createDecipheriv,
  createHash,
  generateKeyPairSync,
  hkdfSync,
  randomBytes,
  sign,
  verify,
  createPrivateKey,
  createPublicKey,
  timingSafeEqual,
  type KeyObject,
} from "node:crypto";
import { createReadStream, createWriteStream } from "node:fs";
import { open } from "node:fs/promises";

export const MAGIC = Buffer.from("VBK1");
export const CHUNK_SIZE = 64 * 1024;

// ---------- encoding helpers ----------
export const b64u = (b: Buffer | Uint8Array) => Buffer.from(b).toString("base64url");
export const fromB64u = (s: string) => Buffer.from(s, "base64url");
export const sha256 = (b: Buffer | string) => createHash("sha256").update(b).digest();
export const sha256hex = (b: Buffer | string) => createHash("sha256").update(b).digest("hex");

export function safeEqual(a: Buffer, b: Buffer): boolean {
  return a.length === b.length && timingSafeEqual(a, b);
}

export async function sha256File(path: string): Promise<string> {
  const h = createHash("sha256");
  for await (const chunk of createReadStream(path)) h.update(chunk as Buffer);
  return h.digest("hex");
}

// ---------- identity (Ed25519) ----------
export interface Identity {
  publicKey: string; // base64url SPKI DER
  privateKey: string; // base64url PKCS8 DER
}

export function generateIdentity(): Identity {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    publicKey: b64u(publicKey.export({ type: "spki", format: "der" })),
    privateKey: b64u(privateKey.export({ type: "pkcs8", format: "der" })),
  };
}

const pubCache = new Map<string, KeyObject>();
function pubKey(spki: string): KeyObject {
  let k = pubCache.get(spki);
  if (!k) {
    k = createPublicKey({ key: fromB64u(spki), format: "der", type: "spki" });
    pubCache.set(spki, k);
  }
  return k;
}

export function signMessage(privateKey: string, msg: Buffer | string): string {
  const key = createPrivateKey({ key: fromB64u(privateKey), format: "der", type: "pkcs8" });
  return b64u(sign(null, Buffer.from(msg), key));
}

export function verifyMessage(publicKey: string, msg: Buffer | string, sig: string): boolean {
  try {
    return verify(null, Buffer.from(msg), pubKey(publicKey), fromB64u(sig));
  } catch {
    return false;
  }
}

/** Short human-comparable fingerprint of a public key, e.g. "3F9A-12CE-88B0-7D41". */
export function fingerprint(publicKey: string): string {
  const hex = sha256(fromB64u(publicKey)).subarray(0, 8).toString("hex").toUpperCase();
  return hex.match(/.{4}/g)!.join("-");
}

// ---------- small AEAD helpers ----------
export function seal(key: Buffer, plaintext: Buffer, aad?: Buffer): Buffer {
  const nonce = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", key, nonce);
  if (aad) c.setAAD(aad);
  const ct = Buffer.concat([c.update(plaintext), c.final()]);
  return Buffer.concat([nonce, ct, c.getAuthTag()]);
}

export function open_(key: Buffer, sealed: Buffer, aad?: Buffer): Buffer {
  if (sealed.length < 28) throw new Error("ciphertext too short");
  const nonce = sealed.subarray(0, 12);
  const tag = sealed.subarray(sealed.length - 16);
  const ct = sealed.subarray(12, sealed.length - 16);
  const d = createDecipheriv("aes-256-gcm", key, nonce);
  if (aad) d.setAAD(aad);
  d.setAuthTag(tag);
  return Buffer.concat([d.update(ct), d.final()]);
}
export { open_ as unseal };

// ---------- recovery code ----------
const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

export function generateRecoveryCode(): string {
  // 32 random bytes -> 52 base32 chars, grouped in 4s for transcription.
  const bytes = randomBytes(32);
  let bits = 0, value = 0, out = "";
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += CROCKFORD[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += CROCKFORD[(value << (5 - bits)) & 31];
  return out.match(/.{1,4}/g)!.join("-");
}

export function normalizeRecoveryCode(code: string): string {
  return code
    .toUpperCase()
    .replace(/[^0-9A-Z]/g, "")
    .replace(/O/g, "0")
    .replace(/[IL]/g, "1");
}

export function deriveRecoveryKeys(code: string): { wrapKey: Buffer; authToken: Buffer } {
  const ikm = Buffer.from(normalizeRecoveryCode(code), "utf8");
  if (ikm.length < 50) throw new Error("recovery code looks incomplete");
  const salt = Buffer.from("vaultbuddy/recovery/v1");
  const wrapKey = Buffer.from(hkdfSync("sha256", ikm, salt, "wrap", 32));
  const authToken = Buffer.from(hkdfSync("sha256", ikm, salt, "auth", 32));
  return { wrapKey, authToken };
}

// ---------- snapshot file encryption (chunked AES-256-GCM) ----------
export interface SnapshotHeader {
  v: 1;
  snapshotId: string;
  nodeId: string;
  createdAt: string;
  chunkSize: number;
  noncePrefix: string; // base64url, 8 bytes
  wrappedKey: string; // base64url, file key sealed under data key (aad = snapshotId)
}

function chunkNonce(prefix: Buffer, counter: number): Buffer {
  const n = Buffer.alloc(12);
  prefix.copy(n, 0);
  n.writeUInt32BE(counter, 8);
  return n;
}

function chunkAad(headerHash: Buffer, counter: number, final: boolean): Buffer {
  const a = Buffer.alloc(headerHash.length + 5);
  headerHash.copy(a, 0);
  a.writeUInt32BE(counter, headerHash.length);
  a[headerHash.length + 4] = final ? 1 : 0;
  return a;
}

/**
 * Encrypt `inPath` into `outPath`.
 * Layout: MAGIC | u32 headerLen | headerJSON | { u32 len | ct+tag }*
 */
export async function encryptFile(
  inPath: string,
  outPath: string,
  dataKey: Buffer,
  meta: { snapshotId: string; nodeId: string; createdAt: string },
): Promise<void> {
  const fileKey = randomBytes(32);
  const noncePrefix = randomBytes(8);
  const header: SnapshotHeader = {
    v: 1,
    ...meta,
    chunkSize: CHUNK_SIZE,
    noncePrefix: b64u(noncePrefix),
    wrappedKey: b64u(seal(dataKey, fileKey, Buffer.from(meta.snapshotId))),
  };
  const headerBuf = Buffer.from(JSON.stringify(header));
  const headerHash = sha256(headerBuf);

  const fin = await open(inPath, "r");
  const out = createWriteStream(outPath, { mode: 0o600 });
  const write = (b: Buffer) =>
    new Promise<void>((res, rej) => (out.write(b, (e) => (e ? rej(e) : res()))));
  try {
    const len = Buffer.alloc(4);
    len.writeUInt32BE(headerBuf.length);
    await write(Buffer.concat([MAGIC, len, headerBuf]));

    const { size } = await fin.stat();
    let offset = 0, counter = 0;
    const buf = Buffer.alloc(CHUNK_SIZE);
    do {
      const { bytesRead } = await fin.read(buf, 0, CHUNK_SIZE, offset);
      offset += bytesRead;
      const final = offset >= size;
      const c = createCipheriv("aes-256-gcm", fileKey, chunkNonce(noncePrefix, counter));
      c.setAAD(chunkAad(headerHash, counter, final));
      const ct = Buffer.concat([c.update(buf.subarray(0, bytesRead)), c.final(), c.getAuthTag()]);
      const l = Buffer.alloc(4);
      l.writeUInt32BE(ct.length);
      await write(Buffer.concat([l, ct]));
      counter++;
      if (final) break;
    } while (true);
  } finally {
    await fin.close();
    await new Promise<void>((res, rej) => out.end((e?: Error | null) => (e ? rej(e) : res())));
    fileKey.fill(0);
  }
}

export async function readHeader(path: string): Promise<{ header: SnapshotHeader; bodyOffset: number; headerBuf: Buffer }> {
  const fh = await open(path, "r");
  try {
    const pre = Buffer.alloc(8);
    await fh.read(pre, 0, 8, 0);
    if (!pre.subarray(0, 4).equals(MAGIC)) throw new Error("not a VaultBuddy snapshot (bad magic)");
    const hl = pre.readUInt32BE(4);
    if (hl > 64 * 1024) throw new Error("header too large");
    const headerBuf = Buffer.alloc(hl);
    await fh.read(headerBuf, 0, hl, 8);
    return { header: JSON.parse(headerBuf.toString("utf8")), bodyOffset: 8 + hl, headerBuf };
  } finally {
    await fh.close();
  }
}

export async function decryptFile(inPath: string, outPath: string, dataKey: Buffer): Promise<SnapshotHeader> {
  const { header, bodyOffset, headerBuf } = await readHeader(inPath);
  if (header.v !== 1) throw new Error(`unsupported snapshot version ${header.v}`);
  const headerHash = sha256(headerBuf);
  const fileKey = open_(dataKey, fromB64u(header.wrappedKey), Buffer.from(header.snapshotId));
  const prefix = fromB64u(header.noncePrefix);

  const fh = await open(inPath, "r");
  const out = createWriteStream(outPath, { mode: 0o600 });
  const write = (b: Buffer) =>
    new Promise<void>((res, rej) => (out.write(b, (e) => (e ? rej(e) : res()))));
  try {
    const { size } = await fh.stat();
    let offset = bodyOffset, counter = 0, sawFinal = false;
    const lenBuf = Buffer.alloc(4);
    while (offset < size) {
      if (sawFinal) throw new Error("data after final chunk");
      await fh.read(lenBuf, 0, 4, offset);
      const len = lenBuf.readUInt32BE(0);
      if (len < 16 || len > header.chunkSize + 16) throw new Error("corrupt chunk length");
      const chunk = Buffer.alloc(len);
      const { bytesRead } = await fh.read(chunk, 0, len, offset + 4);
      if (bytesRead !== len) throw new Error("truncated chunk");
      offset += 4 + len;
      const final = offset >= size;
      const d = createDecipheriv("aes-256-gcm", fileKey, chunkNonce(prefix, counter));
      d.setAAD(chunkAad(headerHash, counter, final));
      d.setAuthTag(chunk.subarray(len - 16));
      await write(Buffer.concat([d.update(chunk.subarray(0, len - 16)), d.final()]));
      counter++;
      sawFinal = final;
    }
    if (!sawFinal) throw new Error("snapshot is truncated (no final chunk)");
    return header;
  } finally {
    await fh.close();
    await new Promise<void>((res) => out.end(() => res()));
    fileKey.fill(0);
  }
}

export function randomId(bytes = 6): string {
  return randomBytes(bytes).toString("hex");
}
