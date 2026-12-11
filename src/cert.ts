/**
 * Optional self-signed TLS certificate for the buddy endpoint.
 * Buddies pin the sha256 of the certificate (invites carry it). Hostname is not trusted.
 */
import { createHash, generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { existsSync, mkdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { atomicWrite } from "./store.js";
import { log } from "./log.js";

export interface TlsMaterial {
  certPem: string;
  keyPem: string;
  /** sha256 of the certificate DER, lowercase hex. */
  pin: string;
}

export function normalizePin(s: string): string {
  return s.replace(/[^0-9a-fA-F]/g, "").toLowerCase();
}

export function groupHex(hex: string): string {
  return hex.toUpperCase().match(/.{1,4}/g)?.join("-") ?? hex;
}

export function loadOrCreateTls(dataDir: string, tls: true | { cert: string; key: string }): TlsMaterial {
  const dir = join(dataDir, "tls");
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  let material: TlsMaterial;
  if (typeof tls === "object") {
    material = { certPem: readFileSync(tls.cert, "utf8"), keyPem: readFileSync(tls.key, "utf8"), pin: "" };
    material.pin = pinOfPem(material.certPem);
  } else {
    const certPath = join(dir, "cert.pem");
    const keyPath = join(dir, "key.pem");
    if (!existsSync(certPath) || !existsSync(keyPath)) {
      material = createSelfSigned();
      atomicWrite(certPath, material.certPem);
      atomicWrite(keyPath, material.keyPem);
    } else {
      material = { certPem: readFileSync(certPath, "utf8"), keyPem: readFileSync(keyPath, "utf8"), pin: "" };
      material.pin = pinOfPem(material.certPem);
    }
  }
  const pinPath = join(dir, "pin");
  if (existsSync(pinPath)) {
    const prev = normalizePin(readFileSync(pinPath, "utf8"));
    if (prev && prev !== material.pin) {
      log.warn(`TLS certificate changed (pin was ${groupHex(prev)}, now ${groupHex(material.pin)}). Buddies must pair again.`);
    }
  }
  atomicWrite(pinPath, material.pin + "\n");
  return material;
}

export function createSelfSigned(): TlsMaterial {
  const { publicKey, privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const spki = publicKey.export({ type: "spki", format: "der" });
  const now = Date.now();
  const certDer = buildCert(spki, privateKey, new Date(now - 86_400_000), new Date(now + 10 * 365 * 86_400_000));
  return {
    certPem: toPem(certDer, "CERTIFICATE"),
    keyPem: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
    pin: createHash("sha256").update(certDer).digest("hex"),
  };
}

function pinOfPem(pem: string): string {
  const b64 = pem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
  return createHash("sha256").update(Buffer.from(b64, "base64")).digest("hex");
}

function toPem(der: Buffer, label: string): string {
  const b64 = der.toString("base64");
  const lines: string[] = [];
  for (let i = 0; i < b64.length; i += 64) lines.push(b64.slice(i, i + 64));
  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----\n`;
}

function derLen(n: number): Buffer {
  if (n < 128) return Buffer.from([n]);
  const bytes: number[] = [];
  let x = n;
  while (x > 0) {
    bytes.unshift(x & 0xff);
    x >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function tl(tag: number, content: Buffer): Buffer {
  return Buffer.concat([Buffer.from([tag]), derLen(content.length), content]);
}

function seq(...parts: Buffer[]): Buffer {
  return tl(0x30, Buffer.concat(parts));
}

function derInt(buf: Buffer): Buffer {
  let i = 0;
  while (i < buf.length - 1 && buf[i] === 0) i++;
  let body = buf.subarray(i);
  if (body[0] & 0x80) body = Buffer.concat([Buffer.from([0x00]), body]);
  return tl(0x02, body);
}

function base128(n: number): number[] {
  const out = [n & 0x7f];
  let x = n >> 7;
  while (x > 0) {
    out.unshift((x & 0x7f) | 0x80);
    x >>= 7;
  }
  return out;
}

function oid(parts: number[]): Buffer {
  const body = [40 * parts[0] + parts[1]];
  for (const p of parts.slice(2)) body.push(...base128(p));
  return tl(0x06, Buffer.from(body));
}

function genTime(d: Date): Buffer {
  const p = (n: number, w = 2) => n.toString().padStart(w, "0");
  const s = `${p(d.getUTCFullYear(), 4)}${p(d.getUTCMonth() + 1)}${p(d.getUTCDate())}${p(d.getUTCHours())}${p(d.getUTCMinutes())}${p(d.getUTCSeconds())}Z`;
  return tl(0x18, Buffer.from(s, "ascii"));
}

function dn(cn: string): Buffer {
  const atv = seq(oid([2, 5, 4, 3]), tl(0x0c, Buffer.from(cn, "utf8")));
  return seq(tl(0x31, atv));
}

function extension(id: number[], critical: boolean, value: Buffer): Buffer {
  const parts = [oid(id)];
  if (critical) parts.push(tl(0x01, Buffer.from([0xff])));
  parts.push(tl(0x04, value));
  return seq(...parts);
}

const NULL_DER = Buffer.from([0x05, 0x00]);

function buildCert(spki: Buffer, key: KeyObject, notBefore: Date, notAfter: Date): Buffer {
  const sha256Rsa = seq(oid([1, 2, 840, 113549, 1, 1, 11]), NULL_DER);
  const serial = derInt(Buffer.concat([Buffer.from([0x01]), Buffer.from(randomSerial())]));
  const san = seq(
    tl(0x82, Buffer.from("localhost", "ascii")),
    tl(0x82, Buffer.from("vaultbuddy", "ascii")),
    tl(0x87, Buffer.from([127, 0, 0, 1])),
  );
  const exts = seq(
    extension([2, 5, 29, 19], true, seq(tl(0x01, Buffer.from([0x00])))),
    extension([2, 5, 29, 15], true, tl(0x03, Buffer.from([0x05, 0xa0]))),
    extension([2, 5, 29, 37], false, seq(oid([1, 3, 6, 1, 5, 5, 7, 3, 1]))),
    extension([2, 5, 29, 17], false, san),
  );
  const tbs = seq(
    tl(0xa0, derInt(Buffer.from([2]))),
    serial,
    sha256Rsa,
    dn("VaultBuddy"),
    seq(genTime(notBefore), genTime(notAfter)),
    dn("VaultBuddy"),
    spki,
    tl(0xa3, exts),
  );
  const signature = sign("sha256", tbs, key);
  return seq(tbs, sha256Rsa, tl(0x03, Buffer.concat([Buffer.from([0x00]), signature])));
}

function randomSerial(): Buffer {
  const b = Buffer.alloc(8);
  b.writeBigUInt64BE(BigInt(Date.now()));
  return b;
}
