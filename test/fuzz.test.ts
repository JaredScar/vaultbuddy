import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { randomBytes } from "node:crypto";
import { decryptFile, encryptFile, CHUNK_SIZE } from "../src/crypto.js";

const dir = mkdtempSync(join(tmpdir(), "vb-fuzz-"));
const key = randomBytes(32);
const meta = { snapshotId: "fuzz", nodeId: "n", createdAt: new Date().toISOString() };

test("fuzz: random inputs never decrypt", async () => {
  const sizes = [0, 1, 7, 8, 9, 15, 64, 1000];
  for (let i = 0; i < 40; i++) sizes.push(randomBytes(1)[0] + i);
  for (const [i, size] of sizes.entries()) {
    const p = join(dir, `r${i}`);
    writeFileSync(p, randomBytes(size));
    await assert.rejects(decryptFile(p, join(dir, `o${i}`), key));
  }
});

test("fuzz: mutated snapshots never decrypt", async () => {
  const plain = join(dir, "plain");
  const enc = join(dir, "enc");
  writeFileSync(plain, randomBytes(CHUNK_SIZE + 50));
  await encryptFile(plain, enc, key, meta);
  const original = readFileSync(enc);
  for (let i = 0; i < 30; i++) {
    const evil = Buffer.from(original);
    const at = randomBytes(2).readUInt16BE(0) % evil.length;
    evil[at] ^= 0xff;
    if (evil.equals(original)) evil[at] ^= 0x01;
    const p = join(dir, `m${i}`);
    writeFileSync(p, i % 5 === 0 ? evil.subarray(0, Math.max(1, evil.length - (i % 80))) : evil);
    await assert.rejects(decryptFile(p, join(dir, `mo${i}`), key));
  }
});

test("fuzz: crafted headers are rejected", async () => {
  const cases = [
    Buffer.from("VBK1"),
    Buffer.concat([Buffer.from("VBK1"), Buffer.from([0, 0, 0, 5]), Buffer.from("nope!")]),
    Buffer.concat([Buffer.from("VBK1"), Buffer.from([0x00, 0x01, 0x00, 0x01])]),
    Buffer.concat([Buffer.from("VBK1"), Buffer.from([0, 0, 0, 2]), Buffer.from("{}")]),
  ];
  for (const [i, buf] of cases.entries()) {
    const p = join(dir, `c${i}`);
    writeFileSync(p, buf);
    await assert.rejects(decryptFile(p, join(dir, `co${i}`), key));
  }
});
