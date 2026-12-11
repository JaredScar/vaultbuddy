import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync, readFileSync, statSync, truncateSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { randomBytes } from "node:crypto";
import { encryptFile, decryptFile, generateRecoveryCode, deriveRecoveryKeys, normalizeRecoveryCode, CHUNK_SIZE } from "../src/crypto.js";
import { selectKeep, snapshotIdFor } from "../src/retention.js";

const dir = mkdtempSync(join(tmpdir(), "vb-unit-"));
const key = randomBytes(32);
const meta = { snapshotId: "20261210T000000Z-abc", nodeId: "n1", createdAt: new Date().toISOString() };

for (const size of [0, 1, CHUNK_SIZE - 1, CHUNK_SIZE, CHUNK_SIZE * 3 + 17]) {
  test(`roundtrip ${size} bytes`, async () => {
    const p = join(dir, `p${size}`), e = join(dir, `e${size}`), d = join(dir, `d${size}`);
    const data = randomBytes(size);
    writeFileSync(p, data);
    await encryptFile(p, e, key, meta);
    const h = await decryptFile(e, d, key);
    assert.equal(h.snapshotId, meta.snapshotId);
    assert.ok(readFileSync(d).equals(data));
  });
}

test("detects truncation at a chunk boundary", async () => {
  const p = join(dir, "t"), e = join(dir, "te");
  writeFileSync(p, randomBytes(CHUNK_SIZE * 3));
  await encryptFile(p, e, key, meta);
  const full = statSync(e).size;
  truncateSync(e, full - (CHUNK_SIZE + 16 + 4)); // drop the last whole chunk
  await assert.rejects(decryptFile(e, join(dir, "td"), key));
});

test("detects a flipped bit", async () => {
  const p = join(dir, "f"), e = join(dir, "fe");
  writeFileSync(p, randomBytes(5000));
  await encryptFile(p, e, key, meta);
  const b = readFileSync(e);
  b[b.length - 100] ^= 1;
  writeFileSync(e, b);
  await assert.rejects(decryptFile(e, join(dir, "fd"), key));
});

test("wrong key fails", async () => {
  const p = join(dir, "w"), e = join(dir, "we");
  writeFileSync(p, "hello");
  await encryptFile(p, e, key, meta);
  await assert.rejects(decryptFile(e, join(dir, "wd"), randomBytes(32)));
});

test("recovery code normalises typos and derives stable keys", () => {
  const code = generateRecoveryCode();
  assert.match(code, /^[0-9A-Z]{4}(-[0-9A-Z]{1,4})+$/);
  const a = deriveRecoveryKeys(code);
  const b = deriveRecoveryKeys(code.toLowerCase().replace(/-/g, " "));
  assert.ok(a.wrapKey.equals(b.wrapKey) && a.authToken.equals(b.authToken));
  assert.ok(!a.wrapKey.equals(a.authToken));
  assert.equal(normalizeRecoveryCode("o-i-l"), "011");
});

test("GFS retention keeps newest per bucket", () => {
  const ids: string[] = [];
  const start = Date.UTC(2026, 0, 1, 3, 15);
  for (let d = 0; d < 120; d++) ids.push(snapshotIdFor(new Date(start + d * 86_400_000), "x" + d));
  ids.push("weird-id-without-date");
  const keep = selectKeep(ids, { keepLast: 3, keepDaily: 7, keepWeekly: 4, keepMonthly: 3 });
  assert.ok(keep.has("weird-id-without-date"));
  assert.ok(keep.has(ids[119]) && keep.has(ids[113]));
  assert.ok(!keep.has(ids[112 - 7 * 4]));
  assert.ok(keep.size <= 3 + 7 + 4 + 3 + 1);
  assert.ok(keep.size >= 10);
});
