import { randomBytes } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { b64u, deriveRecoveryKeys, fromB64u, generateIdentity, generateRecoveryCode, randomId, seal, unseal, sha256hex, sha256 } from "./crypto.js";
import { Store, atomicWrite, type Keyring, type Peer } from "./store.js";

export interface RecoveryBundle {
  v: 1;
  keyring: Keyring;
  /** Buddies we send to — with pinned keys — so a recovered node can find and trust them. */
  peers: Peer[];
}

export function createKeyring(name: string): { keyring: Keyring; recoveryCode: string } {
  const recoveryCode = generateRecoveryCode();
  const { wrapKey, authToken } = deriveRecoveryKeys(recoveryCode);
  const keyring: Keyring = {
    v: 1,
    nodeId: randomId(8),
    name,
    identity: generateIdentity(),
    dataKey: b64u(randomBytes(32)),
    exportPassword: randomBytes(24).toString("base64url"),
    recovery: { wrapKey: b64u(wrapKey), authHash: sha256(authToken).toString("hex") },
    createdAt: new Date().toISOString(),
  };
  return { keyring, recoveryCode };
}

/** Returns the sealed recovery bundle (base64url), re-sealing only if its contents changed. */
export function sealedRecoveryBundle(store: Store): { keyringEnc: string; authHash: string; changed: boolean } {
  const kr = store.keyring();
  const st = store.state();
  const bundle: RecoveryBundle = { v: 1, keyring: kr, peers: st.peers.filter((p) => p.sendTo) };
  const plain = Buffer.from(JSON.stringify(bundle));
  const sha = sha256hex(plain);
  if (st.recoveryBundleSha === sha && existsSync(store.keyringEncPath)) {
    return { keyringEnc: readFileSync(store.keyringEncPath, "utf8"), authHash: kr.recovery.authHash, changed: false };
  }
  const enc = b64u(seal(fromB64u(kr.recovery.wrapKey), plain, Buffer.from("vaultbuddy/bundle/v1")));
  atomicWrite(store.keyringEncPath, enc);
  store.update((s) => (s.recoveryBundleSha = sha));
  plain.fill(0);
  return { keyringEnc: enc, authHash: kr.recovery.authHash, changed: true };
}

export function openRecoveryBundle(recoveryCode: string, keyringEnc: string): RecoveryBundle {
  const { wrapKey } = deriveRecoveryKeys(recoveryCode);
  try {
    return JSON.parse(unseal(wrapKey, fromB64u(keyringEnc), Buffer.from("vaultbuddy/bundle/v1")).toString("utf8"));
  } catch {
    throw new Error("could not decrypt recovery bundle — recovery code is wrong");
  }
}
