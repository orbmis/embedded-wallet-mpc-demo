"use client";
/**
 * Browser-side Party 1 of the Lindell 2PC-ECDSA protocol.
 *
 * Key generation:
 *   1. Sample x1 (private scalar), generate Paillier keypair.
 *   2. Compute Q1 = x1 * G and c_key = Enc_pk(x1).
 *   3. Send { Q1, pk, c_key } to server.
 *   4. Server returns joint public key Q = x2 * Q1 and the Ethereum address.
 *   5. Store { x1, paillier_sk, address } in IndexedDB.
 *
 * Signing (signRaw — 32-byte hash, EIP-191 prefix applied by this module):
 *   1. Apply EIP-191: msg_hash = keccak256("\x19Ethereum Signed Message:\n32" + rawBytes)
 *   2. Sample k1, compute R1 = k1 * G.
 *   3. Send { R1, msg_hash } to server.
 *   4. Server returns { r, c3 = Enc(k2^{-1}*(hash + r*x1*x2)), v_bit }.
 *   5. Decrypt c3: val = k2^{-1} * (hash + r * x1 * x2).
 *   6. s = k1^{-1} * val mod n.  Normalize to low-s.
 *   7. Return "0x" || r || s || v.
 *
 * Recovery:
 *   Server stores an encrypted backup of this module's persisted share.
 *   On new device: request the backup, restore, re-save to IndexedDB.
 */

import { secp256k1 } from "@noble/curves/secp256k1.js";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { generateRandomKeys, PublicKey, PrivateKey } from "paillier-bigint";

export type AffinePoint = { x: bigint; y: bigint };

// ── Curve constants ──────────────────────────────────────────────────────────

const N = secp256k1.Point.CURVE().n;

// ── Modular arithmetic ───────────────────────────────────────────────────────

function modinv(a: bigint, m: bigint): bigint {
  let [old_r, r] = [((a % m) + m) % m, m];
  let [old_s, s] = [1n, 0n];
  while (r !== 0n) {
    const q = old_r / r;
    [old_r, r] = [r, old_r - q * r];
    [old_s, s] = [s, old_s - q * s];
  }
  if (old_r !== 1n) throw new Error("no modular inverse");
  return ((old_s % m) + m) % m;
}

// ── Random scalar ────────────────────────────────────────────────────────────

function randomScalar(): bigint {
  const bytes = secp256k1.utils.randomSecretKey();
  return BigInt("0x" + bytesToHex(bytes as Uint8Array));
}

// ── Point serialization ──────────────────────────────────────────────────────

function pointToHex(p: AffinePoint): string {
  return "04" + p.x.toString(16).padStart(64, "0") + p.y.toString(16).padStart(64, "0");
}

function scalarMultBase(scalar: bigint): AffinePoint {
  return secp256k1.Point.BASE.multiply(scalar).toAffine();
}

// ── EIP-191 message hashing ──────────────────────────────────────────────────

/** Returns the 32-byte keccak256 of the EIP-191 prefixed message (hex). */
function eip191Hash(msgBytes: Uint8Array): bigint {
  const prefix = new TextEncoder().encode(
    `\x19Ethereum Signed Message:\n${msgBytes.length}`,
  );
  const data = new Uint8Array(prefix.length + msgBytes.length);
  data.set(prefix, 0);
  data.set(msgBytes, prefix.length);
  const hash = keccak_256(data);
  return BigInt("0x" + bytesToHex(hash));
}

/** EIP-191 for a raw 32-byte hash (UserOp signing path). */
function eip191HashRaw32(rawBytes: Uint8Array): bigint {
  if (rawBytes.length !== 32) throw new Error("expected 32-byte hash");
  const prefix = new TextEncoder().encode("\x19Ethereum Signed Message:\n32");
  const data = new Uint8Array(prefix.length + 32);
  data.set(prefix, 0);
  data.set(rawBytes, prefix.length);
  const hash = keccak_256(data);
  return BigInt("0x" + bytesToHex(hash));
}

// ── Paillier helpers ─────────────────────────────────────────────────────────

function modpow(base: bigint, exp: bigint, mod: bigint): bigint {
  let result = 1n;
  base = ((base % mod) + mod) % mod;
  while (exp > 0n) {
    if (exp & 1n) result = (result * base) % mod;
    exp >>= 1n;
    base = (base * base) % mod;
  }
  return result;
}

// ── IndexedDB storage ────────────────────────────────────────────────────────

const IDB_DB = "mpc_wallet";
const IDB_STORE = "shares";

function openIdb(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(IDB_DB, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(IDB_STORE);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function idbGet<T>(key: string): Promise<T | null> {
  const db = await openIdb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(IDB_STORE, "readonly");
    const req = tx.objectStore(IDB_STORE).get(key);
    req.onsuccess = () => resolve((req.result as T) ?? null);
    req.onerror = () => reject(req.error);
  });
}

async function idbSet(key: string, value: unknown): Promise<void> {
  const db = await openIdb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(IDB_STORE, "readwrite");
    const req = tx.objectStore(IDB_STORE).put(value, key);
    req.onsuccess = () => resolve();
    req.onerror = () => reject(req.error);
  });
}

async function idbDelete(key: string): Promise<void> {
  const db = await openIdb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(IDB_STORE, "readwrite");
    const req = tx.objectStore(IDB_STORE).delete(key);
    req.onsuccess = () => resolve();
    req.onerror = () => reject(req.error);
  });
}

// ── Persisted browser share ──────────────────────────────────────────────────

interface BrowserShare {
  x1_hex: string;             // private scalar (hex)
  paillier_sk_lambda: string; // Paillier SK lambda (hex)
  paillier_sk_mu: string;     // Paillier SK mu (hex)
  paillier_n_hex: string;     // Paillier PK modulus (hex)
  address: string;            // Ethereum address
}

function shareKey(userId: string): string {
  return `mpc_share_v1_${userId}`;
}

export async function loadShare(userId: string): Promise<{ address: string } | null> {
  const share = await idbGet<BrowserShare>(shareKey(userId));
  if (!share) return null;
  return { address: share.address };
}

export function clearLocalShare(): void {
  // Fire-and-forget clear of all MPC shares in this IndexedDB
  openIdb().then(db => {
    const tx = db.transaction(IDB_STORE, "readwrite");
    tx.objectStore(IDB_STORE).clear();
  }).catch(() => {});
}

// ── WebSocket helper ─────────────────────────────────────────────────────────

function openWs(endpoint: string, jwt: string): WebSocket {
  const url = new URL(endpoint, (process.env["NEXT_PUBLIC_MPC_SERVER_URL"] ?? "http://localhost:7055").replace(/^http/, "ws"));
  url.searchParams.set("jwt", jwt);
  return new WebSocket(url.toString());
}

function wsRpc(
  endpoint: string,
  jwt: string,
  outMsg: Record<string, unknown>,
): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    const ws = openWs(endpoint, jwt);
    const timeout = setTimeout(() => { ws.close(); reject(new Error("MPC server timeout")); }, 30000);
    ws.onopen = () => ws.send(JSON.stringify(outMsg));
    ws.onmessage = (ev) => {
      clearTimeout(timeout);
      const msg = JSON.parse(ev.data as string) as Record<string, unknown>;
      if (msg["type"] === "error") { ws.close(); reject(new Error(msg["message"] as string)); return; }
      ws.close();
      resolve(msg);
    };
    ws.onerror = (ev) => { clearTimeout(timeout); reject(new Error("WebSocket error")); };
    ws.onclose = (ev) => {
      if (ev.code !== 1000 && ev.code !== 1001) {
        clearTimeout(timeout);
        reject(new Error(`WebSocket closed: ${ev.code} ${ev.reason}`));
      }
    };
  });
}

// ── DKG — create new MPC wallet ──────────────────────────────────────────────

export async function mpcCreate(params: {
  jwt: string;
  userId: string;
}): Promise<{ address: string; accountId: string }> {
  // 1. Sample x1
  const x1 = randomScalar();

  // 2. Generate Paillier keypair (1024-bit for demo; use 2048 in production)
  const { publicKey: pk, privateKey: sk } = await generateRandomKeys(1024);

  // 3. Compute Q1 = x1 * G
  const Q1 = scalarMultBase(x1);

  // 4. Encrypt x1 under Paillier
  const c_key = pk.encrypt(x1);

  // 5. Serialise browser share for server backup
  const browserShareData: BrowserShare = {
    x1_hex: x1.toString(16).padStart(64, "0"),
    paillier_sk_lambda: sk.lambda.toString(16),
    paillier_sk_mu: sk.mu.toString(16),
    paillier_n_hex: pk.n.toString(16),
    address: "",  // filled in after server responds
  };

  // 6. Send keygen_init to server
  const resp = await wsRpc("/keygen", params.jwt, {
    type: "keygen_init",
    Q1_hex: pointToHex(Q1),
    paillier_n_hex: pk.n.toString(16),
    paillier_g_hex: pk.g.toString(16),
    c_key_hex: c_key.toString(16),
    browser_share_backup: JSON.stringify(browserShareData),
  });

  if (resp["type"] !== "keygen_complete") throw new Error("unexpected keygen response");
  const address = resp["address"] as string;

  // 7. Save browser share to IndexedDB
  browserShareData.address = address;
  await idbSet(shareKey(params.userId), browserShareData);

  return { address, accountId: params.userId };
}

// ── Signing ──────────────────────────────────────────────────────────────────

async function mpcSignHash(jwt: string, userId: string, msg_hash: bigint): Promise<string> {
  const share = await idbGet<BrowserShare>(shareKey(userId));
  if (!share) throw new Error("no browser share found — please create or recover wallet");

  const x1 = BigInt("0x" + share.x1_hex);
  const paillier_n = BigInt("0x" + share.paillier_n_hex);

  // Reconstruct Paillier private key
  const paillier_sk_lambda = BigInt("0x" + share.paillier_sk_lambda);
  const paillier_sk_mu = BigInt("0x" + share.paillier_sk_mu);
  const pk = new PublicKey(paillier_n, paillier_n + 1n);
  const sk = new PrivateKey(paillier_sk_lambda, paillier_sk_mu, pk);

  // Sample k1, compute R1 = k1 * G
  const k1 = randomScalar();
  const R1 = scalarMultBase(k1);

  // Send sign_init
  const resp = await wsRpc("/sign", jwt, {
    type: "sign_init",
    R1_hex: pointToHex(R1),
    msg_hash_hex: msg_hash.toString(16).padStart(64, "0"),
  });

  if (resp["type"] !== "sign_respond") throw new Error("unexpected sign response");

  const r = BigInt("0x" + (resp["r_hex"] as string));
  const c3 = BigInt("0x" + (resp["c3_hex"] as string));
  let v_bit = resp["v_bit"] as number;

  // Decrypt c3: val = k2^{-1} * (hash + r * x1 * x2)
  const val_N = sk.decrypt(c3);

  // Take mod n to get the ECDSA scalar
  const val = val_N % N;

  // Compute s = k1^{-1} * val mod n
  const k1_inv = modinv(k1, N);
  let s = (k1_inv * val) % N;

  // Normalize to low-s (EIP-2)
  if (s > N / 2n) {
    s = N - s;
    v_bit = 1 - v_bit;
  }

  if (s === 0n) throw new Error("s is zero — retry");

  const v = 27 + v_bit;
  const sig =
    "0x" +
    r.toString(16).padStart(64, "0") +
    s.toString(16).padStart(64, "0") +
    v.toString(16).padStart(2, "0");

  return sig;
}

export async function mpcSignRaw(params: {
  jwt: string;
  userId: string;
  messageHex: string; // 0x-prefixed 32-byte hash
}): Promise<string> {
  const rawBytes = hexToBytes(params.messageHex.slice(2).padStart(64, "0"));
  const msg_hash = eip191HashRaw32(rawBytes);
  return mpcSignHash(params.jwt, params.userId, msg_hash);
}

export async function mpcSign(params: {
  jwt: string;
  userId: string;
  message: string; // UTF-8 string
}): Promise<string> {
  const msgBytes = new TextEncoder().encode(params.message);
  const msg_hash = eip191Hash(msgBytes);
  return mpcSignHash(params.jwt, params.userId, msg_hash);
}

// ── Recovery ─────────────────────────────────────────────────────────────────

export async function mpcRecover(params: {
  jwt: string;
  userId: string;
}): Promise<{ address: string }> {
  // Request the encrypted browser share backup from server
  const resp = await wsRpc("/refresh", params.jwt, { type: "refresh_init" });

  if (resp["type"] !== "refresh_respond") throw new Error("unexpected refresh response");

  const backup = JSON.parse(resp["browser_share_backup"] as string) as BrowserShare;
  if (!backup.address) throw new Error("backup has no address");

  await idbSet(shareKey(params.userId), backup);
  return { address: backup.address };
}
