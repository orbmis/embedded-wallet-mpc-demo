/**
 * secp256k1 EC primitives and modular arithmetic helpers for the
 * Lindell 2PC-ECDSA signing protocol.
 *
 * Key generation (server role — Party 2):
 *   P1 (browser) knows x1; P2 (server) knows x2.
 *   Joint public key Q = x2 * (x1*G) = x1*x2*G.
 *   The scalar x1*x2 is never computed by either party.
 *
 * Signing (server role):
 *   Server samples k2, computes R = k2*R1 (R1 from browser), derives r.
 *   Returns Paillier-encrypted partial: Enc(k2^{-1}*(hash + r*x1*x2)).
 *   Browser decrypts, multiplies by k1^{-1}, gets ECDSA s.
 */

import { secp256k1 } from "@noble/curves/secp256k1.js";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";

export const CURVE_N = secp256k1.Point.CURVE().n;

// ── Modular arithmetic ───────────────────────────────────────────────────────

export function modpow(base: bigint, exp: bigint, mod: bigint): bigint {
  let result = 1n;
  base = ((base % mod) + mod) % mod;
  while (exp > 0n) {
    if (exp & 1n) result = (result * base) % mod;
    exp >>= 1n;
    base = (base * base) % mod;
  }
  return result;
}

export function modinv(a: bigint, m: bigint): bigint {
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

// ── Paillier homomorphic operations ─────────────────────────────────────────
// The Paillier cryptosystem (additively homomorphic encryption):
//   Enc(a) ⊕ Enc(b) = Enc(a+b) = Enc(a) * Enc(b) mod n²
//   k ⊗ Enc(a)      = Enc(k*a) = Enc(a)^k        mod n²

export function paillierAdd(c1: bigint, c2: bigint, n2: bigint): bigint {
  return (c1 * c2) % n2;
}

export function paillierScalarMul(c: bigint, scalar: bigint, n2: bigint): bigint {
  return modpow(c, scalar, n2);
}

// ── Random scalar ────────────────────────────────────────────────────────────

export function randomScalar(): bigint {
  const bytes = secp256k1.utils.randomSecretKey();
  return BigInt("0x" + bytesToHex(bytes as Uint8Array));
}

// ── Point serialization ──────────────────────────────────────────────────────

export type AffinePoint = { x: bigint; y: bigint };

export function pointToHex(p: AffinePoint): string {
  return "04" + p.x.toString(16).padStart(64, "0") + p.y.toString(16).padStart(64, "0");
}

export function hexToPoint(hex: string): AffinePoint {
  const p = secp256k1.Point.fromHex(hex);
  return p.toAffine();
}

export function scalarMultPoint(scalar: bigint, point: AffinePoint): AffinePoint {
  const p = secp256k1.Point.fromAffine(point);
  return p.multiply(scalar).toAffine();
}

// ── Address derivation ───────────────────────────────────────────────────────

export function ethAddress(Q: AffinePoint): string {
  const xBytes = hexToBytes(Q.x.toString(16).padStart(64, "0"));
  const yBytes = hexToBytes(Q.y.toString(16).padStart(64, "0"));
  const pubKey = new Uint8Array(64);
  pubKey.set(xBytes, 0);
  pubKey.set(yBytes, 32);
  const hash = keccak_256(pubKey);
  return "0x" + bytesToHex(hash).slice(-40);
}

// ── DKG: Party 2 (server) ────────────────────────────────────────────────────

/** Returns the joint public key and server scalar given P1's partial public key. */
export function serverDkgRound(Q1: AffinePoint): {
  x2: bigint;
  Q: AffinePoint;
  address: string;
} {
  const x2 = randomScalar();
  const Q = scalarMultPoint(x2, Q1);
  return { x2, Q, address: ethAddress(Q) };
}

// ── Signing: Party 2 (server) ────────────────────────────────────────────────

/**
 * Computes the server-side Lindell signing components.
 *
 * Returns:
 *   k2       — ephemeral nonce (caller passes to Paillier ops)
 *   R        — k2 * R1  (the shared nonce point)
 *   r        — R.x mod n
 *   v_bit    — R.y parity (recovery bit)
 *   k2_inv   — k2^{-1} mod n
 *   rx_scalar — k2_inv * r * x2  (Paillier scalar multiplier for c_key)
 *   hash_term — k2_inv * msg_hash  (Paillier plaintext addend)
 *
 * Caller assembles:
 *   c_hash = paillier_pk.encrypt(hash_term)
 *   c_rx   = paillierScalarMul(c_key, rx_scalar, n²)
 *   c3     = paillierAdd(c_hash, c_rx, n²)
 * and sends { r, c3, v_bit } to browser.
 */
export function serverSignComponents(
  R1: AffinePoint,
  msg_hash: bigint,
  x2: bigint,
  paillier_n: bigint,
): {
  R: AffinePoint;
  r: bigint;
  v_bit: number;
  hash_term: bigint;
  rx_scalar: bigint;
} {
  const k2 = randomScalar();
  const R = scalarMultPoint(k2, R1);
  const r = R.x % CURVE_N;
  if (r === 0n) throw new Error("r is zero — retry");

  const v_bit = Number(R.y & 1n);
  const k2_inv = modinv(k2, CURVE_N);

  // hash_term = k2^{-1} * msg_hash
  // Note: k2_inv < n, msg_hash < n, so hash_term < n² < N (Paillier modulus for ≥1024 bits)
  const hash_term = k2_inv * msg_hash;

  // rx_scalar = k2^{-1} * r * x2
  // All three factors < n, product < n³ < N (for 1024-bit Paillier, N > 2^1024, n³ < 2^768)
  // Keep mod paillier_n for safety (no-op in practice)
  const rx_scalar = (k2_inv * r * x2) % paillier_n;

  return { R, r, v_bit, hash_term, rx_scalar };
}
