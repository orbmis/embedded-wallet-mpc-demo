"use client";
/**
 * Signer abstraction — wraps the MPC library with the same public API
 * that was previously backed by the OpenSigner iframe.
 *
 * Key management is now 2-party threshold ECDSA (Lindell 2PC):
 *   - Browser (Party 1): holds private scalar x1 in IndexedDB at this origin.
 *   - MPC server (Party 2): holds private scalar x2 in Postgres, encrypted at rest.
 *   - The full private key x = x1*x2 is NEVER assembled anywhere.
 */

import type { Hex } from "viem";
import {
  mpcCreate,
  mpcSign,
  mpcSignRaw,
  mpcRecover,
  loadShare,
  clearLocalShare as _clearLocalShare,
} from "./mpc";

// ── The user ID is threaded through from the wallet component ────────────────
// WalletWidget passes userId into every call; signer.ts stores it for the
// sign/recover calls that come from the approval flow.
let _userId = "";
export function setSignerUserId(userId: string): void {
  _userId = userId;
}

// ── Exported interfaces (unchanged from the OpenSigner version) ──────────────

export interface CreateResult {
  address: string;
  accountId: string;
}

export interface SignResult {
  signature: string;
}

export interface RecoverResult {
  address: string;
}

// ── Public functions ─────────────────────────────────────────────────────────

export async function create(params: {
  jwt: string;
  userId: string;
  chainId?: number;  // unused in MPC (key is chain-agnostic)
}): Promise<CreateResult> {
  return mpcCreate({ jwt: params.jwt, userId: params.userId });
}

export async function sign(params: {
  jwt: string;
  message: string;
}): Promise<SignResult> {
  if (!_userId) throw new Error("userId not set — call setSignerUserId first");
  const signature = await mpcSign({ jwt: params.jwt, userId: _userId, message: params.message });
  return { signature };
}

// Signs raw bytes with EIP-191 prefix — used for ERC-4337 UserOp hashes.
// The Nexus MEE K1 validator expects keccak256("\x19Ethereum Signed Message:\n32" + hash).
export async function signRaw(params: {
  jwt: string;
  messageHex: Hex; // 0x-prefixed 32-byte hash
}): Promise<SignResult> {
  if (!_userId) throw new Error("userId not set — call setSignerUserId first");
  const signature = await mpcSignRaw({ jwt: params.jwt, userId: _userId, messageHex: params.messageHex });
  return { signature };
}

export async function recover(params: {
  jwt: string;
  userId: string;
}): Promise<RecoverResult> {
  return mpcRecover({ jwt: params.jwt, userId: params.userId });
}

/** Export browser share presence check for WalletWidget's checkWalletState. */
export { loadShare };

/** Clear browser share on logout (replaces disconnectIframe). */
export function clearLocalShare(): void {
  _userId = "";
  _clearLocalShare();
}
