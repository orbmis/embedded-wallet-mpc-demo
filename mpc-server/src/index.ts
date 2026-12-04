/**
 * MPC server — Party 2 of the Lindell 2PC-ECDSA protocol.
 *
 * WebSocket endpoints (all authenticated via ?jwt=<token>):
 *   ws://:7055/keygen   — distributed key generation (DKG)
 *   ws://:7055/sign     — threshold signing ceremony
 *   ws://:7055/refresh  — recovery: returns encrypted browser-share backup
 *
 * REST endpoints:
 *   GET /health
 *   GET /users/:userId/exists   (requires Authorization: Bearer <jwt>)
 */

import express from "express";
import { createServer } from "http";
import { WebSocketServer, WebSocket } from "ws";
import {
  hexToPoint,
  pointToHex,
  serverDkgRound,
  serverSignComponents,
  paillierAdd,
  paillierScalarMul,
  modpow,
  CURVE_N,
} from "./crypto.js";
import {
  runMigrations,
  saveShare,
  loadServerShare,
  loadBrowserShareBackup,
  userExists,
} from "./db.js";
import { authFromWsRequest, authFromHttpHeader } from "./auth.js";
import { generateRandomKeys, PublicKey, PrivateKey } from "paillier-bigint";

const PORT = Number(process.env["PORT"] ?? 7055);

// ── Express app ──────────────────────────────────────────────────────────────

const app = express();
app.use(express.json());

const ALLOWED = (process.env["ALLOWED_ORIGINS"] ?? "http://localhost:7060").split(",");
app.use((req, res, next) => {
  const o = req.headers.origin ?? "";
  if (ALLOWED.includes(o)) {
    res.setHeader("Access-Control-Allow-Origin", o);
    res.setHeader("Access-Control-Allow-Headers", "Authorization,Content-Type");
  }
  if (req.method === "OPTIONS") { res.sendStatus(204); return; }
  next();
});

app.get("/health", (_req, res) => res.json({ status: "ok" }));

app.get("/users/:userId/exists", async (req, res) => {
  try {
    await authFromHttpHeader(req.headers.authorization);
    const exists = await userExists(req.params["userId"]!);
    res.json({ exists });
  } catch (e) {
    res.status(401).json({ error: (e as Error).message });
  }
});

// ── WebSocket server ─────────────────────────────────────────────────────────

const server = createServer(app);
const wss = new WebSocketServer({ server });

function send(ws: WebSocket, msg: Record<string, unknown>): void {
  if (ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify(msg));
}

function fail(ws: WebSocket, reason: string): void {
  send(ws, { type: "error", message: reason });
  ws.close(4000, reason);
}

// ── /keygen — DKG ceremony ───────────────────────────────────────────────────
//
// Flow (single round):
//   Browser → server: { type:"keygen_init", Q1_hex, paillier_n_hex, paillier_g_hex, c_key_hex, browser_share_backup }
//   Server  → browser: { type:"keygen_complete", address, Q_hex }
//
// browser_share_backup is the browser's private data (JSON) that the server
// encrypts and stores so the user can recover on a new device.

async function handleKeygen(ws: WebSocket, userId: string): Promise<void> {
  ws.once("message", async (raw) => {
    try {
      const msg = JSON.parse(raw.toString()) as {
        type: string;
        Q1_hex: string;
        paillier_n_hex: string;
        paillier_g_hex: string;
        c_key_hex: string;
        browser_share_backup: string;
      };
      if (msg.type !== "keygen_init") { fail(ws, "expected keygen_init"); return; }

      const Q1 = hexToPoint(msg.Q1_hex);
      const { x2, Q, address } = serverDkgRound(Q1);

      await saveShare(
        userId,
        {
          x2_hex: x2.toString(16).padStart(64, "0"),
          paillier_n_hex: msg.paillier_n_hex,
          c_key_hex: msg.c_key_hex,
        },
        msg.browser_share_backup,
        pointToHex(Q),
        address,
      );

      send(ws, { type: "keygen_complete", address, Q_hex: pointToHex(Q) });
      ws.close(1000);
    } catch (e) {
      fail(ws, (e as Error).message);
    }
  });
}

// ── /sign — signing ceremony ─────────────────────────────────────────────────
//
// Flow (single round):
//   Browser → server: { type:"sign_init", R1_hex, msg_hash_hex }
//   Server  → browser: { type:"sign_respond", r_hex, c3_hex, v_bit }
//
// The browser then decrypts c3 with its Paillier SK and computes the final sig.

async function handleSign(ws: WebSocket, userId: string): Promise<void> {
  const shareData = await loadServerShare(userId);
  if (!shareData) { fail(ws, "no share found for user"); return; }

  ws.once("message", async (raw) => {
    try {
      const msg = JSON.parse(raw.toString()) as {
        type: string;
        R1_hex: string;
        msg_hash_hex: string;
      };
      if (msg.type !== "sign_init") { fail(ws, "expected sign_init"); return; }

      const R1 = hexToPoint(msg.R1_hex);
      const msg_hash = BigInt("0x" + msg.msg_hash_hex);
      const x2 = BigInt("0x" + shareData.x2_hex);
      const paillier_n = BigInt("0x" + shareData.paillier_n_hex);
      const paillier_n2 = paillier_n * paillier_n;
      const c_key = BigInt("0x" + shareData.c_key_hex);

      const { r, v_bit, hash_term, rx_scalar } = serverSignComponents(
        R1, msg_hash, x2, paillier_n,
      );

      // Reconstruct Paillier public key (simple variant: g = n+1)
      const paillier_g = paillier_n + 1n;
      const paillier_pk = new PublicKey(paillier_n, paillier_g);

      // c_hash = Enc_pk(hash_term)   — Paillier encryption
      const c_hash = paillier_pk.encrypt(hash_term);

      // c_rx = c_key ^ rx_scalar mod n²  — Paillier scalar mult
      const c_rx = paillierScalarMul(c_key, rx_scalar, paillier_n2);

      // c3 = c_hash * c_rx mod n²  — Paillier addition
      const c3 = paillierAdd(c_hash, c_rx, paillier_n2);

      send(ws, {
        type: "sign_respond",
        r_hex: r.toString(16).padStart(64, "0"),
        c3_hex: c3.toString(16),
        v_bit,
      });
      ws.close(1000);
    } catch (e) {
      fail(ws, (e as Error).message);
    }
  });
}

// ── /refresh — recovery ceremony ─────────────────────────────────────────────
//
// Flow:
//   Browser → server: { type:"refresh_init" }
//   Server  → browser: { type:"refresh_respond", browser_share_backup }
//
// The backup was encrypted at DKG time and stored server-side.
// The server decrypts it and returns the plaintext JSON.
// The browser restores its share from this data and re-saves to IndexedDB.

async function handleRefresh(ws: WebSocket, userId: string): Promise<void> {
  ws.once("message", async (raw) => {
    try {
      const msg = JSON.parse(raw.toString()) as { type: string };
      if (msg.type !== "refresh_init") { fail(ws, "expected refresh_init"); return; }

      const backup = await loadBrowserShareBackup(userId);
      if (!backup) { fail(ws, "no backup found — cannot recover"); return; }

      send(ws, { type: "refresh_respond", browser_share_backup: backup });
      ws.close(1000);
    } catch (e) {
      fail(ws, (e as Error).message);
    }
  });
}

// ── Route WebSocket connections by path ──────────────────────────────────────

wss.on("connection", async (ws, req) => {
  let user: { userId: string };
  try {
    user = await authFromWsRequest(req);
  } catch (e) {
    fail(ws, `auth failed: ${(e as Error).message}`);
    return;
  }

  const path = new URL(req.url ?? "/", "http://localhost").pathname;
  if (path === "/keygen") {
    await handleKeygen(ws, user.userId);
  } else if (path === "/sign") {
    await handleSign(ws, user.userId);
  } else if (path === "/refresh") {
    await handleRefresh(ws, user.userId);
  } else {
    fail(ws, `unknown path: ${path}`);
  }
});

// ── Startup ──────────────────────────────────────────────────────────────────

await runMigrations();
server.listen(PORT, () => {
  console.log(`mpc-server listening on :${PORT}`);
});
