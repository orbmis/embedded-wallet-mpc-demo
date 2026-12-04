import pg from "pg";
import { createCipheriv, createDecipheriv, randomBytes } from "crypto";

const { Pool } = pg;

const pool = new Pool({ connectionString: process.env["DATABASE_URL"] });

export async function runMigrations(): Promise<void> {
  const { readFile } = await import("fs/promises");
  const { fileURLToPath } = await import("url");
  const { dirname, join } = await import("path");
  const dir = dirname(fileURLToPath(import.meta.url));
  const sql = await readFile(join(dir, "../migrations/001_mpc_shares.sql"), "utf8");
  await pool.query(sql);
}

function getShareKey(): Buffer {
  const hex = process.env["MPC_SERVER_SHARE_KEY"] ?? "";
  if (hex.length !== 64) throw new Error("MPC_SERVER_SHARE_KEY must be 64 hex chars");
  return Buffer.from(hex, "hex");
}

function encrypt(plaintext: string): { enc: Buffer; iv: Buffer; tag: Buffer } {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", getShareKey(), iv);
  const enc = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return { enc, iv, tag };
}

function decrypt(enc: Buffer, iv: Buffer, tag: Buffer): string {
  const decipher = createDecipheriv("aes-256-gcm", getShareKey(), iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(enc), decipher.final()]).toString("utf8");
}

export interface ServerShareData {
  x2_hex: string;
  paillier_n_hex: string;
  c_key_hex: string;
}

export async function saveShare(
  userId: string,
  serverData: ServerShareData,
  browserData: string,  // JSON-serialised browser share (for recovery backup)
  publicKeyHex: string,
  ethereumAddress: string,
): Promise<void> {
  const s = encrypt(JSON.stringify(serverData));
  const b = encrypt(browserData);
  await pool.query(
    `INSERT INTO mpc_shares
       (user_id, public_key_hex, ethereum_address,
        server_data_enc, enc_iv, enc_tag,
        browser_data_enc, browser_enc_iv, browser_enc_tag)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
     ON CONFLICT (user_id) DO UPDATE SET
       public_key_hex=EXCLUDED.public_key_hex,
       ethereum_address=EXCLUDED.ethereum_address,
       server_data_enc=EXCLUDED.server_data_enc,
       enc_iv=EXCLUDED.enc_iv,
       enc_tag=EXCLUDED.enc_tag,
       browser_data_enc=EXCLUDED.browser_data_enc,
       browser_enc_iv=EXCLUDED.browser_enc_iv,
       browser_enc_tag=EXCLUDED.browser_enc_tag,
       updated_at=NOW()`,
    [userId, publicKeyHex, ethereumAddress,
     s.enc, s.iv, s.tag,
     b.enc, b.iv, b.tag],
  );
}

export async function loadServerShare(userId: string): Promise<(ServerShareData & { ethereum_address: string }) | null> {
  const { rows } = await pool.query(
    "SELECT server_data_enc, enc_iv, enc_tag, ethereum_address FROM mpc_shares WHERE user_id = $1",
    [userId],
  );
  if (!rows.length) return null;
  const row = rows[0]!;
  const json = decrypt(row.server_data_enc, row.enc_iv, row.enc_tag);
  return { ...(JSON.parse(json) as ServerShareData), ethereum_address: row.ethereum_address as string };
}

export async function loadBrowserShareBackup(userId: string): Promise<string | null> {
  const { rows } = await pool.query(
    "SELECT browser_data_enc, browser_enc_iv, browser_enc_tag FROM mpc_shares WHERE user_id = $1",
    [userId],
  );
  if (!rows.length) return null;
  const row = rows[0]!;
  if (!row.browser_data_enc) return null;
  return decrypt(row.browser_data_enc, row.browser_enc_iv, row.browser_enc_tag);
}

export async function userExists(userId: string): Promise<boolean> {
  const { rows } = await pool.query(
    "SELECT 1 FROM mpc_shares WHERE user_id = $1",
    [userId],
  );
  return rows.length > 0;
}
