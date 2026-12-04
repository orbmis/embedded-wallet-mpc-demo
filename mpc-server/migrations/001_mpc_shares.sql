CREATE TABLE IF NOT EXISTS mpc_shares (
  user_id          TEXT        NOT NULL PRIMARY KEY,
  public_key_hex   TEXT        NOT NULL,
  ethereum_address TEXT        NOT NULL,
  -- AES-256-GCM encrypted server scalar x2 and Paillier public key
  server_data_enc  BYTEA       NOT NULL,
  enc_iv           BYTEA       NOT NULL,
  enc_tag          BYTEA       NOT NULL,
  -- Encrypted backup of browser share (for recovery)
  browser_data_enc BYTEA,
  browser_enc_iv   BYTEA,
  browser_enc_tag  BYTEA,
  created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
