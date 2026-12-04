# Embedded Wallet Demo

A local two-panel web app (`http://localhost:7060`) that shows an end-to-end embedded wallet connected to a dApp via the EIP-6963 wallet-discovery standard, with real on-chain transactions submitted through ERC-4337 UserOperations.

The key management uses **2-party threshold ECDSA (Lindell 2PC)** — the private key is never assembled anywhere. The browser holds one multiplicative share; the MPC server holds the other. A signature requires both parties to cooperate; neither can sign alone.

## What it demonstrates

| Step | Where |
|---|---|
| Sign in with Google (or email/password in dev mode) | Wallet panel |
| Create wallet — 2-party MPC key generation ceremony | Wallet panel |
| Recover wallet on a new device (incognito window) | Wallet panel |
| Wallet announces itself via **EIP-6963** | Automatic on load |
| Embedded wallet connection synchronises automatically when ready | dApp ← Wallet panel |
| dApp shows Nexus Account address and balance on the selected network | dApp |
| **Send ETH** → review amount, sender, recipient and network → approve → Pimlico broadcasts → Etherscan link | dApp ← Wallet panel |
| **Receive** tab shows full address for funding | dApp |

## Architecture

```
Browser (localhost:7060, Next.js)
│
├── DApp (left panel)
│   ├── EIP-6963 wallet discovery (eip6963:requestProvider event)
│   ├── Network selector → chain-specific viem public client → RPC
│   └── Send: permissionless SmartAccountClient
│            ├── buildUserOp → personal_sign → Wallet panel approval
│            ├── Pimlico verifying paymaster (sponsors gas)
│            └── Chain-specific Pimlico bundler → selected network
│
└── Wallet panel (desktop sidebar / mobile sheet opened with Wallet button)
    ├── better-auth client → auth_service :7052 ──OAuth──▶ Google
    │        GET /api/auth/token (cookie) → JWT
    ├── MPC Party 1 (browser) ◀──WebSocket──▶ mpc-server :7055
    │   ├── Browser share (x1) stored in IndexedDB at app origin
    │   └── Signing: Paillier-blinded partial signature exchange
    └── EIP-1193 provider singleton → announces via EIP-6963
```

---

## How the MPC works

### Key generation (DKG)

The Lindell 2PC-ECDSA protocol generates a joint secp256k1 key pair in two rounds over WebSocket:

1. **Browser (Party 1)** samples a random scalar `x1`, generates a Paillier keypair, and computes `Q1 = x1·G` and `c_key = Enc(x1)`.
2. **Browser → server**: `{ Q1, paillier_pk, c_key }`
3. **Server (Party 2)** samples `x2`, computes the joint public key `Q = x2·Q1 = x1·x2·G`, derives the Ethereum address, and stores its share encrypted at rest.
4. **Server → browser**: `{ address, Q }`
5. Browser saves `{ x1, paillier_sk, address }` to IndexedDB at the app's own origin.

The scalar `x1·x2` — the full private key — is **never computed by either party**.

### Signing

For each `personal_sign` request:

1. Browser samples ephemeral `k1`, sends `R1 = k1·G` and the EIP-191-prefixed message hash to the server.
2. Server samples `k2`, computes `R = k2·R1`. Using Paillier homomorphic encryption:
   - `c3 = Enc(k2⁻¹·(hash + r·x1·x2))` — the server contributes its share without learning `x1`.
3. Browser decrypts `c3`, multiplies by `k1⁻¹` mod n, recovers `s`. Final signature: `(r, s, v)`.

The server's signing response contains a Paillier ciphertext — it never sees the decrypted scalar.

### Key shares — where they live

| Party | What is stored | Where | Encryption at rest |
|---|---|---|---|
| **Browser (Party 1)** | `x1`, Paillier SK | IndexedDB at `localhost:7060` | Browser sandbox |
| **MPC server (Party 2)** | `x2`, Paillier PK, `c_key` | Postgres | AES-256-GCM (`MPC_SERVER_SHARE_KEY`) |
| **MPC server (backup)** | Encrypted copy of browser share | Postgres | AES-256-GCM (`MPC_SERVER_SHARE_KEY`) |

The browser share backup enables recovery on a new device after re-authentication. See [Production caveats](#production-caveats) for the custodial implication.

### Recovery

When the browser share is missing (new device, cleared storage):

1. `checkWalletState` checks IndexedDB — no share found.
2. `GET /users/:userId/exists` on the MPC server returns `{ exists: true }` — a server share is on record.
3. Wallet panel shows "Recover wallet" button.
4. User clicks Recover → server decrypts the browser share backup and returns it over the authenticated WebSocket.
5. Browser re-saves the share to IndexedDB and resumes normal signing.

### Cross-device identity

```
Same Google account
  → same user ID in JWT
  → same server share in mpc-server
  → same browser share backup
  → same x1·x2 scalar (never assembled)
  → same EOA address
  → same Nexus smart account address
```

### Why ERC-4337 for transactions

The MPC signing output is an **EIP-191 signature** compatible with the Nexus MEE K1 ECDSA validator. This matches what the Nexus 1.3.3 smart account expects for UserOperation hashes on EntryPoint v0.7.

The Smart Account is a counterfactual **Biconomy Nexus 1.3.3** account deployed on first use. Address derivation parameters (`web/lib/erc4337.ts`):

| Parameter | Value |
|---|---|
| Factory | `0x0000b1C08f1418dA76B5E99c1Bf5718486cf8c53` |
| K1 validator | `0x0000B1C0790E5a28293276C320d2B95D651dBaD6` |
| Implementation | `0x0000B1c01cB3b5770D8806f0D214d50131a08a5B` |
| Index | `0` |
| EntryPoint | `0x0000000071727De22E5E9d8BAf0edAc6f37da032` |

---

## Supported networks

The header network selector supports all six networks. Ethereum Sepolia is the default; the last selected network is saved in browser storage.

| Network | Chain ID | Environment |
|---|---:|---|
| Ethereum | 1 | Mainnet |
| Ethereum Sepolia | 11155111 | Testnet |
| Base | 8453 | Mainnet |
| Base Sepolia | 84532 | Testnet |
| Arbitrum One | 42161 | Mainnet |
| Arbitrum Sepolia | 421614 | Testnet |

The same MPC owner key is reused across all networks. The pinned Nexus deployment suite derives the same address on all six, but deployment, funds, and permissions are chain-specific. Switching networks does not bridge funds.

### RPC and sponsorship configuration

Set one Pimlico key in `web/.env.local` to route all six chains:

```dotenv
NEXT_PUBLIC_PIMLICO_API_KEY=YOUR_KEY
```

Optional per-network overrides (suffixes: `ETHEREUM`, `SEPOLIA`, `BASE`, `BASE_SEPOLIA`, `ARBITRUM`, `ARBITRUM_SEPOLIA`):

```dotenv
NEXT_PUBLIC_RPC_URL_BASE=https://YOUR_BASE_RPC
NEXT_PUBLIC_PIMLICO_URL_BASE=https://YOUR_BASE_BUNDLER_RPC
```

---

## Authentication: auth_service and better-auth

[better-auth](https://better-auth.com) is a self-hosted TypeScript authentication library. `auth_service` wraps it in a standalone Express server (`services/auth/src/server.ts`) on port 7052 that:

- Accepts Google OAuth and email/password login
- Manages sessions via HTTP-only cookies
- Issues short-lived JWTs via its `jwt` plugin at `GET /api/auth/token`
- Exposes a JWKS endpoint at `/.well-known/jwks.json` so the MPC server can verify tokens independently

The JWT is the credential thread through the system:

```
auth_service issues JWTs (signed with JWT_SECRET)
       │
       └── mpc-server  — verifies JWT before every ceremony
                         (fetches JWKS from http://auth_service:3000/.well-known/jwks.json)
                         user ID in JWT identifies which server share to use
```

---

## Prerequisites

| Tool | Version | Notes |
|---|---|---|
| Docker or Colima | any | Must be **running** before `make up` |
| Docker Compose | ≥ 2.24 | Bundled with Docker Desktop; also works with Colima |
| Node.js | ≥ 22 | Use nvm: `nvm install 22 && nvm use 22` |
| pnpm | ≥ 11 | `npm install -g pnpm` |
| openssl | any | Comes with macOS/Linux |

> **macOS Docker note:** If `make up` hangs, your default Docker socket may not be responding. The Makefile auto-detects a Colima socket at `~/.colima/shielded-dusd/docker.sock` if present. If you use a different Colima profile or Docker Desktop, export `DOCKER_HOST` before running make:
> ```bash
> export DOCKER_HOST=unix://$HOME/.colima/<profile>/docker.sock
> # or for Docker Desktop:
> export DOCKER_CONTEXT=desktop-linux
> ```

---

## Quick start

### 1 — Clone and generate secrets

```bash
git clone https://github.com/orbmis/embedded-wallet-demo
cd embedded-wallet-demo
make setup    # generates .env.mpc
```

### 2 — Google OAuth (optional)

Skip this step to use email/password dev login instead.

1. [Google Cloud Console](https://console.cloud.google.com/) → Credentials → Create OAuth 2.0 Client ID → Web application
2. Authorised JavaScript origin: `http://localhost:7060`
3. Authorised redirect URI: `http://localhost:7052/api/auth/callback/google`
4. Add to `.env.mpc`:
   ```
   GOOGLE_CLIENT_ID=...
   GOOGLE_CLIENT_SECRET=...
   ```

### 3 — Start backend services

```bash
make up    # starts postgres, auth_service, mpc-server
```

Both `http://localhost:7052/health` and `http://localhost:7055/health` should return `{"status":"ok"}`.

### 4 — Bootstrap

```bash
make bootstrap   # writes web/.env.local
```

Idempotent — re-running skips values already set.

### 5 — Get a Pimlico API key (required for transactions)

1. Sign up free at [dashboard.pimlico.io](https://dashboard.pimlico.io) (no credit card)
2. Create an API key
3. Append to `web/.env.local`:
   ```
   NEXT_PUBLIC_PIMLICO_API_KEY=YOUR_KEY
   ```

Without this the wallet and signing work, but the Send button will error.

### 6 — Start the web app

```bash
make dev    # Next.js dev server on http://localhost:7060
```

---

## Full env-var reference

### `web/.env.local` — written by `make bootstrap`, extend manually

| Variable | Server/Client | Description |
|---|---|---|
| `NEXT_PUBLIC_AUTH_URL` | Client | `http://localhost:7052` |
| `NEXT_PUBLIC_MPC_SERVER_URL` | Client | `http://localhost:7055` |
| `NEXT_PUBLIC_PIMLICO_API_KEY` | Client | Shared Pimlico key for all supported networks |
| `NEXT_PUBLIC_PIMLICO_URL` | Client | Backward-compatible Pimlico URL; standard URLs are routed per chain |
| `NEXT_PUBLIC_PIMLICO_URL_<SUFFIX>` | Client | Optional per-network bundler/paymaster URL override |
| `NEXT_PUBLIC_RPC_URL_<SUFFIX>` | Client | Optional per-network public RPC override |

### `.env.mpc` — generated by `make setup`

Generated secrets for Docker Compose. Never commit this file.

| Variable | Description |
|---|---|
| `JWT_SECRET` | Signs better-auth JWTs (≥ 32 chars) |
| `MPC_SERVER_SHARE_KEY` | AES-256-GCM key for encrypting server shares at rest (64 hex chars) |
| `POSTGRES_PASSWORD` | Postgres superuser password |
| `AUTH_SERVICE_DB_PASS` | auth_service DB password |
| `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET` | Optional Google OAuth credentials |

### Dev login flag

```bash
NEXT_PUBLIC_DEV_EMAIL_LOGIN=true make dev
```

---

## Wallet connection and mobile behavior

The dApp reads the embedded provider's current account and listens for account changes. When the wallet becomes ready, the dApp initialises the Nexus account automatically. Logout clears the connection and the browser's IndexedDB share. Background session refreshes preserve the connection and transaction UI.

On mobile, the **Wallet** button opens the wallet sheet. Transaction approvals appear in a separate modal. The modal displays amount, sender, recipient, network, gas sponsorship, and an expandable signing hash.

## How the transaction flow works

```
User clicks Send
  → DApp calls saSetup.send(to, value)
  → permissionless builds UserOp with Pimlico paymaster calldata
  → SmartAccountClient calls personal_sign(userOpHash, ownerAddress)
  → walletProvider queues pending request
  → "Authorize Transaction" modal shows transfer details
  → User approves
  → signRaw() applies EIP-191 prefix to 32-byte hash and starts MPC signing ceremony
  → Browser ↔ mpc-server: Paillier-blinded 2-round protocol
  → Nexus MEE K1 validator-compatible EIP-191 signature produced
  → UserOp submitted to Pimlico bundler
  → Pimlico paymaster sponsors gas
  → Bundler submits on-chain
  → App waits for UserOperation receipt and checks execution success
  → Etherscan link shown (or JiffyScan if still pending)
```

> The Smart Account is **counterfactual** (not yet deployed) until the first transaction. The first v0.7 UserOp includes `factory` and `factoryData` to deploy it atomically.

---

## Running tests

```bash
make test   # Vitest unit tests (35 tests covering provider, signing, ERC-4337)
make e2e    # Playwright E2E tests
```

Type check and read-only Nexus smoke checks from `web/`:

```bash
pnpm exec tsc --noEmit
node --env-file=.env.local --import tsx scripts/verify-nexus.ts        # Ethereum Sepolia
node --env-file=.env.local --import tsx scripts/verify-nexus.ts --all  # All six networks
```

Live zero-ETH transfer test on testnet (creates a fresh temporary key, does not use the logged-in wallet):

```bash
node --env-file=.env.local --import tsx scripts/verify-nexus-transfer.ts          # Ethereum Sepolia
node --env-file=.env.local --import tsx scripts/verify-nexus-transfer.ts 84532    # Base Sepolia
node --env-file=.env.local --import tsx scripts/verify-nexus-transfer.ts 421614   # Arbitrum Sepolia
```

Browser regression suite (mocks RPC and auth, no transactions):

```bash
pnpm build
pnpm test:e2e:networks
```

---

## Makefile targets

| Target | Description |
|---|---|
| `make setup` | Generate `.env.mpc` with secrets |
| `make up` | Build and start Docker services, wait for health |
| `make bootstrap` | Write `web/.env.local` |
| `make dev` | Start Next.js on :7060 |
| `make test` | Vitest unit tests |
| `make e2e` | Playwright E2E tests |
| `make logs` | Tail all service logs |
| `make down` | Stop services, keep data volumes |
| `make nuke` | ⚠ Stop services and destroy all volumes |

---

## Troubleshooting

| Symptom | Likely cause & fix |
|---|---|
| `make up` hangs immediately | Docker daemon not responding. Check `DOCKER_HOST` or use Colima: `export DOCKER_HOST=unix://$HOME/.colima/<profile>/docker.sock` |
| `401` from MPC server | JWT expired or audience mismatch. `BETTER_AUTH_BASE_URL` must equal `http://localhost:7052`; JWKS URL must match the internal container hostname |
| `no share found for user` from MPC server | User has no server share — click "Create wallet" first |
| `no backup found — cannot recover` | Server share exists but backup is missing (pre-dates the backup feature). Click "Create wallet" to generate a new address |
| Google `redirect_uri_mismatch` | Redirect URI in Console must be exactly `http://localhost:7052/api/auth/callback/google` |
| `make dev` → `No rule to make target 'dev'` | Wrong directory. Run from the project root |
| `make bootstrap` → `bootstrap requires Node ≥22` | Run `nvm use 22` first, or the Makefile finds it automatically if nvm is installed |
| Broken pnpm lockfile | Delete `web/pnpm-lock.yaml` and re-run `pnpm install` |
| `SA setup failed` in dApp | Pimlico credentials missing or wrong-chain RPC. Configure `NEXT_PUBLIC_PIMLICO_API_KEY` and restart the dev server |
| `401 Unauthorized` from Pimlico | API key wrong or expired. Check `dashboard.pimlico.io` |
| `AA21 didn't pay prefund` | Paymaster not configured. Check Pimlico credentials and sponsorship funding/policies |
| Postgres password error after editing `.env.mpc` | Password is fixed at volume creation time. `make nuke` (destroys data) then `make up` |

---

## Production caveats

This is a local demo, not production-ready:

- **Custodial risk** — the MPC server holds both the server share (`x2`) and an encrypted backup of the browser share (`x1`). It could reconstruct the full private key. In production: eliminate the backup and implement a user-controlled recovery credential (password or passkey), or run the server share on independently operated infrastructure.
- **No TLS** — all backend communication is plain HTTP. Set `BETTER_AUTH_BASE_URL` to an `https://` URL in production and enable `DB_SSLMODE=require`.
- **1024-bit Paillier** — key generation uses 1024-bit Paillier for speed. Use 2048-bit in production.
- **Shared Postgres** — auth and MPC services share one database instance. Use separate instances in production.
- **Pimlico free tier** — has rate limits. Use a paid plan or self-host a bundler for production traffic.

## Production roadmap

See **[PRODUCTION.md](./PRODUCTION.md)** for a full breakdown of what needs to change before this POC becomes a production deployment.

## Alternatives and extensions

- **True non-custodial recovery** — replace the server-side browser share backup with a user-controlled recovery path: password-derived key encryption, or WebAuthn PRF (passkey) binding the browser share to the user's hardware key.
- **Stronger MPC** — upgrade Paillier to 2048 bits and add zero-knowledge proofs of correct key generation (required for security against a malicious server in a real deployment). Libraries like [ZenGo's multi-party-ecdsa](https://github.com/ZenGo-X/multi-party-ecdsa) or [Silence Laboratories' mpc-sdk](https://github.com/silence-laboratories) provide production-grade implementations.
- **3-party threshold** — add a third participant (independent hardware security module or a user-held key) to require 2-of-3 for signing, eliminating the server as a single point of compromise.
- **EIP-712 typed data** — not supported in the current adapter. Signing an EIP-712 hash with `personal_sign` adds an EIP-191 prefix and is not equivalent to a proper EIP-712 signature.
- **Other bundlers** — any ERC-4337 bundler that speaks the standard JSON-RPC interface works. Replace the Pimlico URL with Alchemy, Stackup, or a self-hosted Alto instance.
