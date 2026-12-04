# NOTES

## Environment

- Node: v22.22.3 (via nvm), system default is v20 — use `nvm use 22` before pnpm commands
- Docker: Colima (`shielded-dusd` profile) is the active Docker daemon
  - Socket: `~/.colima/shielded-dusd/docker.sock`
  - Docker Desktop is installed but its socket (`/var/run/docker.sock`) is unresponsive
  - Makefile auto-sets `DOCKER_HOST` to the Colima socket when it exists
- Docker Compose: v2.x bundled with Colima
- pnpm: 11.18.0
- OpenSSL: 3.6.3

## MPC implementation notes

### Protocol: Lindell 2PC-ECDSA

- **DKG**: multiplicative share split — browser holds `x1`, server holds `x2`, joint public key `Q = x1·x2·G`
- **Signing**: Paillier homomorphic encryption lets server compute `Enc(k2⁻¹·(hash + r·x1·x2))` without learning `x1`
- **Paillier bit-width**: 1024-bit (demo). Use 2048-bit in production.
- **EIP-191**: applied in the browser before the hash is sent to the server (`web/lib/mpc.ts:eip191HashRaw32`)

### Browser share storage

Stored in IndexedDB at the app's own origin (`localhost:7060`) under key `mpc_share_v1_{userId}`.
No iframe sandboxing is needed — security comes from the key never being assembled, not origin isolation.

### Recovery mechanism (demo trade-off)

The server stores an AES-256-GCM encrypted copy of the browser share at DKG time.
On recovery, the server decrypts and returns it over an authenticated WebSocket.

**Implication**: the server holds both shares' material and can reconstruct the private key.
This matches the custodial risk of the previous OpenSigner demo but makes it explicit.
In production, replace with a user-controlled recovery credential (see PRODUCTION.md).

### WebSocket protocol

Single-round per ceremony (browser sends one message, server responds once, connection closes):
- `/keygen`: `keygen_init` → `keygen_complete`
- `/sign`: `sign_init` → `sign_respond`
- `/refresh`: `refresh_init` → `refresh_respond`

All WebSocket upgrades require `?jwt=<token>` query parameter, verified against JWKS.

## Service structure

Replaced the OpenSigner vendor stack (`vendor/opensigner/`) with two purpose-built services:

| Service | Port | Location | Role |
|---|---|---|---|
| `auth_service` | 7052 | `services/auth/` | better-auth Express server, JWT issuance, JWKS |
| `mpc-server` | 7055 | `mpc-server/` | Lindell Party 2 — DKG, signing, recovery |
| `postgres` | 7056 | Docker image | Shared DB for both services |

Removed services: `iframe` (:7050), `hot_storage` (:7054), `cold_storage`/Shield (:7053), `iframe-sample` (:7051).

## Known issues / deviations

1. **pnpm in Docker**: pnpm 10+ blocks `esbuild` build scripts (`ERR_PNPM_IGNORED_BUILDS`) in containers without TTY approval. Service Dockerfiles use `npm install` instead.
2. **magic-string ESM**: `@tailwindcss/postcss` v4 pulls in `magic-string@1.4.5` (ESM-only), which breaks Next.js webpack's PostCSS loader (`ERR_REQUIRE_ESM`). Fixed by pinning `magic-string` to `0.30.14` via pnpm overrides in `web/package.json`.
3. **@biconomy/abstractjs peer warning**: `@biconomy/abstractjs@2.0.3` declares a peer dep on `@noble/curves@2.0.1`; we use `2.4.0`. Works in practice — not a runtime issue.
4. **@noble/curves v2 API change**: `ProjectivePoint` → `Point`, `utils.randomPrivateKey` → `utils.randomSecretKey`, `CURVE.n` → `Point.CURVE().n`.
5. **Migration path**: migrations SQL file path in `mpc-server/src/db.ts` is `../migrations/...` relative to `src/`, resolving to `/app/migrations/` inside the container.

## better-auth integration notes

- `useSession` is a method on the authClient object: `authClient.useSession()` (not a standalone React hook)
- JWT plugin endpoint: `GET /api/auth/token` — requires a valid session cookie
- JWKS endpoint: `GET /.well-known/jwks.json` — used by mpc-server for token verification
- `BETTER_AUTH_BASE_URL` must match the URL the browser uses to reach auth_service (`http://localhost:7052`)
- Google OAuth credentials stored in `.env.mpc` (gitignored)
  - Client ID: 464560292107-gbvl15lrpe2ecdr74p6t11svpvm6rqo8.apps.googleusercontent.com
