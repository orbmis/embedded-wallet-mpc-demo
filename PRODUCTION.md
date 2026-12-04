# Production Readiness Roadmap

This document describes the gaps between the current POC and a production-grade deployment. Items are ordered roughly by priority.

---

## 1. Remove custodial risk — the most important change

This is the most significant architectural issue. The MPC server currently holds both the server share (`x2`) and an encrypted backup of the browser share (`x1`). It could reconstruct the full private key unilaterally.

```
Current (custodial):
  mpc-server holds x2            ✓
  mpc-server holds encrypted x1  ✓
                                  ─────────────────────
                                  operator can reconstruct full key
```

There are two paths out of this, and they can be combined:

### Option A — User-controlled recovery credential

Replace the server-side browser share backup with a credential only the user knows:

- **Password recovery** — derive an encryption key from the user's password (e.g. Argon2id). Encrypt the browser share with it. The server stores only the encrypted blob; the user's password is never transmitted.
- **Passkey recovery** — use WebAuthn PRF (available in Chrome/Safari on hardware authenticators). The user's device or security key derives the decryption key. Phishing-resistant and device-bound.

The tradeoff: if the user loses both their device share and their recovery credential, the key is unrecoverable. Make recovery setup a **required step** during wallet creation, not optional.

### Option B — Third-party server share custodian

Run the MPC server share on infrastructure operated by a genuinely separate party (different organisation, different infrastructure, different access controls). The app operator can no longer reconstruct a user's key unilaterally — both the operator and the third party would need to collude.

This is the institutional custody model (similar to how Fireblocks' MPC approach separates participants).

**Recommended**: Option A (passkey) for consumer apps; Option B for institutional / B2B; both for high-value deployments.

---

## 2. Upgrade Paillier key size

The demo uses **1024-bit Paillier** keys for DKG speed (< 2 seconds in browser JavaScript). For production use 2048-bit:

- Paillier key generation in-browser will take 5–15 seconds with 2048-bit parameters.
- Mitigate with a WebWorker so the UI doesn't block during key generation.
- The mpc-server's signing response `c3` size grows from ~256 bytes to ~512 bytes — negligible for WebSocket.

Change in `web/lib/mpc.ts`: update `generateRandomKeys(1024)` to `generateRandomKeys(2048)`.

---

## 3. Add zero-knowledge proofs

The current protocol trusts the server not to submit malformed Paillier ciphertexts that could reveal `x1`. Production implementations add ZK proofs of correct key generation and correct computation:

- **Paillier key correctness** — the browser proves its Paillier key is well-formed without revealing the primes.
- **Encryption correctness** — the browser proves `c_key` encrypts a valid secp256k1 scalar.
- **Signing correctness** — the server proves its Paillier response was computed honestly.

Libraries that include these proofs: [ZenGo's multi-party-ecdsa](https://github.com/ZenGo-X/multi-party-ecdsa) (Rust/WASM), [Silence Laboratories' mpc-sdk](https://github.com/silence-laboratories). Consider replacing the hand-rolled protocol with one of these in production.

---

## 4. Transport and infrastructure security

### TLS everywhere

- Set `BETTER_AUTH_BASE_URL` to an `https://` URL. better-auth checks the scheme and automatically sets the `Secure` flag on session cookies. Without HTTPS, session cookies travel in plaintext.
- Enable `DB_SSLMODE=require` for all database connections.
- Terminate TLS at a reverse proxy (nginx, Cloudflare, AWS ALB) in front of all services.
- If a reverse proxy sits in front of `auth_service`, set `TRUST_PROXY=true` so rate limiting keys on the real client IP.

### Secrets management

`JWT_SECRET` and `MPC_SERVER_SHARE_KEY` are stored in a flat `.env.mpc` file. In production use a secrets manager:

- **AWS Secrets Manager** or **Parameter Store**
- **HashiCorp Vault**
- **GCP Secret Manager** / **Azure Key Vault**

Inject secrets into containers at runtime; never bake them into images or commit them to version control.

### Separate databases

Both services share one Postgres instance in this demo. In production, run separate instances (or at minimum separate databases with separate credentials and no cross-service access). A bug or SQL injection in one service cannot corrupt the other's data.

---

## 5. Authentication hardening

| Item | Detail |
|---|---|
| **Secure cookies** | Automatic once `BETTER_AUTH_BASE_URL` is `https://` |
| **Email verification** | Currently disabled. Enable `emailVerification` in better-auth if users register with email/password |
| **Passkey login** | better-auth supports WebAuthn natively. Adds phishing-resistant login without a password |
| **Session and JWT lifetimes** | Review better-auth defaults for your threat model. Short-lived JWTs reduce the replay window |
| **Rate limiting** | `auth_service` has per-route rate limits configured; verify they suit your expected traffic |
| **Remove dev email login** | Ensure `NEXT_PUBLIC_DEV_EMAIL_LOGIN` is not set in production builds |

---

## 6. ERC-4337 transaction layer

| Item | Detail |
|---|---|
| **Paid bundler** | The Pimlico free tier has rate limits. Production traffic needs a paid plan or a self-hosted bundler (e.g. [Alto](https://github.com/pimlicoHQ/alto)) |
| **Nexus / EntryPoint v0.7** | Demo uses Nexus 1.3.3 (MEE suite 2.2.3) with EntryPoint v0.7. Pin deployment parameters and assess module installation controls before enabling extensions |
| **Paymaster policy** | The current verifying paymaster sponsors all transactions unconditionally. Production needs policy: per-user gas limits, allowlisted target contracts, expiry, abuse detection |
| **Multi-chain** | Ethereum, Base and Arbitrum mainnets and Sepolia testnets are implemented. Use dedicated RPCs and funded, restricted sponsorship on mainnet |

---

## 7. Operational readiness

### Monitoring and alerting

- Aggregate logs from all Docker services (ELK, Datadog, CloudWatch).
- Alert on: elevated auth failure rates, failed UserOps, JWT verification failures, Paillier ceremony errors.
- Instrument the Next.js app with error tracking (Sentry or similar).

### Key rotation

- **`JWT_SECRET` rotation** — both old and new secret must be accepted simultaneously during rollover (better-auth supports multiple secrets). Coordinate with JWT lifetimes so old tokens expire naturally.
- **`MPC_SERVER_SHARE_KEY` rotation** — requires re-encrypting all server shares and browser share backups with the new key. Write a migration script that reads, decrypts, re-encrypts, and writes each row.
- There is no equivalent of Shield's `/project/rotate-encryption-key` in this stack — implement the migration script before rotating.

### Backup and disaster recovery

- Automated Postgres backups with tested restore procedures. If the database is lost, all wallets are unrecoverable — there is no other copy of `x2`.
- Document the recovery time objective (RTO) and recovery point objective (RPO).
- Test restoration into a staging environment regularly.

### Account recovery UX

If a user loses their device share and has no recovery method configured, funds are permanently inaccessible. In production:

- Make recovery setup a **required** step during wallet creation.
- Remind users to verify their recovery method works before they hold significant value.
- Display a clear warning that recovery is impossible without the configured credential.

---

## 8. Compliance considerations

Depending on jurisdiction and use case, holding encrypted key material on behalf of users may require specific licensing (custodial wallet provider, VASP registration under AMLD5/MiCA in the EU, state money transmitter licences in the US). Legal review is required before a public launch.

---

## Priority order

| Priority | Item |
|---|---|
| 1 | TLS + secure cookies — nothing else is safe without this |
| 2 | User-controlled recovery credential — eliminates custodial risk |
| 3 | Separate databases + secrets manager — reduces blast radius |
| 4 | 2048-bit Paillier + ZK proofs — cryptographic correctness |
| 5 | Paid bundler + paymaster policy — reliability and cost control |
| 6 | Key rotation procedures — operational hygiene |
| 7 | Monitoring, backup, and disaster recovery — survivability |
| 8 | Compliance review — legal requirement before public launch |
