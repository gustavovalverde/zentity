# Zentity Web Application

Privacy-preserving identity verification and compliance frontend built with
Next.js 16 and React 19.

## Overview

This is the main web application for Zentity, providing:

- **Sign-up** — 2-step wizard (email optional → account creation) with three
  authentication methods: passkeys, OPAQUE passwords, or wallets (Sign-In with
  Ethereum)
- **Verification preflight** — FHE key enrollment is performed when users start
  verification
- **Dashboard verification** — Document upload + liveness + proof generation
- **Dashboard** — View verification status and privacy proofs
- **Partner integrations** — OAuth provider flow for third-party verification
  checks

## Technology Stack

| Technology | Version | Purpose |
| --- | --- | --- |
| Next.js | 16.x | React framework with App Router |
| React | 19.x | UI library |
| TypeScript | 5.x | Type safety |
| Tailwind CSS | 4.x | Styling |
| Radix UI | Latest | Accessible components |
| TanStack React Form | 1.x | Form handling |
| Zod | 4.x | Schema validation |
| better-auth | Latest | Authentication (passkey, OPAQUE, wallet) |

## Browser Support

`package.json` declares the browser baseline in `browserslist`: Chrome and Edge
116 or later, Firefox 128 or later, and Safari and iOS Safari 17.4 or later.

The baseline is set by the strictest requirement in the client bundle:

- Tailwind CSS 4 requires Chrome 111, Safari 16.4, and Firefox 128.
- The multi-threaded Barretenberg WASM prover needs about Chrome 114 and
  Safari 17.4.
- `AbortSignal.any`, used for request timeouts, needs Chrome 116, Firefox 124,
  and Safari 17.4.

Passkeys with the WebAuthn PRF extension need newer versions (Chrome 116,
Firefox 139, Safari 18) and also depend on the authenticator. They are not part
of the baseline: the app feature-detects PRF at runtime
(`src/lib/auth/passkey/prf.ts`) and offers password sign-in when it is missing.

## Getting Started

### Prerequisites

- pnpm 12+

### Install Dependencies

```bash
pnpm install
```

### Environment Variables

Create a `.env.local` file:

```env
# Authentication
BETTER_AUTH_SECRET=your-secret-key
OPAQUE_SERVER_SETUP=your-opaque-server-setup
# Optional (recommended for production): pin the OPAQUE public key for MITM protection
NEXT_PUBLIC_OPAQUE_SERVER_PUBLIC_KEY=your-opaque-server-public-key

# Service URLs (defaults for local development)
FHE_SERVICE_URL=http://localhost:5001
OCR_SERVICE_URL=http://localhost:5004
INTERNAL_SERVICE_TOKEN=dev-internal-token

# Blockchain delivery targets
CONFIDENTIAL_CHAIN_REGISTRAR_PRIVATE_KEY=... # Zama Confidential Sepolia attestation writes
NEXT_PUBLIC_CONFIDENTIAL_CHAIN_RPC_URL=https://ethereum-sepolia-rpc.publicnode.com
CONFIDENTIAL_RELAYER_URL=https://relayer.testnet.zama.org
BASE_SEPOLIA_RPC_URL=https://sepolia.base.org
BASE_SEPOLIA_REGISTRAR_PRIVATE_KEY=... # Base mirror writes
BASE_SEPOLIA_IDENTITY_REGISTRY_MIRROR=...
NEXT_PUBLIC_ENABLE_BASE_SEPOLIA=true

# Email delivery
RESEND_API_KEY=...                      # production
MAIL_FROM_EMAIL=no-reply@zentity.local
MAIL_FROM_NAME=Zentity
MAILPIT_BASE_URL=http://localhost:8025
MAILPIT_SEND_API_URL=http://localhost:8025/api/v1/send
MAILPIT_SEND_API_USERNAME=
MAILPIT_SEND_API_PASSWORD=
```

Mail delivery uses Resend in production when `RESEND_API_KEY` is set. In local
development, Mailpit captures outgoing email.

### Development

```bash
pnpm run dev
```

Open [http://localhost:3000](http://localhost:3000).

### Build

```bash
pnpm run build
```

### Production

```bash
pnpm run start
```

## Debugging

Next.js supports server-side debugging with Node's inspector. We include a
VS Code launch configuration in `.vscode/launch.json` that runs
`pnpm run dev -- --inspect` from `apps/web` and opens the browser
automatically.

### Server-side debugging (VS Code)

1. Open the Debug panel.
2. Run **Next.js: debug server-side (apps/web)** or
   **Next.js: debug full stack (apps/web)**.

### Server-side debugging (CLI)

```bash
pnpm run dev -- --inspect
```

If you ever run the app inside Docker, use:

```bash
NODE_OPTIONS=--inspect=0.0.0.0 pnpm run dev
```

## Testing

### E2E (Playwright)

Run the full E2E suite:

```bash
pnpm run test:e2e
```

Unless `E2E_OIDC_ONLY` is set, the built-in web server also starts a local
Hardhat node on port `8545` from the contracts repository
(`E2E_CONTRACTS_PATH`, default `../zama/zentity-fhevm-contracts`), which the
`web3-hardhat` project (`E2E_RUN_WEB3=true`) uses. The Hardhat FHEVM plugin requires port
`8545` for its `localhost` network. `hardhat-workflow.spec.ts` signs and sends
transactions through an injected Hardhat test wallet, so it needs no browser
extension. Start the [FHE service](../fhe/README.md#run-locally) before running
`web3-hardhat`. The fixture registers a vault through the running web app, which
uses `FHE_SERVICE_URL` and the shared `INTERNAL_SERVICE_TOKEN`.

`metamask-hardhat.spec.ts` in the same project connects, signs, and sends a
transaction through the real MetaMask extension against that node, and
submits an attestation from the mnemonic's second account, which raises a consent signature
prompt followed by a transaction prompt. The
`web3-sepolia` project uses the same extension setup. Both drive MetaMask with
[dappwright](https://github.com/TenKeyLabs/dappwright). The first run
downloads MetaMask from GitHub into the system temp directory (set
`GITHUB_TOKEN` to avoid the unauthenticated rate limit), and each Playwright
worker starts with a fresh wallet that imports a seed phrase. dappwright keeps
that wallet profile per worker index under the temp directory, so do not run
two Playwright runs on one machine at the same time. Defaults, which you can
override with environment variables:

- `E2E_WALLET_SEED_PHRASE` defaults to Hardhat's public mnemonic. Use a seed
  phrase whose account holds SepoliaETH for the Sepolia run.
- `E2E_WALLET_PASSWORD` defaults to `Tester@1234`.
- `E2E_SEPOLIA_ACCOUNT_NAME` selects a MetaMask account by name before
  connecting. When unset, the first account is used.

MetaMask needs a full Chromium build, so dappwright launches it with
`--headless=new` unless Playwright runs headed (`--headed`, `--debug`, or the
UI mode). Playwright's headless shell has no extension support, so
`metamask-hardhat.spec.ts` and the Sepolia project need
`pnpm exec playwright install chromium` once.

If you run E2E against an existing dev server, set
`NEXT_PUBLIC_COOP=same-origin-allow-popups` so popup-based wallet SDKs can
communicate without COOP blocking them.

## Project Structure

```text
src/
├── app/                    # Next.js App Router
│   ├── (auth)/             # Auth routes (sign-in, sign-up, recovery)
│   ├── (dashboard)/        # Dashboard routes (authenticated)
│   ├── api/                # API routes
│   │   ├── auth/           # Authentication endpoints (better-auth)
│   │   ├── trpc/           # Internal app API (tRPC)
│   │   ├── zk/             # ZK artifacts + nationality helpers
│   │   ├── identity/       # Identity status endpoints
│   │   └── password/       # Password pwned checks
├── components/
│   ├── dashboard/          # Dashboard components
│   ├── sign-up/            # Sign-up wizard components
│   ├── verification/       # Dashboard verification components
│   └── ui/                 # Shared UI components (shadcn)
├── lib/                    # Utilities and helpers
└── hooks/                  # Custom React hooks
```

## API Routes

| Route | Method | Purpose |
| --- | --- | --- |
| `/api/auth/*` | Various | Auth (Better Auth, passkey, OAuth) |
| `/api/trpc/*` | Various | Internal APIs (zk, sign-up, verification) |
| `/api/fhe/enrollment/context` | POST | Create FHE enrollment context + token |
| `/api/fhe/enrollment/complete` | POST | Finalize FHE enrollment |
| `/api/fhe/enrollment/blob` | POST | Pre-auth encrypted blob upload |
| `/api/fhe/status` | POST | Persist FHE enrollment status for current user |
| `/api/confidential/relayer/[...path]` | Various | Server-side proxy for Zama relayer requests |
| `/api/zk/circuits` | GET | Circuit manifest (IDs, vkey hashes) |
| `/api/zk/circuits/[circuitType]/vkey` | GET | Circuit vkey + hash |
| `/api/password/pwned` | GET | HIBP range relay for the password breach pre-check (5-character prefix only) |

## Recovery Routes

| Route | Purpose |
| --- | --- |
| `/recovery/passkey` | Register a new passkey after magic-link sign-in and move the vault to it |
| `/recovery/password` | Request a password reset link |
| `/recovery/vault` | Connect sign-in methods that can't open the vault yet, or start over with new keys |

## ZK Proof Development

ZK circuits are in `noir-circuits/` and compiled with `pnpm circuits:compile`.

### BN254 Field Constraints

All circuit inputs must fit within the BN254 scalar field (~254 bits).
Cryptographic outputs (passkey PRF, OPAQUE export keys, SHA-256 hashes) are 256
bits and **must be reduced** before use:

```typescript
// Values exceeding field modulus cause proof generation to fail
const reduced = rawValue % BN254_FR_MODULUS;
```

See `../../docs/(protocols)/zk-architecture.md#bn254-field-constraints` for details.

### Worker Debug Logs

Enable worker logs in development:

```env
NEXT_PUBLIC_NOIR_DEBUG=true
```

## Privacy Features

The web application implements privacy-preserving patterns:

1. **Salted Commitments** — Names, document numbers, nationality stored as
   salted SHA256 hashes
2. **FHE Encryption** — birth_year_offset, country_code, compliance_level,
   liveness score encrypted with TFHE-rs (client-owned keys)
3. **ZK Proofs** — Age, document validity, face match, and nationality proofs
   via Noir/UltraHonk (client-side)
4. **Signed Claims** — OCR, liveness, and face match scores signed by the
   backend
5. **Compliance Derivation** — `deriveComplianceStatus()` pure function derives
   compliance level (`none`/`basic`/`full`/`chip`) from ZK proof existence +
   signed claim types, with no mutable booleans or DB access
6. **Base Compliance Mirror** — the validity delivery worker writes only wallet
   address, active attestation state, and numeric compliance level to Base for
   `isCompliant(address,uint8)` reads
7. **Transient Processing** — Images processed and discarded immediately
8. **Password Security** — Server-side blocked breached passwords
   (Better Auth) + privacy-preserving UX pre-check

No raw ID document images or extracted document fields are stored in plaintext
beyond minimal metadata. (Authentication still stores account email/name as
required for login.)

Details: `../../docs/(architecture)/attestation-privacy-architecture.md` |
`../../docs/(protocols)/password-security.md` |
`../../docs/adr/fhe/0005-base-compliance-mirror-for-payment-reads.md`

## Commitment & Proof Model

Zentity stores privacy-preserving artifacts across multiple tables:

- **identity_bundles** — user-level status + FHE key registration
- **identity_documents** — per-document commitments + metadata
- **proof_artifacts** — proof payloads + public inputs + metadata
- **verification_checks** — materialized compliance checks (7 per verification)
- **encrypted_attributes** — TFHE ciphertexts
  (birth_year_offset, country_code, compliance_level, liveness_score)
- **signed_claims** — server-signed OCR/liveness/face match claims
- **attestation_evidence** — policy_hash + proof_set_hash for audits
- **encrypted_secrets** — passkey-wrapped secrets (FHE keys, profile data)
- **secret_wrappers** — vault key wrappers per unlocking credential (passkey, password, wallet, recovery key) on the root secret; one vault-key wrapper on every other secret
- **passkey** — WebAuthn credential metadata (better-auth)

Important: proofs are bound to server-signed claims + document hash, but not yet
to cryptographic document signatures.

### Attribute Commitments vs. Single “Identity Commitment”

There are two common ways to structure a zk-identity scheme:

- **Commit individual attributes + prove claims directly**
  (what this repo does): store separate salted commitments (and separate proofs)
  per claim.
- **Commit to the full document once + prove all future claims about the
  commitment**: prove that a single commitment contains the fields from a
  valid, signed document, then all future statements (age, nationality group,
  etc.) are proven about that committed data.

Trade-offs:

- The current approach is simpler to implement and iterate on, but it does less
  to bind claims to document integrity and can require re-parsing/re-proving for
  new claim types.
- A single identity commitment enables stronger composability (one parse, many
  proofs) and can cryptographically bind all claims to signed data, but it
  typically requires larger circuits and more involved witness construction.

## Database Schema (high level)

The schema is defined in `apps/web/src/lib/db/schema/` and applied with
`pnpm run db:push` (no runtime migrations).
For a clean reset, delete the SQLite DB and rerun `pnpm run db:push`.

### Local + Docker Compose

Docker Compose starts the web container with `ZENTITY_DB_PUSH_ON_START=true`,
which applies the schema to the bind-mounted local SQLite file before the server
starts:

```bash
docker compose up --build
```

Set `ZENTITY_DB_PUSH_ON_START=false` when you want to manage schema application
manually with `pnpm run db:push`.

### Turso (production / CI)

Set the Turso env vars and run `pnpm run db:push` from CI or your local machine:

```bash
TURSO_DATABASE_URL=libsql://your-db.turso.io \
TURSO_AUTH_TOKEN=your-token \
pnpm run db:push
```

In Railway, configure `TURSO_DATABASE_URL` and `TURSO_AUTH_TOKEN` on the web
service.
For local SQLite files, use `TURSO_DATABASE_URL=file:./.data/dev.db`.

Note: `drizzle-kit push` needs a SQLite driver. This repo uses `@libsql/client`
in the environment that runs the command.

## Docker

```bash
docker build -t zentity-web .
docker run -p 3000:3000 zentity-web
```

## Vendored Packages

No npm packages are patched. Better Auth plugins without an upstream release
are vendored as tarballs in `vendor/`; see [`vendor/README.md`](vendor/README.md)
before replacing them with npm versions.

The Coinbase Wallet and Base Account connectors are optional peers of
`@wagmi/connectors`, which AppKit's wagmi adapter loads on demand. Keep them in
`optionalDependencies` unless the app imports a connector directly. AppKit
handles WalletConnect through its own universal provider, so
`@walletconnect/ethereum-provider` is not needed.

## License

This project is licensed under the [O'Saasy License](../../LICENSE)
([osaasy.dev](https://osaasy.dev/)) - a permissive open source license based on
MIT with a SaaS competition restriction.

See the [LICENSE](../../LICENSE) file for full terms.
