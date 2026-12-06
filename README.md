# OffboardZero

**Full-layer revocation and ownership-handover circuit breaker for Concordium Trusted Agents (`CIS-8` + `CIS-8004` + `AAuth` + `@x402/concordium`).**

Built for the **Concordium × Encode Club: Trusted Agents Hackathon**.

- **Live Zero-Wallet Judge Console**: [https://offboardzero.vercel.app](https://offboardzero.vercel.app)
- **Demo Video (2m 53s)**: [https://youtu.be/1jYOPOH0mdQ](https://youtu.be/1jYOPOH0mdQ)
- **Public Repository**: [https://github.com/GGGODLIN/offboardzero](https://github.com/GGGODLIN/offboardzero)

---

## The Real Problem OffboardZero Solves

When an AI agent is compromised, rotated, or sold/reassigned on Concordium, calling a single contract revoke is **not enough**:

1. **Up to 61-Minute Ghost-Session Exposure (`AAuth`)**: Official Concordium AAuth agent tokens (`aa-agent+jwt`) are stateless JWTs valid for **1 hour** (`exp`), and the upstream AAuth issuer caches on-chain lookups for **60 seconds** (an up to 61-minute combined worst-case window; in our live Testnet run below, **59m 26s** remained on the pre-revoke JWT after on-chain revocation finalized). Even after both `CIS-8` and `CIS-8004` are finalized `Revoked` on-chain, an unmodified AAuth resource (`https://whoami.aauth.dev/`) still returns **`HTTP 200 OK`** for the pre-revoke JWT until `exp`.
2. **Sponsored Gas / Payment Leak (`@x402/concordium` V1)**: A facilitator sponsor signing V1 gasless transactions without a serialized pre-sign kill-list and live ownership check can still pay for a revoked or mid-transfer agent.
3. **Ownership Transfer Payable Split (`CIS-8004.transfer`)**: Transferring an `Active` badge from Owner A to Owner B clears `agent_wallet` on-chain. Once Owner B calls `setAgentWallet`, any pre-transfer invoice accepted under Owner A must be **halted** (`HALTED_OWNER_CHANGED`) — never silently paid to Owner B — while post-transfer invoices accepted under Owner B settle cleanly via `@x402/concordium`. Even an `A → B → A` round-trip is caught via `custodyEpochTransferBlock`.

OffboardZero solves all three with two separate crash-resumable state machines (`planOffboardNextStep` vs. `planTransferNextStep`), direct zero-cache on-chain verification (`verifyConcordiumAgentToken`), a serialized `SponsoredSettlementGate`, a 3-minute on-call diagnostic CLI (`npm run cli:diagnose`), and a zero-wallet live Judge Console.

---

## Live Concordium Testnet Evidence (Run `offboardzero-2026-12-06T10-43-58-a0c6fd`)

Every transaction below was executed and finalized live on **Concordium Testnet** (`ccd:4221332d34e1694168c2a0c0b3fd0f27`, CIS-8 `<12801,0>`, CIS-8004 `<12802,0>`):

### Scenario A — Permanent Offboarding (Badge `#1820`)

| Step | Finalized Block | Concordium Testnet Transaction |
| --- | --- | --- |
| 1. `CIS-8` Register (`aauth:agent`) | `#51747340` | [`ecb752abfce6...`](https://ccdexplorer.io/testnet/transaction/ecb752abfce6d9d39aa9bd0a349d583acaa0188601dcc027fd93a9cf43af2d9a) |
| 2. `CIS-8004` Register Badge `#1820` | `#51747346` | [`852fa66d87f9...`](https://ccdexplorer.io/testnet/transaction/852fa66d87f92f76e7e44be616590a28c848d9885afdcf3ec01f7f9e14e55b24) |
| 3. `CIS-8` Revoke Key Binding (First) | `#51747354` | [`ceca102dc262...`](https://ccdexplorer.io/testnet/transaction/ceca102dc262696a1382fc4200d063575f6864281acad462ec202644bdca7625) |
| 4. `CIS-8004` Revoke Badge `#1820` (Second) | `#51747363` | [`1bf7bb33482f...`](https://ccdexplorer.io/testnet/transaction/1bf7bb33482fe5f3e94c664735e9c3100ebcafbe8095b98e25a5580082da35ec) |

**3-Probe Causal Contrast & Pre-Broadcast Sponsor Freeze (JWT `fp: 6c2e1953c50f528c`, `exp: 2026-12-06T11:44:23Z` — ~59 min 26 s post-revoke ghost window):**
- **Local Sponsor Freeze Before Broadcast** (`10:44:27.837Z`, prior to `CIS-8` revoke broadcast at `10:44:29.020Z` and T1 finalization at `10:44:56.747Z`): **`BLOCKED_KILL_LIST`** (`sponsorSignAttempted: false`, `0 CCD` spent).
- **Without OffboardZero** (`whoami.aauth.dev` post-revoke): **`HTTP 200 OK`** (ghost session still open for the remaining **59m 26s** until `exp`).
- **With OffboardZero Direct On-Chain Verify** (`verifyConcordiumAgentToken`, 0s cache): **`REFUSED (badge_not_active)`** immediately after block `#51747363` (T1 `10:44:56.747Z`).
- **Post-60s-Cache Upstream Issuer Re-Enroll** (`aauth-testnet.agentcards.site`, T2 `10:46:10.469Z`): **`HTTP 403 (hint_mismatch)`** once the documented 60-second upstream cache expires.

### Scenario B — Ownership Transfer A → B & Payable Invoice Split (Badge `#1821`)

| Step | Finalized Block | Concordium Testnet Transaction |
| --- | --- | --- |
| 1. `CIS-8004` Register Badge `#1821` (Owner A) | `#51747370` | [`3a1597799649...`](https://ccdexplorer.io/testnet/transaction/3a1597799649cdd223ed08fc396b4c5f327f6ee3314e1b2069609abcbd042581) |
| 2. `CIS-8004.transfer` (Owner A → Owner B, clears `agentWallet` to `null`) | `#51747375` | [`31fce666ad38...`](https://ccdexplorer.io/testnet/transaction/31fce666ad3838c687beb4349c7cd71c503fdebbf59557479bf392abf3906132) |
| 3. `CIS-8004` `setAgentWallet` (Owner B sets new payee) | `#51747379` | [`5623fa1a49bf...`](https://ccdexplorer.io/testnet/transaction/5623fa1a49bf18afbe9e91fee09f04d626fafeb2f616d7d3860128ebb2dcd65d) |
| 4. `@x402/concordium` V1 Sponsored Settlement (`0.5 CCD`, gas paid by sponsor) | `#51747384` | [`673b53c995b0...`](https://ccdexplorer.io/testnet/transaction/673b53c995b0b9e8033f51e62218e39219ce1feffc9fb4ed17ce7fb2894f3fc4) |

- **Pre-Transfer Invoice A** (`ownerAtAcceptance = Owner A`): **`HALTED_OWNER_CHANGED`** (`sponsorSignAttempted: false`).
- **Post-Transfer Invoice B** (`ownerAtAcceptance = Owner B`, `custodyEpochTransferBlock = 51747375`): **`SETTLED_FINALIZED`** gaslessly via `@x402/concordium@2.32.0`.

---

## Screenshots

| Hero Causal Contrast | Live Testnet Re-Verification | Ownership Handover & Invoice Split |
| --- | --- | --- |
| ![Hero Causal Contrast](docs/screens/01-hero-causal-contrast.png) | ![Live Testnet Verify](docs/screens/02-live-verify-verified.png) | ![Transfer Invoice Split](docs/screens/03-transfer-invoice-split.png) |

---

## Architecture & Core Invariants

```
src/
├── core/
│   ├── types.ts              # Canonical receipts, probes, lifecycle & diagnostic schemas
│   ├── canonical.ts          # Network profiles, canonicalBadgeId, CIS-2 decoder, JWT redactor, CIS-8004 transfer encoder
│   ├── verify-concordium.ts  # Direct zero-cache chain verifier (confirmed / no_claim / refused / not_confirmed)
│   ├── lifecycle.ts          # Two separate crash-resumable state machines (offboard vs. transfer)
│   ├── settlement-gate.ts    # Serialized x402 sponsor boundary (kill-list, custody-epoch anti-replay, idempotency, memo block)
│   ├── diagnose.ts           # 3-minute root-cause evaluator
│   └── __tests__/            # Vitest unit tests covering state machines, persistence, round-trip, and redaction invariants
├── concordium/
│   ├── mcp-client.ts         # Official Hosted Agent Registry MCP JSON-RPC client with retries
│   ├── network.ts            # gRPC v2 client, startup genesis guard, retry-wrapped finality + readback
│   ├── aauth-client.ts       # RFC 9421 @aauth/agent enroll + 3-probe redacted verifier
│   ├── live-verify.ts        # Zero-key read-only live verifier backing /api/live-verify & cli:diagnose
│   └── runner.ts             # Full end-to-end live Testnet scenario runner
├── cli/index.ts              # CLI: run-testnet-demo | diagnose | verify-live
└── app/                      # Next.js 15 Zero-Wallet Judge Console + /api/live-verify + /api/diagnose
```

### Upstream Protocol Finding (Concordium Hosted MCP `build_transfer`)

During live Concordium Testnet verification, calling Hosted MCP `build_transfer` emitted a double-length-prefixed `TokenIdU64` parameter (`0100 09 08 <8B u64 LE> ...`), which Concordium Testnet rejected with `RejectedReceive -2147483648` (ParseError). Inspecting finalized CIS-8004 transfers confirmed canonical encoding is single-prefixed (`0100 08 <8B u64 LE> 01 00 <32B from> 00 <32B to> 0000`). OffboardZero implements and unit-tests `encodeCis8004TransferParam()` directly so ownership transfer finalizes deterministically on Testnet and Mainnet.

---

## Quick Start (Zero Keys Required for Verification; Node.js >= 22.13)

```bash
npm install
npm test                  # Run core invariant tests (state machines, persistence, sponsor gate, round-trip, redaction)
npm run cli:diagnose      # Live read-only verification of all 8 Testnet txs + CIS-8/CIS-8004 state
npm run dev               # Open http://localhost:3000 Judge Console
```

To execute a brand-new live Testnet run with your own disposable funded Testnet accounts:

```bash
# Point OFFBOARDZERO_ACCOUNTS_PATH to a 0600 JSON file containing ownerA, ownerB, and sponsor testnet keys
OFFBOARDZERO_ACCOUNTS_PATH=~/.config/offboardzero-testnet/accounts.json npm run cli:demo
```

---

## Path to Production (Concordium Mainnet)

1. **Zero-Code Mainnet Profile Swap**: Switch `TESTNET_PROFILE` → `MAINNET_PROFILE` (`cis8: <10081,0>`, `cis8004: <10082,0>`, `aauthIssuer: https://aauth.agentcards.site`, `genesisHash: 9dd9ca4d...`). Canonical badge IDs (`ccd:<genesisPrefix16>:<index>,<subindex>:<tokenId>`) isolate Testnet and Mainnet state cleanly.
2. **Production Enforcement Drop-In**: **After standard AAuth RFC 9421 + JWT signature/exp verification**, mount `verifyConcordiumAgentToken()` on protected AAuth resource routes to eliminate the 1-hour stateless JWT ghost window, and wrap `@x402/concordium` facilitator sponsors with `SponsoredSettlementGate` backed by Postgres/Redis advisory locks and AWS KMS / HSM signing.
3. **Enterprise LEI Identity, PLT Stablecoins & Lawful Anonymity Revoker Boundaries**: Upgrade agent owners to verified **LEI corporate identities**, settle post-transfer invoices in **PLT stablecoins (`USDR` / `EURR`)** via `@x402/concordium`, and preserve Concordium's **lawful Anonymity Revoker disclosure boundaries** — receipts store zero raw JWTs, zero RFC 9421 signatures, and zero on-chain PII memos (`BLOCKED_MEMO_FORBIDDEN`).

---

## License

MIT — see [LICENSE](LICENSE).
