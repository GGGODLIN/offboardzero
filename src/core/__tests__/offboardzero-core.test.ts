import { describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { reconcileRunState } from '../../concordium/runner';
import {
  MAINNET_PROFILE,
  SponsoredSettlementGate,
  TESTNET_PROFILE,
  buildCanonicalBadgeId,
  diagnoseRun,
  encodeCis8004TransferParam,
  parseCanonicalBadgeId,
  parseCis2ShortBadgeAddress,
  planOffboardNextStep,
  planTransferNextStep,
  reassignInvoiceCreditor,
  redactJwtMetadata,
  verifyConcordiumAgentToken,
  type ChainStateLookup,
  type ConcordiumChainReader,
  type InvoiceSnapshot,
  type OnChainAgentRecord,
  type OnChainCis8Binding,
  type RunReceipt,
  type TxReceipt,
} from '../index';
import { classifyReenrollOutcome, parseRetryAfterSeconds } from '../../concordium/aauth-client';
import { FileGateStateStore } from '../../concordium/gate-store';
import { inspectConcordiumX402Payload } from '../../concordium/x402-inspect';
import { parseAndProjectRunReceipt } from '../../lib/receipt-loader';

const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

function base58CheckEncode(payload: Buffer): string {
  const h1 = createHash('sha256').update(payload).digest();
  const h2 = createHash('sha256').update(h1).digest();
  const full = Buffer.concat([payload, h2.subarray(0, 4)]);
  let num = BigInt(`0x${full.toString('hex')}`);
  let encoded = '';
  while (num > 0n) {
    const rem = Number(num % 58n);
    encoded = BASE58_ALPHABET[rem] + encoded;
    num /= 58n;
  }
  for (const byte of full) {
    if (byte === 0) encoded = `1${encoded}`;
    else break;
  }
  return encoded;
}

function encodeLeb128(value: number): Buffer {
  const bytes: number[] = [];
  let v = value;
  do {
    let b = v & 0x7f;
    v >>>= 7;
    if (v !== 0) b |= 0x80;
    bytes.push(b);
  } while (v !== 0);
  return Buffer.from(bytes);
}

function buildTestCis2ShortAddress(index: number, subindex: number, tokenId: bigint): string {
  const idBuf = Buffer.alloc(8);
  idBuf.writeBigUInt64LE(tokenId);
  const payload = Buffer.concat([Buffer.from([0x02]), encodeLeb128(index), encodeLeb128(subindex), idBuf]);
  return base58CheckEncode(payload);
}

function buildMockJwt(claims: Record<string, unknown>): string {
  const hdr = Buffer.from(JSON.stringify({ typ: 'aa-agent+jwt', alg: 'EdDSA' })).toString('base64url');
  const body = Buffer.from(JSON.stringify(claims)).toString('base64url');
  const sig = Buffer.from('mock-signature-never-persisted-raw').toString('base64url');
  return `${hdr}.${body}.${sig}`;
}

const PUBKEY_HEX = '11'.repeat(32);
const PUBKEY_B64U = Buffer.from(PUBKEY_HEX, 'hex').toString('base64url');
const OWNER_A = '44YWY8aSF3vhxvZ8168G9RePgc1DRGfLQbSFoXf6koBKoRAYXb';
const OWNER_B = '3mgeQLLsqDrzHqSTxn4uEFBzsSHPG3Dkg94FPmyb9gUEU3LpvF';
const SPONSOR = '4PHWXGaNLG2AuwG1oPRQNmCtftvXxj1VMBQWyZES2s9UAD4GZe';

function makeValidJwt(
  tokenId = 1813n,
  owner = OWNER_A,
  network = TESTNET_PROFILE.caip2,
  contractIndex = 12802,
): string {
  const shortAddr = buildTestCis2ShortAddress(contractIndex, 0, tokenId);
  return buildMockJwt({
    iss: TESTNET_PROFILE.aauthIssuer,
    sub: `aauth:agent:${PUBKEY_HEX.slice(0, 12)}`,
    iat: 1_796_540_000,
    exp: 1_796_543_600,
    cnf: { jwk: { kty: 'OKP', crv: 'Ed25519', x: PUBKEY_B64U } },
    concordium: {
      network,
      owner,
      badge: `${network}/cis-2:${shortAddr}`,
      cis8: { namespace: 'aauth:agent', key_type: 'ed25519' },
    },
  });
}

function makeTxReceipt(step: TxReceipt['step'], txHash: string, blockHeight = 100): TxReceipt {
  return {
    runId: 'run-test-1',
    step,
    source: step === 'X402_SPONSORED_SETTLEMENT' ? 'x402_facilitator' : 'concordium_grpc',
    networkGenesis: TESTNET_PROFILE.genesisHash,
    rpcEndpoint: 'grpc.testnet.concordium.com:20000',
    sender: OWNER_A,
    txHash,
    submittedAt: '2026-12-06T09:00:00.000Z',
    chainStatus: 'finalized',
    executionOutcome: 'success',
    rejectReason: null,
    blockHash: 'aa'.repeat(32),
    blockHeight,
    observedAt: '2026-12-06T09:00:08.000Z',
    explorerUrl: `${TESTNET_PROFILE.explorerTxBase}${txHash}`,
    ccdscanUrl: `${TESTNET_PROFILE.ccdscanTxBase}${txHash}`,
    readbackConfirmed: true,
    readbackDetail: 'ok',
  };
}

describe('canonical IDs, CIS-8004 transfer encoding, CIS-2 decoder bounds, and JWT redaction', () => {
  it('isolates colliding tokenIds across Testnet and Mainnet', () => {
    const testId = buildCanonicalBadgeId(TESTNET_PROFILE.genesisHash, TESTNET_PROFILE.cis8004, '42');
    const mainId = buildCanonicalBadgeId(MAINNET_PROFILE.genesisHash, MAINNET_PROFILE.cis8004, '42');
    expect(testId).not.toBe(mainId);
    expect(parseCanonicalBadgeId(testId)).toEqual({
      genesisPrefix16: TESTNET_PROFILE.genesisHash.slice(0, 16),
      cis8004: { index: 12802, subindex: 0 },
      tokenId: '42',
    });
  });

  it('encodes CIS-8004 transfer param without the hosted MCP double-length-prefix bug', () => {
    const from = new Uint8Array(32).fill(0xaa);
    const to = new Uint8Array(32).fill(0xbb);
    const hex = encodeCis8004TransferParam(1814n, from, to);
    expect(hex.startsWith('01000816070000000000000100')).toBe(true);
    expect(hex.endsWith('0000')).toBe(true);
    expect(hex.length).toBe((2 + 1 + 8 + 1 + 1 + 32 + 1 + 32 + 2) * 2);
  });

  it('decodes valid CIS-2 badge address as bigint and rejects overlong LEB128 / oversized Base58Check', () => {
    const shortAddr = buildTestCis2ShortAddress(12802, 0, 1813n);
    expect(parseCis2ShortBadgeAddress(shortAddr)).toEqual({ index: 12802n, subindex: 0n, tokenId: '1813' });

    // Oversized Base58 string rejected before BigInt loop
    expect(() => parseCis2ShortBadgeAddress('1'.repeat(200))).toThrow(/out of bounds/i);

    // Non-canonical overlong LEB128 (0x81 0x00 instead of 0x01)
    const idBuf = Buffer.alloc(8);
    idBuf.writeBigUInt64LE(1n);
    const overlongPayload = Buffer.concat([Buffer.from([0x02, 0x81, 0x00, 0x00]), idBuf]);
    expect(() => parseCis2ShortBadgeAddress(base58CheckEncode(overlongPayload))).toThrow(/Non-canonical/i);
  });

  it('redacts JWT without leaking raw token and distinguishes absent vs malformed concordium claim', () => {
    const jwt = makeValidJwt(1813n);
    const summary = redactJwtMetadata(jwt);
    expect(summary.concordiumClaimPresent).toBe(true);
    expect(summary.concordiumClaim?.owner).toBe(OWNER_A);
    expect(summary.cnfPublicKeyHex).toBe(PUBKEY_HEX);
    expect(summary.tokenFingerprintSha256Prefix).toHaveLength(16);
    expect(JSON.stringify(summary)).not.toContain('mock-signature-never-persisted-raw');

    const absentJwt = buildMockJwt({ iss: 'https://example.com', sub: 'a', iat: 1, exp: 2 });
    expect(redactJwtMetadata(absentJwt).concordiumClaimPresent).toBe(false);

    const malformedJwt = buildMockJwt({ iss: 'https://example.com', concordium: { network: TESTNET_PROFILE.caip2 } });
    const malSummary = redactJwtMetadata(malformedJwt);
    expect(malSummary.concordiumClaimPresent).toBe(true);
    expect(malSummary.concordiumClaimMalformedReason).toBeTruthy();
  });
});

describe('verifyConcordiumAgentToken', () => {
  const baseAgent: OnChainAgentRecord = {
    tokenId: '1813',
    tokenAddress: buildTestCis2ShortAddress(12802, 0, 1813n),
    ownerAccount: OWNER_A,
    agentUri: 'https://offboardzero.dev/agent.json',
    agentWallet: OWNER_A,
    status: 'Active',
    registeredAt: '2026-12-06T09:00:00Z',
    revokedAt: null,
    revocationReason: null,
    custodyEpoch: { state: 'no_transfers' },
  };
  const baseBinding: OnChainCis8Binding = {
    owner: OWNER_A,
    externalKey: { namespace: 'aauth:agent', keyType: 'ed25519', publicKeyHex: PUBKEY_HEX },
    status: 'Active',
    lastUpdated: '2026-12-06T09:00:00Z',
  };

  function makeReader(overrides: Partial<ConcordiumChainReader> = {}): ConcordiumChainReader {
    return {
      getObservedNetwork: async () => ({
        caip2: TESTNET_PROFILE.caip2,
        genesisHash: TESTNET_PROFILE.genesisHash,
        finalizedBlockHeight: 5000,
      }),
      getAgent: async () => baseAgent,
      getCis8Binding: async () => baseBinding,
      getAgentByExternalReference: async () => baseAgent,
      ...overrides,
    };
  }

  it('returns confirmed when badge, CIS-8 binding, and external reference are all Active and aligned', async () => {
    const res = await verifyConcordiumAgentToken(makeValidJwt(1813n), {
      profile: TESTNET_PROFILE,
      reader: makeReader(),
    });
    expect(res.status).toBe('confirmed');
    if (res.status === 'confirmed') {
      expect(res.tokenId).toBe('1813');
      expect(res.owner).toBe(OWNER_A);
    }
  });

  it('returns no_claim when concordium absent, and refused(malformed_claim) when present but incomplete or invalid cis8', async () => {
    const noClaimJwt = buildMockJwt({ iss: TESTNET_PROFILE.aauthIssuer, sub: 'x', iat: 1, exp: 2 });
    expect(await verifyConcordiumAgentToken(noClaimJwt, { profile: TESTNET_PROFILE, reader: makeReader() })).toEqual({
      status: 'no_claim',
    });

    const partialClaimJwt = buildMockJwt({
      iss: TESTNET_PROFILE.aauthIssuer,
      concordium: { network: TESTNET_PROFILE.caip2, owner: OWNER_A },
    });
    expect(await verifyConcordiumAgentToken(partialClaimJwt, { profile: TESTNET_PROFILE, reader: makeReader() })).toMatchObject({
      status: 'refused',
      reason: 'malformed_claim',
    });

    const badCis8Jwt = buildMockJwt({
      iss: TESTNET_PROFILE.aauthIssuer,
      cnf: { jwk: { kty: 'OKP', crv: 'Ed25519', x: PUBKEY_B64U } },
      concordium: {
        network: TESTNET_PROFILE.caip2,
        owner: OWNER_A,
        badge: `${TESTNET_PROFILE.caip2}/cis-2:${buildTestCis2ShortAddress(12802, 0, 1813n)}`,
        cis8: { namespace: 'aauth:agent' }, // missing key_type!
      },
    });
    expect(await verifyConcordiumAgentToken(badCis8Jwt, { profile: TESTNET_PROFILE, reader: makeReader() })).toMatchObject({
      status: 'refused',
      reason: 'malformed_claim',
    });
  });

  it('returns refused(badge_not_active) after CIS-8004 revoke and refused(key_binding_revoked) after CIS-8 revoke', async () => {
    const r1 = await verifyConcordiumAgentToken(makeValidJwt(1813n), {
      profile: TESTNET_PROFILE,
      reader: makeReader({ getAgent: async () => ({ ...baseAgent, status: 'Revoked' }) }),
    });
    expect(r1).toMatchObject({ status: 'refused', reason: 'badge_not_active' });

    const r2 = await verifyConcordiumAgentToken(makeValidJwt(1813n), {
      profile: TESTNET_PROFILE,
      reader: makeReader({ getCis8Binding: async () => ({ ...baseBinding, status: 'Revoked' }) }),
    });
    expect(r2).toMatchObject({ status: 'refused', reason: 'key_binding_revoked' });
  });

  it('returns not_confirmed (never refused) on node genesis mismatch or RPC failure', async () => {
    const wrongNet = await verifyConcordiumAgentToken(makeValidJwt(1813n), {
      profile: TESTNET_PROFILE,
      reader: makeReader({
        getObservedNetwork: async () => ({
          caip2: MAINNET_PROFILE.caip2,
          genesisHash: MAINNET_PROFILE.genesisHash,
          finalizedBlockHeight: 9999,
        }),
      }),
    });
    expect(wrongNet).toMatchObject({ status: 'not_confirmed', reason: 'node_network_mismatch' });

    const rpcDown = await verifyConcordiumAgentToken(makeValidJwt(1813n), {
      profile: TESTNET_PROFILE,
      reader: makeReader({
        getAgent: async () => {
          throw new Error('502 Bad Gateway');
        },
      }),
    });
    expect(rpcDown).toMatchObject({ status: 'not_confirmed', reason: 'chain_error' });
  });
});

describe('crash-resumable lifecycle state machines', () => {
  const canonical = buildCanonicalBadgeId(TESTNET_PROFILE.genesisHash, TESTNET_PROFILE.cis8004, '1813');
  const activeCis8: OnChainCis8Binding = {
    owner: OWNER_A,
    externalKey: { namespace: 'aauth:agent', keyType: 'ed25519', publicKeyHex: PUBKEY_HEX },
    status: 'Active',
    lastUpdated: null,
  };
  const activeBadge: OnChainAgentRecord = {
    tokenId: '1813',
    tokenAddress: 'addr',
    ownerAccount: OWNER_A,
    agentUri: null,
    agentWallet: OWNER_A,
    status: 'Active',
    registeredAt: null,
    revokedAt: null,
    revocationReason: null,
    custodyEpoch: { state: 'no_transfers' },
  };

  it('enforces freeze -> drain -> CIS-8 revoke -> CIS-8004 revoke and resumes cleanly after mid-flight crash', () => {
    expect(
      planOffboardNextStep(
        { canonicalBadgeId: canonical, freezeMode: 'ACTIVE', inFlightInvoiceCount: 0, cis8RevokeTx: null, cis8004RevokeTx: null },
        activeCis8,
        activeBadge,
      ).action,
    ).toBe('FREEZE_LOCAL');

    expect(
      planOffboardNextStep(
        { canonicalBadgeId: canonical, freezeMode: 'FROZEN_OFFBOARDING', inFlightInvoiceCount: 1, cis8RevokeTx: null, cis8004RevokeTx: null },
        activeCis8,
        activeBadge,
      ).action,
    ).toBe('WAIT_INFLIGHT');

    expect(
      planOffboardNextStep(
        { canonicalBadgeId: canonical, freezeMode: 'FROZEN_OFFBOARDING', inFlightInvoiceCount: 0, cis8RevokeTx: null, cis8004RevokeTx: null },
        { ...activeCis8, status: 'Revoked' },
        activeBadge,
      ).action,
    ).toBe('SUBMIT_CIS8004_REVOKE');

    expect(
      planOffboardNextStep(
        { canonicalBadgeId: canonical, freezeMode: 'FROZEN_OFFBOARDING', inFlightInvoiceCount: 0, cis8RevokeTx: null, cis8004RevokeTx: null },
        { ...activeCis8, status: 'Revoked' },
        { ...activeBadge, status: 'Revoked' },
      ).action,
    ).toBe('COMPLETE_REVOKED_PERMANENT');
  });

  it('keeps transfer state machine distinct from offboarding and requires Owner B setAgentWallet after wallet clear', () => {
    const baseOp = {
      canonicalBadgeId: canonical,
      fromOwner: OWNER_A,
      toOwner: OWNER_B,
      freezeMode: 'FROZEN_TRANSFERRING' as const,
      inFlightInvoiceCount: 0,
      transferTx: null,
      setWalletTx: null,
    };

    expect(planTransferNextStep(baseOp, activeBadge).action).toBe('SUBMIT_CIS8004_TRANSFER');

    const afterTransfer: OnChainAgentRecord = {
      ...activeBadge,
      ownerAccount: OWNER_B,
      agentWallet: null,
      custodyEpoch: { state: 'transferred', lastTransferBlockHeight: 777 },
    };
    expect(planTransferNextStep(baseOp, afterTransfer).action).toBe('SUBMIT_SET_WALLET_B');

    const afterSetWallet: OnChainAgentRecord = { ...afterTransfer, agentWallet: OWNER_B };
    expect(planTransferNextStep(baseOp, afterSetWallet)).toMatchObject({
      action: 'COMPLETE_TRANSFER_READY',
      custodyEpochTransferBlock: 777,
    });
  });
});

describe('SponsoredSettlementGate persistence, safety, and reconciliation invariants', () => {
  const canonical = buildCanonicalBadgeId(TESTNET_PROFILE.genesisHash, TESTNET_PROFILE.cis8004, '1814');

  function makeInvoice(overrides: Partial<InvoiceSnapshot> = {}): InvoiceSnapshot {
    return {
      invoiceId: 'inv-1',
      version: 1,
      label: 'Test Invoice',
      canonicalBadgeId: canonical,
      tokenId: '1814',
      amountMicroCcd: '100000',
      payTo: OWNER_A,
      ownerAtAcceptance: OWNER_A,
      agentWalletAtAcceptance: OWNER_A,
      custodyEpochTransferBlock: null,
      acceptedAtBlockHeight: 100,
      acceptedAt: '2026-12-06T09:00:00.000Z',
      ...overrides,
    };
  }

  function makePayloadCheck(inv: InvoiceSnapshot, hasMemo = false) {
    return {
      asset: 'CCD',
      amountMicroCcd: inv.amountMicroCcd,
      payTo: inv.payTo,
      hasMemo,
    };
  }

  function makeLookup(agent: OnChainAgentRecord | null): ChainStateLookup {
    return {
      readBadgeState: async () => ({ ok: true, agent, observedBlockHeight: 120 }),
    };
  }

  const baseAgent: OnChainAgentRecord = {
    tokenId: '1814',
    tokenAddress: 'addr',
    ownerAccount: OWNER_A,
    agentUri: null,
    agentWallet: OWNER_A,
    status: 'Active',
    registeredAt: null,
    revokedAt: null,
    revocationReason: null,
    custodyEpoch: { state: 'no_transfers' },
  };

  it('rejects transferWithMemo, payload mismatch, and enforces terminal REVOKED_PERMANENT freeze', async () => {
    const gate = new SponsoredSettlementGate(TESTNET_PROFILE, 'run-1');
    let signCalled = false;

    const invMemo = makeInvoice({ invoiceId: 'inv-memo' });
    const memoRes = await gate.settleInvoice(
      {
        invoice: invMemo,
        payloadCheck: makePayloadCheck(invMemo, true),
        executeSponsoredSettlement: async () => {
          signCalled = true;
          return { success: true, txHash: '01'.repeat(32), blockHeight: 121 };
        },
      },
      makeLookup(baseAgent),
    );
    expect(memoRes.decision).toBe('BLOCKED_MEMO_FORBIDDEN');
    expect(signCalled).toBe(false);

    const invTamper = makeInvoice({ invoiceId: 'inv-tamper' });
    const tamperRes = await gate.settleInvoice(
      {
        invoice: invTamper,
        payloadCheck: { asset: 'CCD', amountMicroCcd: '999999999', payTo: OWNER_B, hasMemo: false },
        executeSponsoredSettlement: async () => {
          signCalled = true;
          return { success: true, txHash: '01'.repeat(32), blockHeight: 121 };
        },
      },
      makeLookup(baseAgent),
    );
    expect(tamperRes.decision).toBe('BLOCKED_PAYLOAD_MISMATCH');
    expect(signCalled).toBe(false);

    await gate.setFreezeMode('1814', 'REVOKED_PERMANENT', 'Offboarded');
    await expect(gate.setFreezeMode('1814', 'ACTIVE', 'Attempt unfreeze')).rejects.toThrow(/REVOKED_PERMANENT/);

    const invKill = makeInvoice({ invoiceId: 'inv-kill' });
    const killRes = await gate.settleInvoice(
      {
        invoice: invKill,
        payloadCheck: makePayloadCheck(invKill),
        executeSponsoredSettlement: async () => {
          signCalled = true;
          return { success: true, txHash: '02'.repeat(32), blockHeight: 122 };
        },
      },
      makeLookup(baseAgent),
    );
    expect(killRes.decision).toBe('BLOCKED_KILL_LIST');
    expect(killRes.sponsorSignAttempted).toBe(false);
    expect(signCalled).toBe(false);
  });

  it('fails closed on unknown custody history and catches A -> B -> A round-trip via custodyEpoch', async () => {
    const gate = new SponsoredSettlementGate(TESTNET_PROFILE, 'run-1');

    const invUnknown = makeInvoice({ invoiceId: 'inv-unknown-hist' });
    const unknownRes = await gate.settleInvoice(
      {
        invoice: invUnknown,
        payloadCheck: makePayloadCheck(invUnknown),
        executeSponsoredSettlement: async () => ({ success: true, txHash: '03'.repeat(32), blockHeight: 560 }),
      },
      makeLookup({ ...baseAgent, custodyEpoch: { state: 'unknown', reason: 'mcp_502' } }),
    );
    expect(unknownRes.decision).toBe('BLOCKED_CHAIN_UNCONFIRMED');

    const invRoundTrip = makeInvoice({ invoiceId: 'inv-roundtrip', custodyEpochTransferBlock: null });
    const roundTripRes = await gate.settleInvoice(
      {
        invoice: invRoundTrip,
        payloadCheck: makePayloadCheck(invRoundTrip),
        executeSponsoredSettlement: async () => ({ success: true, txHash: '03'.repeat(32), blockHeight: 560 }),
      },
      makeLookup({
        ...baseAgent,
        ownerAccount: OWNER_A,
        agentWallet: OWNER_A,
        custodyEpoch: { state: 'transferred', lastTransferBlockHeight: 555 },
      }),
    );
    expect(roundTripRes.decision).toBe('HALTED_EPOCH_CHANGED');
    expect(roundTripRes.sponsorSignAttempted).toBe(false);
  });

  it('persists PENDING_RECONCILE and REVOKED_PERMANENT across gate restarts and reconciles cleanly', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'offboardzero-gate-'));
    try {
      const stateFile = join(dir, 'gate.json');
      let attempts = 0;

      // Process 1: broadcast times out -> persisted PENDING_RECONCILE
      const gate1 = new SponsoredSettlementGate(TESTNET_PROFILE, 'run-1', new FileGateStateStore(stateFile));
      const inv = makeInvoice({ invoiceId: 'inv-restart-1' });
      const first = await gate1.settleInvoice(
        {
          invoice: inv,
          payloadCheck: makePayloadCheck(inv),
          executeSponsoredSettlement: async () => {
            attempts += 1;
            return {
              success: false,
              txHash: '04'.repeat(32),
              blockHeight: null,
              timedOutAfterBroadcast: true,
              errorReason: '502 timeout',
            };
          },
        },
        makeLookup(baseAgent),
      );
      expect(first.decision).toBe('PENDING_RECONCILE');
      expect(gate1.countInFlightForBadge(canonical)).toBe(1);

      // Process 2 (fresh gate reading same stateFile): retry MUST NOT double-sign!
      const gate2 = new SponsoredSettlementGate(TESTNET_PROFILE, 'run-1', new FileGateStateStore(stateFile));
      const second = await gate2.settleInvoice(
        {
          invoice: inv,
          payloadCheck: makePayloadCheck(inv),
          executeSponsoredSettlement: async () => {
            attempts += 1;
            return { success: true, txHash: '05'.repeat(32), blockHeight: 125 };
          },
        },
        makeLookup(baseAgent),
      );
      expect(second.decision).toBe('PENDING_RECONCILE');
      expect(attempts).toBe(1);

      // Explicit reconciliation marks invoice settled -> subsequent calls return settled receipt without re-signing
      await gate2.reconcilePendingInvoice('inv-restart-1', {
        resolution: 'finalized_success',
        txHash: '04'.repeat(32),
      });
      expect(gate2.countInFlightForBadge(canonical)).toBe(0);
      const afterReconcile = await gate2.settleInvoice(
        {
          invoice: inv,
          payloadCheck: makePayloadCheck(inv),
          executeSponsoredSettlement: async () => {
            attempts += 1;
            return { success: true, txHash: '09'.repeat(32), blockHeight: 130 };
          },
        },
        makeLookup(baseAgent),
      );
      expect(afterReconcile.decision).toBe('SETTLED_FINALIZED');
      expect(afterReconcile.txHash).toBe('04'.repeat(32));
      expect(attempts).toBe(1);

      // Terminal `settled` reservation cannot be deleted or overwritten by a late reconcile call
      await expect(
        gate2.reconcilePendingInvoice('inv-restart-1', { resolution: 'confirmed_failed_or_expired' }),
      ).rejects.toThrow(/terminal "settled"/i);

      // Reassigning a settled or non-halted invoice is rejected; halted invoice without reservation succeeds
      expect(() =>
        reassignInvoiceCreditor(inv, {
          newInvoiceId: 'inv-bad',
          newOwnerAccount: OWNER_B,
          newAgentWallet: OWNER_B,
          newCustodyEpochTransferBlock: 777,
          acceptedAtBlockHeight: 778,
          gate: gate2,
        }),
      ).toThrow(/status must be "halted"/i);

      const haltedInv = makeInvoice({ invoiceId: 'inv-halted-orig', status: 'halted' });
      const { supersededOriginal, reassignedInvoice } = reassignInvoiceCreditor(haltedInv, {
        newInvoiceId: 'inv-halted-v2',
        newOwnerAccount: OWNER_B,
        newAgentWallet: OWNER_B,
        newCustodyEpochTransferBlock: 777,
        acceptedAtBlockHeight: 778,
        gate: gate2,
      });
      expect(supersededOriginal.status).toBe('reassigned');
      expect(reassignedInvoice.version).toBe(2);
      expect(reassignedInvoice.reassignedFromInvoiceId).toBe('inv-halted-orig');
      expect(reassignedInvoice.payTo).toBe(OWNER_B);

      // Corrupt existing SQLite state (missing map OR null entry OR non-DB garbage) throws instead of wiping freezes
      const corruptPath = join(dir, 'corrupt.sqlite');
      const corruptDb = new DatabaseSync(corruptPath);
      corruptDb.exec('CREATE TABLE gate_state (id INTEGER PRIMARY KEY CHECK (id = 1), payload TEXT NOT NULL);');
      corruptDb.prepare('INSERT INTO gate_state (id, payload) VALUES (1, ?)').run(
        JSON.stringify({ schemaVersion: '1.0.0', lifecycle: {} }),
      );
      corruptDb.close();
      expect(() => new FileGateStateStore(corruptPath).load()).toThrow(/missing reservedInvoices/i);

      const nullEntryPath = join(dir, 'corrupt-null.sqlite');
      const nullDb = new DatabaseSync(nullEntryPath);
      nullDb.exec('CREATE TABLE gate_state (id INTEGER PRIMARY KEY CHECK (id = 1), payload TEXT NOT NULL);');
      nullDb.prepare('INSERT INTO gate_state (id, payload) VALUES (1, ?)').run(
        JSON.stringify({ schemaVersion: '1.0.0', lifecycle: {}, reservedInvoices: { 'inv-x': null } }),
      );
      nullDb.close();
      expect(() => new FileGateStateStore(nullEntryPath).load()).toThrow(/must be an object/i);

      const garbagePath = join(dir, 'garbage.sqlite');
      writeFileSync(garbagePath, 'not-a-sqlite-database', 'utf8');
      expect(() => new FileGateStateStore(garbagePath).load()).toThrow();

      // Zero-byte truncated DB and empty-table DB MUST fail closed (never silently treated as empty!)
      const zeroBytePath = join(dir, 'zero-byte.sqlite');
      writeFileSync(zeroBytePath, '', 'utf8');
      expect(() => new FileGateStateStore(zeroBytePath).load()).toThrow(/zero-byte/i);

      const emptyRowPath = join(dir, 'empty-row.sqlite');
      const emptyRowDb = new DatabaseSync(emptyRowPath);
      emptyRowDb.exec('CREATE TABLE gate_state (id INTEGER PRIMARY KEY CHECK (id = 1), payload TEXT NOT NULL);');
      emptyRowDb.close();
      expect(() => new FileGateStateStore(emptyRowPath).load()).toThrow(/missing required singleton/i);

      // Long 210-byte filename works cleanly without ENAMETOOLONG and sets 0600 perms
      const longFile = join(dir, `${'a'.repeat(200)}.sqlite`);
      const longGate = new SponsoredSettlementGate(TESTNET_PROFILE, 'run-long', new FileGateStateStore(longFile));
      expect((await longGate.setFreezeMode('1814', 'FROZEN_OFFBOARDING', 'Long path ok')).freezeMode).toBe(
        'FROZEN_OFFBOARDING',
      );
      expect(statSync(longFile).mode & 0o777).toBe(0o600);

      // Legacy .json gate state without .sqlite MUST fail explicitly on reconcileRunState
      const legacyRunId = 'legacy-run-01';
      writeFileSync(join(dir, `${legacyRunId}-gate-state.json`), '{"schemaVersion":"1.0.0"}', 'utf8');
      await expect(reconcileRunState({ runId: legacyRunId, stateDir: dir })).rejects.toThrow(
        /Legacy JSON gate state detected/i,
      );

      // Whitespace-only sponsor exec.txHash is normalized to null on pending_reconcile so manual reconcile succeeds
      const wsHashFile = join(dir, 'ws-hash.sqlite');
      const wsGate = new SponsoredSettlementGate(TESTNET_PROFILE, 'run-ws', new FileGateStateStore(wsHashFile));
      const wsInv = makeInvoice({ invoiceId: 'inv-ws-hash' });
      const wsRes = await wsGate.settleInvoice(
        {
          invoice: wsInv,
          payloadCheck: makePayloadCheck(wsInv),
          executeSponsoredSettlement: async () => ({
            success: false,
            txHash: '   ',
            blockHeight: null,
            errorReason: 'ambiguous response',
          }),
        },
        makeLookup(baseAgent),
      );
      expect(wsRes.decision).toBe('PENDING_RECONCILE');
      expect(wsRes.txHash).toBeNull();
      expect(new FileGateStateStore(wsHashFile).load().reservedInvoices['inv-ws-hash']?.txHash).toBeNull();
      await wsGate.reconcilePendingInvoice('inv-ws-hash', {
        resolution: 'finalized_success',
        txHash: 'dd'.repeat(32),
      });
      expect(wsGate.getReservedInvoice('inv-ws-hash')?.txHash).toBe('dd'.repeat(32));

      // Pre-upgrade SQLite DB with legacy whitespace txHash on pending_reconcile normalizes to null on load and reconciles cleanly
      const preUpgradePath = join(dir, 'pre-upgrade-ws.sqlite');
      const preDb = new DatabaseSync(preUpgradePath);
      preDb.exec('CREATE TABLE gate_state (id INTEGER PRIMARY KEY CHECK (id = 1), payload TEXT NOT NULL);');
      preDb.prepare('INSERT INTO gate_state (id, payload) VALUES (1, ?)').run(
        JSON.stringify({
          schemaVersion: '1.0.0',
          lifecycle: {},
          reservedInvoices: {
            'inv-legacy-ws': {
              invoiceId: 'inv-legacy-ws',
              canonicalBadgeId: canonical,
              status: 'pending_reconcile',
              txHash: '   ',
              expiryIso: null,
              updatedAt: '2026-12-06T09:00:00.000Z',
            },
          },
        }),
      );
      preDb.close();
      const preGate = new SponsoredSettlementGate(
        TESTNET_PROFILE,
        'run-pre-upgrade',
        new FileGateStateStore(preUpgradePath),
      );
      expect(preGate.getReservedInvoice('inv-legacy-ws')?.txHash).toBeNull();
      await preGate.reconcilePendingInvoice('inv-legacy-ws', {
        resolution: 'finalized_success',
        txHash: 'ee'.repeat(32),
      });
      expect(preGate.getReservedInvoice('inv-legacy-ws')?.txHash).toBe('ee'.repeat(32));

      // Concurrent dual-gate race on same SQLite DB: ONLY 1 of 2 gates may reserve & execute sponsor callback!
      const raceFile = join(dir, 'dual-race.sqlite');
      const g1 = new SponsoredSettlementGate(TESTNET_PROFILE, 'run-race', new FileGateStateStore(raceFile));
      const g2 = new SponsoredSettlementGate(TESTNET_PROFILE, 'run-race', new FileGateStateStore(raceFile));
      const raceInv = makeInvoice({ invoiceId: 'inv-dual-race' });
      let dualCalls = 0;
      const slowLookup: ChainStateLookup = {
        readBadgeState: async () => {
          await new Promise((r) => setTimeout(r, 10));
          return { ok: true, agent: baseAgent, observedBlockHeight: 120 };
        },
      };
      const [res1, res2] = await Promise.all([
        g1.settleInvoice(
          {
            invoice: raceInv,
            payloadCheck: makePayloadCheck(raceInv),
            executeSponsoredSettlement: async () => {
              dualCalls += 1;
              await new Promise((r) => setTimeout(r, 15));
              return { success: true, txHash: 'aa'.repeat(32), blockHeight: 125 };
            },
          },
          slowLookup,
        ),
        g2.settleInvoice(
          {
            invoice: raceInv,
            payloadCheck: makePayloadCheck(raceInv),
            executeSponsoredSettlement: async () => {
              dualCalls += 1;
              await new Promise((r) => setTimeout(r, 15));
              return { success: true, txHash: 'bb'.repeat(32), blockHeight: 126 };
            },
          },
          slowLookup,
        ),
      ]);
      expect(dualCalls).toBe(1);
      expect([res1.decision, res2.decision].sort()).toEqual(['PENDING_RECONCILE', 'SETTLED_FINALIZED']);

      // Real multi-process contention exercising the ACTUAL FileGateStateStore class from cold start!
      // Uses `node --import tsx` instead of `tsx` CLI to avoid Unix IPC socket EINVAL on long TMPDIR paths.
      const mpFile = join(dir, 'multiprocess.sqlite');
      const gateStoreMod = resolve(process.cwd(), 'src/concordium/gate-store.ts');
      const workerScript = `
        import { FileGateStateStore } from ${JSON.stringify(gateStoreMod)};
        const store = new FileGateStateStore(process.env.MP_DB);
        const badgeKey = process.env.MP_KEY;
        store.mutate((disk) => {
          disk.lifecycle[badgeKey] = {
            canonicalBadgeId: badgeKey,
            tokenId: badgeKey.split(':').pop(),
            network: 'testnet',
            freezeMode: 'REVOKED_PERMANENT',
            reason: 'mp-real-store-worker',
            updatedAt: new Date().toISOString()
          };
          return { nextState: disk, result: true };
        });
      `;
      const runChild = (badgeKey: string) =>
        new Promise<number>((resolveCode, rejectErr) => {
          const child = spawn(process.execPath, ['--import', 'tsx', '--input-type=module', '-e', workerScript], {
            env: { ...process.env, MP_DB: mpFile, MP_KEY: badgeKey },
            stdio: 'ignore',
          });
          child.on('error', rejectErr);
          child.on('exit', (code) => resolveCode(code ?? 1));
        });
      const k1 = buildCanonicalBadgeId(TESTNET_PROFILE.genesisHash, TESTNET_PROFILE.cis8004, '2001');
      const k2 = buildCanonicalBadgeId(TESTNET_PROFILE.genesisHash, TESTNET_PROFILE.cis8004, '2002');
      const k3 = buildCanonicalBadgeId(TESTNET_PROFILE.genesisHash, TESTNET_PROFILE.cis8004, '2003');
      const [c1, c2, c3] = await Promise.all([runChild(k1), runChild(k2), runChild(k3)]);
      expect([c1, c2, c3]).toEqual([0, 0, 0]);
      const mpLoaded = new FileGateStateStore(mpFile).load();
      expect(mpLoaded.lifecycle[k1]?.freezeMode).toBe('REVOKED_PERMANENT');
      expect(mpLoaded.lifecycle[k2]?.freezeMode).toBe('REVOKED_PERMANENT');
      expect(mpLoaded.lifecycle[k3]?.freezeMode).toBe('REVOKED_PERMANENT');

      // Concurrent writer monotonic merge: gateA cannot clobber gateB's newly written REVOKED_PERMANENT
      const mergeFile = join(dir, 'merge.sqlite');
      const gateA = new SponsoredSettlementGate(TESTNET_PROFILE, 'run-merge', new FileGateStateStore(mergeFile));
      const gateB = new SponsoredSettlementGate(TESTNET_PROFILE, 'run-merge', new FileGateStateStore(mergeFile));
      await gateB.setFreezeMode('1814', 'REVOKED_PERMANENT', 'Emergency kill by Process B');
      await gateA.setFreezeMode('9999', 'FROZEN_TRANSFERRING', 'Unrelated badge in Process A');
      const verifyGate = new SponsoredSettlementGate(TESTNET_PROFILE, 'run-merge', new FileGateStateStore(mergeFile));
      expect(verifyGate.getLifecycleEntry(canonical)?.freezeMode).toBe('REVOKED_PERMANENT');
      // Prototype property names like "constructor" and "__proto__" round-trip safely without prototype pollution
      expect(verifyGate.getReservedInvoice('constructor')).toBeUndefined();
      expect(verifyGate.getLifecycleEntry('toString')).toBeUndefined();
      const protoFile = join(dir, 'proto-key.sqlite');
      const protoGate1 = new SponsoredSettlementGate(TESTNET_PROFILE, 'run-proto', new FileGateStateStore(protoFile));
      const protoInv = makeInvoice({ invoiceId: '__proto__' });
      const protoRes1 = await protoGate1.settleInvoice(
        {
          invoice: protoInv,
          payloadCheck: makePayloadCheck(protoInv),
          executeSponsoredSettlement: async () => ({ success: true, txHash: 'cc'.repeat(32), blockHeight: 201 }),
        },
        makeLookup(baseAgent),
      );
      expect(protoRes1.decision).toBe('SETTLED_FINALIZED');
      const protoGate2 = new SponsoredSettlementGate(TESTNET_PROFILE, 'run-proto', new FileGateStateStore(protoFile));
      expect(protoGate2.getReservedInvoice('__proto__')?.txHash).toBe('cc'.repeat(32));

      // Reject both '' and '   ' empty txHash on reconcilePendingInvoice(finalized_success) so load() can never be corrupted
      const emptyHashFile = join(dir, 'empty-hash.sqlite');
      const emptyGate = new SponsoredSettlementGate(TESTNET_PROFILE, 'run-empty', new FileGateStateStore(emptyHashFile));
      const emptyInv = makeInvoice({ invoiceId: 'inv-empty-hash' });
      await emptyGate.settleInvoice(
        {
          invoice: emptyInv,
          payloadCheck: makePayloadCheck(emptyInv),
          executeSponsoredSettlement: async () => {
            throw new Error('simulated crash before txHash');
          },
        },
        makeLookup(baseAgent),
      );
      await expect(
        emptyGate.reconcilePendingInvoice('inv-empty-hash', { resolution: 'finalized_success', txHash: '' }),
      ).rejects.toThrow(/non-empty string/i);
      await expect(
        emptyGate.reconcilePendingInvoice('inv-empty-hash', { resolution: 'finalized_success', txHash: '   ' }),
      ).rejects.toThrow(/non-empty string/i);
      expect(new FileGateStateStore(emptyHashFile).load().reservedInvoices['inv-empty-hash']?.status).toBe(
        'pending_reconcile',
      );

      // Terminal `settled` txHash is immutable even if another callback returns a different txHash
      const immFile = join(dir, 'imm-settled.json');
      const immGateA = new SponsoredSettlementGate(TESTNET_PROFILE, 'run-imm', new FileGateStateStore(immFile));
      const immGateB = new SponsoredSettlementGate(TESTNET_PROFILE, 'run-imm', new FileGateStateStore(immFile));
      const immInv = makeInvoice({ invoiceId: 'inv-imm' });
      const resImm = await immGateA.settleInvoice(
        {
          invoice: immInv,
          payloadCheck: makePayloadCheck(immInv),
          executeSponsoredSettlement: async () => {
            // Simulate concurrent reconciliation settling the invoice to txHash "aa..." while callback runs
            await immGateB.reconcilePendingInvoice('inv-imm', {
              resolution: 'finalized_success',
              txHash: 'aa'.repeat(32),
            });
            return { success: true, txHash: 'ff'.repeat(32), blockHeight: 200 };
          },
        },
        makeLookup(baseAgent),
      );
      expect(resImm.txHash).toBe('aa'.repeat(32));
      expect(immGateA.getReservedInvoice('inv-imm')?.txHash).toBe('aa'.repeat(32));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('serializes concurrent freeze vs settlement per badge', async () => {
    const gate = new SponsoredSettlementGate(TESTNET_PROFILE, 'run-1');
    const order: string[] = [];
    const inv1 = makeInvoice({ invoiceId: 'inv-race-1' });
    const inv2 = makeInvoice({ invoiceId: 'inv-race-2' });

    const slowSettle = gate.settleInvoice(
      {
        invoice: inv1,
        payloadCheck: makePayloadCheck(inv1),
        executeSponsoredSettlement: async () => {
          await new Promise((r) => setTimeout(r, 15));
          order.push('settle-1-done');
          return { success: true, txHash: '06'.repeat(32), blockHeight: 126 };
        },
      },
      makeLookup(baseAgent),
    );
    const freezeOp = gate.setFreezeMode('1814', 'FROZEN_OFFBOARDING', 'Emergency').then(() => {
      order.push('freeze-done');
    });
    const postFreezeSettle = gate.settleInvoice(
      {
        invoice: inv2,
        payloadCheck: makePayloadCheck(inv2),
        executeSponsoredSettlement: async () => {
          order.push('settle-2-should-never-run');
          return { success: true, txHash: '07'.repeat(32), blockHeight: 127 };
        },
      },
      makeLookup(baseAgent),
    );

    const [r1, , r2] = await Promise.all([slowSettle, freezeOp, postFreezeSettle]);
    expect(r1.decision).toBe('SETTLED_FINALIZED');
    expect(r2.decision).toBe('BLOCKED_KILL_LIST');
    expect(order).toEqual(['settle-1-done', 'freeze-done']);
  });
});

describe('AAuth classification and diagnoseRun strict live checks', () => {
  it('treats AAuth 503, body-read-error 200, and generic 403 forbidden as not_confirmed, preserves Retry-After, and inspects real @x402/concordium signedTransaction', () => {
    expect(classifyReenrollOutcome(503, 'http_503')).toBe('not_confirmed');
    expect(classifyReenrollOutcome(200, 'response_body_read_error')).toBe('not_confirmed');
    expect(classifyReenrollOutcome(200, 'issued')).toBe('accepted');
    expect(classifyReenrollOutcome(429, 'rate_limited')).toBe('rate_limited');
    expect(classifyReenrollOutcome(403, 'no_badge')).toBe('refused');
    expect(classifyReenrollOutcome(403, 'hint_mismatch')).toBe('refused');
    expect(classifyReenrollOutcome(403, 'forbidden')).toBe('not_confirmed');
    expect(classifyReenrollOutcome(403, 'unexpected_proxy_block')).toBe('not_confirmed');
    expect(parseRetryAfterSeconds('12')).toBe(12);
    expect(parseRetryAfterSeconds('120')).toBe(120);

    // Real @x402/concordium@2.32.0 shape uses payload.signedTransaction (never falls back to accepted)
    const inspectedMemo = inspectConcordiumX402Payload({
      x402Version: 2,
      accepted: {
        scheme: 'exact',
        network: TESTNET_PROFILE.caip2 as `${string}:${string}`,
        amount: '500000',
        asset: 'CCD',
        payTo: OWNER_B,
        maxTimeoutSeconds: 60,
        extra: {},
      },
      payload: {
        signedTransaction: {
          version: 1,
          header: { sender: OWNER_A, expiry: 1_796_550_000, sponsor: { address: SPONSOR } },
          payload: { type: 'transferWithMemo', amount: '500000', toAddress: OWNER_B, memo: 'pii' },
        },
      },
    });
    expect(inspectedMemo.hasMemo).toBe(true);
    expect(inspectedMemo.amountMicroCcd).toBe('500000');
    expect(inspectedMemo.payTo).toBe(OWNER_B);
    expect(inspectedMemo.expiryIso).toContain('2026-12-06');

    // Missing signedTransaction MUST throw instead of silently reading accepted
    expect(() =>
      inspectConcordiumX402Payload({
        x402Version: 2,
        accepted: {
          scheme: 'exact',
          network: TESTNET_PROFILE.caip2 as `${string}:${string}`,
          amount: '500000',
          asset: 'CCD',
          payTo: OWNER_B,
          maxTimeoutSeconds: 60,
          extra: {},
        },
        payload: {},
      }),
    ).toThrow(/missing payload\.signedTransaction/i);
  });

  it('requires live tx finality, rejects missing entries / unknown CIS-8 / inactive transfer badge, and clears trusted block on genesis mismatch', () => {
    const canonicalOff = buildCanonicalBadgeId(TESTNET_PROFILE.genesisHash, TESTNET_PROFILE.cis8004, '1813');
    const canonicalXfer = buildCanonicalBadgeId(TESTNET_PROFILE.genesisHash, TESTNET_PROFILE.cis8004, '1814');
    const summary = redactJwtMetadata(makeValidJwt(1813n));

    const txHashes = ['11', '12', '13', '14', '21', '22', '23', '24'].map((p) => p.repeat(32));
    const allLiveTxs = Object.fromEntries(
      txHashes.map((h, i) => [h, { finalized: true, outcome: 'success' as const, blockHeight: 101 + i }]),
    );

    const receipt: RunReceipt = {
      schemaVersion: '1.0.0',
      runId: 'run-test-1',
      generatedAt: '2026-12-06T09:00:00.000Z',
      network: 'testnet',
      networkCaip2: TESTNET_PROFILE.caip2,
      genesisHash: TESTNET_PROFILE.genesisHash,
      contracts: { cis8: '<12801,0>', cis8004: '<12802,0>' },
      aauthIssuer: TESTNET_PROFILE.aauthIssuer,
      whoamiUrl: TESTNET_PROFILE.whoamiUrl,
      accounts: { ownerA: OWNER_A, ownerB: OWNER_B, sponsor: SPONSOR },
      offboardScenario: {
        canonicalBadgeId: canonicalOff,
        tokenId: '1813',
        tokenAddress: 'addr-1813',
        ownerAccount: OWNER_A,
        externalKey: { namespace: 'aauth:agent', keyType: 'ed25519', publicKeyHex: PUBKEY_HEX },
        revokedFinalizedAt: '2026-12-06T09:01:00.000Z',
        firstIssuerRefusalAt: '2026-12-06T09:02:05.000Z',
        jwtExpIso: summary.expIso,
        transactions: {
          cis8Register: makeTxReceipt('CIS8_REGISTER', txHashes[0], 101),
          cis8004Register: makeTxReceipt('CIS8004_REGISTER', txHashes[1], 102),
          cis8Revoke: makeTxReceipt('CIS8_REVOKE', txHashes[2], 103),
          cis8004Revoke: makeTxReceipt('CIS8004_REVOKE', txHashes[3], 104),
        },
        probes: {
          preRevokeWhoami: {
            probe: 'same_jwt_whoami',
            phase: 'pre_revoke',
            target: TESTNET_PROFILE.whoamiUrl,
            requestAt: '2026-12-06T09:00:30.000Z',
            httpStatus: 200,
            upstreamReason: 'ok',
            verdict: 'accepted',
            jwtSummary: summary,
            observedBlockHash: null,
            observedBlockHeight: 102,
            cacheTtlKnownSeconds: null,
            note: 'Pre-revoke active',
          },
          preRevokeChainVerify: {
            probe: 'direct_chain_verify',
            phase: 'pre_revoke',
            target: 'grpc.testnet.concordium.com:20000',
            requestAt: '2026-12-06T09:00:31.000Z',
            httpStatus: null,
            upstreamReason: 'confirmed',
            verdict: 'accepted',
            jwtSummary: summary,
            observedBlockHash: null,
            observedBlockHeight: 102,
            cacheTtlKnownSeconds: 0,
            note: 'Confirmed pre-revoke',
          },
          postRevokeSameJwtWhoami: {
            probe: 'same_jwt_whoami',
            phase: 'post_revoke',
            target: TESTNET_PROFILE.whoamiUrl,
            requestAt: '2026-12-06T09:01:05.000Z',
            httpStatus: 200,
            upstreamReason: 'stateless_jwt_valid_until_exp',
            verdict: 'accepted',
            jwtSummary: summary,
            observedBlockHash: null,
            observedBlockHeight: 104,
            cacheTtlKnownSeconds: null,
            note: 'Still accepted by unmodified resource until exp',
          },
          postRevokeDirectChainVerify: {
            probe: 'direct_chain_verify',
            phase: 'post_revoke',
            target: 'grpc.testnet.concordium.com:20000',
            requestAt: '2026-12-06T09:01:05.000Z',
            httpStatus: null,
            upstreamReason: 'badge_not_active',
            verdict: 'refused',
            jwtSummary: summary,
            observedBlockHash: null,
            observedBlockHeight: 104,
            cacheTtlKnownSeconds: 0,
            note: 'Refused immediately on-chain',
          },
          postCacheReenroll: {
            probe: 'fresh_reenroll_post_cache',
            phase: 'post_cache_window',
            target: TESTNET_PROFILE.aauthIssuer,
            requestAt: '2026-12-06T09:02:05.000Z',
            httpStatus: 403,
            upstreamReason: 'no_badge',
            verdict: 'refused',
            jwtSummary: summary,
            observedBlockHash: null,
            observedBlockHeight: 112,
            cacheTtlKnownSeconds: 60,
            note: 'Refused by issuer after 60s cache window',
          },
        },
        sponsorBlockReceipt: {
          runId: 'run-test-1',
          invoiceId: 'inv-offboard-block',
          invoiceVersion: 1,
          canonicalBadgeId: canonicalOff,
          enforcementPoint: 'sponsored_settlement_gate',
          killListCheckedAt: '2026-12-06T09:01:01.000Z',
          decision: 'BLOCKED_KILL_LIST',
          explanation: 'Blocked',
          ownerAtAcceptance: OWNER_A,
          ownerBeforeSettlement: null,
          walletAtAcceptance: OWNER_A,
          walletBeforeSettlement: null,
          custodyEpochAtAcceptance: null,
          custodyEpochBeforeSettlement: null,
          acceptedAtBlockHeight: 102,
          checkedAtBlockHeight: null,
          sponsorSignAttempted: false,
          submitAttempted: false,
          txHash: null,
          explorerUrl: null,
          ccdscanUrl: null,
        },
      },
      transferScenario: {
        canonicalBadgeId: canonicalXfer,
        tokenId: '1814',
        tokenAddress: 'addr-1814',
        ownerA: OWNER_A,
        ownerB: OWNER_B,
        sponsorAccount: SPONSOR,
        walletBeforeTransfer: OWNER_A,
        walletImmediatelyAfterTransfer: null,
        walletAfterOwnerBSet: OWNER_B,
        custodyEpochTransferBlock: 202,
        transactions: {
          cis8004Register: makeTxReceipt('CIS8004_REGISTER', txHashes[4], 201),
          transferAToB: makeTxReceipt('CIS8004_TRANSFER', txHashes[5], 202),
          setWalletB: makeTxReceipt('CIS8004_SET_WALLET', txHashes[6], 203),
          x402SponsoredPaymentB: makeTxReceipt('X402_SPONSORED_SETTLEMENT', txHashes[7], 204),
        },
        invoices: {
          preTransferInvoiceA: {
            snapshot: {
              invoiceId: 'inv-pre',
              version: 1,
              label: 'Pre-transfer Invoice A',
              canonicalBadgeId: canonicalXfer,
              tokenId: '1814',
              amountMicroCcd: '100000',
              payTo: OWNER_A,
              ownerAtAcceptance: OWNER_A,
              agentWalletAtAcceptance: OWNER_A,
              custodyEpochTransferBlock: null,
              acceptedAtBlockHeight: 201,
              acceptedAt: '2026-12-06T09:03:00.000Z',
            },
            decision: {
              runId: 'run-test-1',
              invoiceId: 'inv-pre',
              invoiceVersion: 1,
              canonicalBadgeId: canonicalXfer,
              enforcementPoint: 'sponsored_settlement_gate',
              killListCheckedAt: '2026-12-06T09:04:00.000Z',
              decision: 'HALTED_OWNER_CHANGED',
              explanation: 'Owner changed A -> B',
              ownerAtAcceptance: OWNER_A,
              ownerBeforeSettlement: OWNER_B,
              walletAtAcceptance: OWNER_A,
              walletBeforeSettlement: OWNER_B,
              custodyEpochAtAcceptance: null,
              custodyEpochBeforeSettlement: 202,
              acceptedAtBlockHeight: 201,
              checkedAtBlockHeight: 203,
              sponsorSignAttempted: false,
              submitAttempted: false,
              txHash: null,
              explorerUrl: null,
              ccdscanUrl: null,
            },
          },
          postTransferInvoiceB: {
            snapshot: {
              invoiceId: 'inv-post',
              version: 1,
              label: 'Post-transfer Invoice B',
              canonicalBadgeId: canonicalXfer,
              tokenId: '1814',
              amountMicroCcd: '100000',
              payTo: OWNER_B,
              ownerAtAcceptance: OWNER_B,
              agentWalletAtAcceptance: OWNER_B,
              custodyEpochTransferBlock: 202,
              acceptedAtBlockHeight: 203,
              acceptedAt: '2026-12-06T09:04:10.000Z',
            },
            decision: {
              runId: 'run-test-1',
              invoiceId: 'inv-post',
              invoiceVersion: 1,
              canonicalBadgeId: canonicalXfer,
              enforcementPoint: 'sponsored_settlement_gate',
              killListCheckedAt: '2026-12-06T09:04:12.000Z',
              decision: 'SETTLED_FINALIZED',
              explanation: 'Settled to Owner B',
              ownerAtAcceptance: OWNER_B,
              ownerBeforeSettlement: OWNER_B,
              walletAtAcceptance: OWNER_B,
              walletBeforeSettlement: OWNER_B,
              custodyEpochAtAcceptance: 202,
              custodyEpochBeforeSettlement: 202,
              acceptedAtBlockHeight: 203,
              checkedAtBlockHeight: 204,
              sponsorSignAttempted: true,
              submitAttempted: true,
              txHash: txHashes[7],
              explorerUrl: `${TESTNET_PROFILE.explorerTxBase}${txHashes[7]}`,
              ccdscanUrl: `${TESTNET_PROFILE.ccdscanTxBase}${txHashes[7]}`,
            },
          },
        },
      },
    };

    const healthy = diagnoseRun(receipt, {
      observedGenesis: TESTNET_PROFILE.genesisHash,
      latestFinalizedBlockHeight: 210,
      offboardBadgeStatus: 'Revoked',
      offboardCis8Status: 'Revoked',
      transferBadgeStatus: 'Active',
      transferBadgeOwner: OWNER_B,
      transferBadgeWallet: OWNER_B,
      txFinalityByHash: allLiveTxs,
    });
    expect(healthy.overallStatus).toBe('HEALTHY_VERIFIED');
    expect(healthy.firstStuckStep).toBeNull();

    // Empty txFinalityByHash MUST FAIL (never fall back to static receipt!)
    const missingLive = diagnoseRun(receipt, {
      observedGenesis: TESTNET_PROFILE.genesisHash,
      latestFinalizedBlockHeight: 210,
      offboardBadgeStatus: 'Revoked',
      offboardCis8Status: 'Revoked',
      transferBadgeStatus: 'Active',
      transferBadgeOwner: OWNER_B,
      transferBadgeWallet: OWNER_B,
      txFinalityByHash: {},
    });
    expect(missingLive.overallStatus).toBe('STUCK_OR_MISMATCH');

    // Unknown CIS-8 status (e.g. MCP error) MUST FAIL (never treated as Revoked!)
    const cis8Outage = diagnoseRun(receipt, {
      observedGenesis: TESTNET_PROFILE.genesisHash,
      latestFinalizedBlockHeight: 210,
      offboardBadgeStatus: 'Revoked',
      offboardCis8Status: 'unknown',
      transferBadgeStatus: 'Active',
      transferBadgeOwner: OWNER_B,
      transferBadgeWallet: OWNER_B,
      txFinalityByHash: allLiveTxs,
    });
    expect(cis8Outage.overallStatus).toBe('STUCK_OR_MISMATCH');
    expect(cis8Outage.firstStuckStep).toBe('offboard_dual_layer');

    // Wrong genesis clears lastTrustedBlockHeight
    const wrongGenesis = diagnoseRun(receipt, {
      observedGenesis: MAINNET_PROFILE.genesisHash,
      latestFinalizedBlockHeight: 210,
      offboardBadgeStatus: 'Revoked',
      offboardCis8Status: 'Revoked',
      transferBadgeStatus: 'Active',
      transferBadgeOwner: OWNER_B,
      transferBadgeWallet: OWNER_B,
      txFinalityByHash: allLiveTxs,
    });
    expect(wrongGenesis.overallStatus).toBe('STUCK_OR_MISMATCH');
    expect(wrongGenesis.firstStuckStep).toBe('network_genesis');
    expect(wrongGenesis.lastTrustedBlockHeight).toBeNull();

    // Receipt loader recursively strips extra unexpected nested properties, preserves chainVerifyResult, and rejects invalid enums
    const injected = {
      ...receipt,
      offboardScenario: {
        ...receipt.offboardScenario,
        secretLeak: 'should-be-stripped',
        probes: {
          ...receipt.offboardScenario.probes,
          postRevokeDirectChainVerify: {
            ...receipt.offboardScenario.probes.postRevokeDirectChainVerify,
            chainVerifyResult: {
              status: 'refused' as const,
              reason: 'badge_not_active' as const,
              detail: 'Revoked on-chain',
              observedBlockHeight: 104,
            },
          },
        },
      },
      transferScenario: { ...receipt.transferScenario, extraField: 'should-be-stripped' },
    };
    const projected = parseAndProjectRunReceipt(injected);
    expect(JSON.stringify(projected)).not.toContain('should-be-stripped');
    expect(projected.offboardScenario.probes.postRevokeDirectChainVerify.chainVerifyResult).toMatchObject({
      status: 'refused',
      reason: 'badge_not_active',
    });
    expect(() =>
      parseAndProjectRunReceipt({
        ...receipt,
        offboardScenario: {
          ...receipt.offboardScenario,
          sponsorBlockReceipt: {
            ...receipt.offboardScenario.sponsorBlockReceipt,
            decision: 'INVALID_ENUM_VALUE',
          },
        },
      }),
    ).toThrow(/unrecognized value/i);
  });
});
