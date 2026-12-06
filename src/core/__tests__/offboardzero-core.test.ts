import { describe, expect, it } from 'vitest';
import { createHash } from 'node:crypto';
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

function makeValidJwt(tokenId = 1813n, owner = OWNER_A, network = TESTNET_PROFILE.caip2, contractIndex = 12802): string {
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

describe('canonical IDs, CIS-8004 transfer encoding, and JWT redaction', () => {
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
    // count=1 (0100), tokenIdLen=8 (08), 1814 LE (1607000000000000), amount=1 (01), Account(00)+32B, Account(00)+32B, dataLen=0 (0000)
    expect(hex.startsWith('01000816070000000000000100')).toBe(true);
    expect(hex.endsWith('0000')).toBe(true);
    expect(hex.length).toBe((2 + 1 + 8 + 1 + 1 + 32 + 1 + 32 + 2) * 2);
  });

  it('decodes CIS-2 short badge address and redacts JWT without leaking raw token', () => {
    const shortAddr = buildTestCis2ShortAddress(12802, 0, 1813n);
    expect(parseCis2ShortBadgeAddress(shortAddr)).toEqual({ index: 12802, subindex: 0, tokenId: '1813' });

    const jwt = makeValidJwt(1813n);
    const summary = redactJwtMetadata(jwt);
    expect(summary.concordiumClaim?.owner).toBe(OWNER_A);
    expect(summary.cnfPublicKeyHex).toBe(PUBKEY_HEX);
    expect(summary.tokenFingerprintSha256Prefix).toHaveLength(16);
    expect(JSON.stringify(summary)).not.toContain('mock-signature-never-persisted-raw');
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
    lastTransferBlockHeight: null,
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
    lastTransferBlockHeight: null,
  };

  it('enforces freeze -> drain -> CIS-8 revoke -> CIS-8004 revoke and resumes cleanly after mid-flight crash', () => {
    // 1. Must freeze before anything else
    expect(
      planOffboardNextStep(
        { canonicalBadgeId: canonical, freezeMode: 'ACTIVE', inFlightInvoiceCount: 0, cis8RevokeTx: null, cis8004RevokeTx: null },
        activeCis8,
        activeBadge,
      ).action,
    ).toBe('FREEZE_LOCAL');

    // 2. Must drain in-flight invoices before revoking
    expect(
      planOffboardNextStep(
        { canonicalBadgeId: canonical, freezeMode: 'FROZEN_OFFBOARDING', inFlightInvoiceCount: 1, cis8RevokeTx: null, cis8004RevokeTx: null },
        activeCis8,
        activeBadge,
      ).action,
    ).toBe('WAIT_INFLIGHT');

    // 3. Crash after CIS-8 finalized on-chain: skips CIS-8 and goes straight to CIS-8004 revoke
    expect(
      planOffboardNextStep(
        { canonicalBadgeId: canonical, freezeMode: 'FROZEN_OFFBOARDING', inFlightInvoiceCount: 0, cis8RevokeTx: null, cis8004RevokeTx: null },
        { ...activeCis8, status: 'Revoked' },
        activeBadge,
      ).action,
    ).toBe('SUBMIT_CIS8004_REVOKE');

    // 4. Both revoked -> permanent completion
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

    // After transfer finalized, CIS-8004 clears agentWallet to null
    const afterTransfer: OnChainAgentRecord = {
      ...activeBadge,
      ownerAccount: OWNER_B,
      agentWallet: null,
      lastTransferBlockHeight: 777,
    };
    expect(planTransferNextStep(baseOp, afterTransfer).action).toBe('SUBMIT_SET_WALLET_B');

    // After Owner B sets wallet -> ready
    const afterSetWallet: OnChainAgentRecord = { ...afterTransfer, agentWallet: OWNER_B };
    expect(planTransferNextStep(baseOp, afterSetWallet)).toMatchObject({
      action: 'COMPLETE_TRANSFER_READY',
      custodyEpochTransferBlock: 777,
    });
  });
});

describe('SponsoredSettlementGate safety invariants', () => {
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
    lastTransferBlockHeight: null,
  };

  it('rejects transferWithMemo payloads and blocks revoked badges on kill-list with zero sponsor signing', async () => {
    const gate = new SponsoredSettlementGate(TESTNET_PROFILE, 'run-1');
    let signCalled = false;

    const memoRes = await gate.settleInvoice(
      {
        invoice: makeInvoice({ invoiceId: 'inv-memo' }),
        hasMemo: true,
        executeSponsoredSettlement: async () => {
          signCalled = true;
          return { success: true, txHash: '01'.repeat(32), blockHeight: 121 };
        },
      },
      makeLookup(baseAgent),
    );
    expect(memoRes.decision).toBe('BLOCKED_MEMO_FORBIDDEN');
    expect(signCalled).toBe(false);

    await gate.setFreezeMode(canonical, '1814', 'REVOKED_PERMANENT', 'Offboarded');
    const killRes = await gate.settleInvoice(
      {
        invoice: makeInvoice({ invoiceId: 'inv-kill' }),
        hasMemo: false,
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

  it('catches A -> B -> A round-trip ownership transfer via custodyEpochTransferBlock', async () => {
    const gate = new SponsoredSettlementGate(TESTNET_PROFILE, 'run-1');
    // Invoice accepted before any transfer (epoch=null); later badge went A -> B -> A (epoch=555)
    const res = await gate.settleInvoice(
      {
        invoice: makeInvoice({ invoiceId: 'inv-roundtrip', custodyEpochTransferBlock: null }),
        hasMemo: false,
        executeSponsoredSettlement: async () => ({ success: true, txHash: '03'.repeat(32), blockHeight: 560 }),
      },
      makeLookup({ ...baseAgent, ownerAccount: OWNER_A, agentWallet: OWNER_A, lastTransferBlockHeight: 555 }),
    );
    expect(res.decision).toBe('HALTED_EPOCH_CHANGED');
    expect(res.sponsorSignAttempted).toBe(false);
  });

  it('prevents double-pay after broadcast timeout and serializes concurrent freeze vs settlement', async () => {
    const gate = new SponsoredSettlementGate(TESTNET_PROFILE, 'run-1');
    let attempts = 0;

    // 1. Timeout after broadcast locks invoice as PENDING_RECONCILE; retry must NOT re-sign!
    const first = await gate.settleInvoice(
      {
        invoice: makeInvoice({ invoiceId: 'inv-timeout' }),
        hasMemo: false,
        executeSponsoredSettlement: async () => {
          attempts += 1;
          return { success: false, txHash: '04'.repeat(32), blockHeight: null, timedOutAfterBroadcast: true, errorReason: '502 timeout' };
        },
      },
      makeLookup(baseAgent),
    );
    expect(first.decision).toBe('PENDING_RECONCILE');

    const second = await gate.settleInvoice(
      {
        invoice: makeInvoice({ invoiceId: 'inv-timeout' }),
        hasMemo: false,
        executeSponsoredSettlement: async () => {
          attempts += 1;
          return { success: true, txHash: '05'.repeat(32), blockHeight: 125 };
        },
      },
      makeLookup(baseAgent),
    );
    expect(second.decision).toBe('PENDING_RECONCILE');
    expect(attempts).toBe(1);

    // 2. Race: freeze runs right behind an in-flight lock; subsequent invoice sees FROZEN_OFFBOARDING
    const order: string[] = [];
    const slowSettle = gate.settleInvoice(
      {
        invoice: makeInvoice({ invoiceId: 'inv-race-1' }),
        hasMemo: false,
        executeSponsoredSettlement: async () => {
          await new Promise((r) => setTimeout(r, 15));
          order.push('settle-1-done');
          return { success: true, txHash: '06'.repeat(32), blockHeight: 126 };
        },
      },
      makeLookup(baseAgent),
    );
    const freezeOp = gate.setFreezeMode(canonical, '1814', 'FROZEN_OFFBOARDING', 'Emergency').then(() => {
      order.push('freeze-done');
    });
    const postFreezeSettle = gate.settleInvoice(
      {
        invoice: makeInvoice({ invoiceId: 'inv-race-2' }),
        hasMemo: false,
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

describe('diagnoseRun 3-minute root cause evaluator', () => {
  it('flags genesis mismatch and passes healthy receipts', () => {
    const canonicalOff = buildCanonicalBadgeId(TESTNET_PROFILE.genesisHash, TESTNET_PROFILE.cis8004, '1813');
    const canonicalXfer = buildCanonicalBadgeId(TESTNET_PROFILE.genesisHash, TESTNET_PROFILE.cis8004, '1814');
    const summary = redactJwtMetadata(makeValidJwt(1813n));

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
          cis8Register: makeTxReceipt('CIS8_REGISTER', '11'.repeat(32), 101),
          cis8004Register: makeTxReceipt('CIS8004_REGISTER', '12'.repeat(32), 102),
          cis8Revoke: makeTxReceipt('CIS8_REVOKE', '13'.repeat(32), 103),
          cis8004Revoke: makeTxReceipt('CIS8004_REVOKE', '14'.repeat(32), 104),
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
          cis8004Register: makeTxReceipt('CIS8004_REGISTER', '21'.repeat(32), 201),
          transferAToB: makeTxReceipt('CIS8004_TRANSFER', '22'.repeat(32), 202),
          setWalletB: makeTxReceipt('CIS8004_SET_WALLET', '23'.repeat(32), 203),
          x402SponsoredPaymentB: makeTxReceipt('X402_SPONSORED_SETTLEMENT', '24'.repeat(32), 204),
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
              txHash: '24'.repeat(32),
              explorerUrl: `${TESTNET_PROFILE.explorerTxBase}${'24'.repeat(32)}`,
              ccdscanUrl: `${TESTNET_PROFILE.ccdscanTxBase}${'24'.repeat(32)}`,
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
      transferBadgeOwner: OWNER_B,
      transferBadgeWallet: OWNER_B,
      txFinalityByHash: {},
    });
    expect(healthy.overallStatus).toBe('HEALTHY_VERIFIED');
    expect(healthy.firstStuckStep).toBeNull();

    const wrongGenesis = diagnoseRun(receipt, {
      observedGenesis: MAINNET_PROFILE.genesisHash,
      latestFinalizedBlockHeight: 210,
      offboardBadgeStatus: 'Revoked',
      offboardCis8Status: 'Revoked',
      transferBadgeOwner: OWNER_B,
      transferBadgeWallet: OWNER_B,
      txFinalityByHash: {},
    });
    expect(wrongGenesis.overallStatus).toBe('STUCK_OR_MISMATCH');
    expect(wrongGenesis.firstStuckStep).toBe('network_genesis');
  });
});
