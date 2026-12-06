import { createPrivateKey, generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { AccountAddress, buildBasicAccountSigner } from '@concordium/web-sdk';
import { CONCORDIUM_TESTNET_CAIP2, toConcordiumFacilitatorSigner } from '@x402/concordium';
import { ExactConcordiumScheme as ClientExactScheme } from '@x402/concordium/exact/client';
import { ExactConcordiumScheme as FacilitatorExactScheme } from '@x402/concordium/exact/facilitator';
import type { PaymentPayload, PaymentRequirements } from '@x402/core/types';
import {
  SponsoredSettlementGate,
  TESTNET_PROFILE,
  buildCanonicalBadgeId,
  buildExplorerUrls,
  encodeCis8004TransferParam,
  planOffboardNextStep,
  planTransferNextStep,
  type ExternalKeySpec,
  type InvoiceSnapshot,
  type RunReceipt,
  type TxReceipt,
} from '../core';
import { FileGateStateStore } from './gate-store';
import {
  enrollAauthAgent,
  runDirectChainVerifyProbe,
  runPostCacheReenrollProbe,
  runSameJwtWhoamiProbe,
  type Ed25519JwkPrivate,
} from './aauth-client';
import { AgentRegistryMcpClient } from './mcp-client';
import {
  appendOperationLog,
  assertNodeGenesis,
  createLiveChainReader,
  executeContractUpdate,
  getSharedGrpcClient,
  parseRegisteredTokenIdFromEvents,
  readTxFinality,
  waitForTxFinalized,
} from './network';
import { inspectConcordiumX402Payload } from './x402-inspect';

interface LocalTestnetAccount {
  address: string;
  privateKeyHex: string;
}

interface LocalAccountsFile {
  accounts: {
    ownerA: LocalTestnetAccount;
    ownerB: LocalTestnetAccount;
    sponsor: LocalTestnetAccount;
  };
}

function validateTestnetAccount(name: string, acc: Partial<LocalTestnetAccount> | undefined): LocalTestnetAccount {
  if (!acc || typeof acc.address !== 'string' || typeof acc.privateKeyHex !== 'string') {
    throw new Error(`Disposable testnet account "${name}" is missing address or privateKeyHex.`);
  }
  // Validates Concordium Base58Check address format before any signing or broadcast.
  AccountAddress.fromBase58(acc.address);
  if (!/^[0-9a-f]{64}$/i.test(acc.privateKeyHex)) {
    throw new Error(`Disposable testnet account "${name}" privateKeyHex must be a 64-char hex Ed25519 key.`);
  }
  return { address: acc.address, privateKeyHex: acc.privateKeyHex };
}

function loadDisposableTestnetAccounts(): LocalAccountsFile['accounts'] {
  const customPath = process.env.OFFBOARDZERO_ACCOUNTS_PATH;
  const filePath = customPath ?? join(homedir(), '.config', 'offboardzero-testnet', 'accounts.json');
  const parsed = JSON.parse(readFileSync(filePath, 'utf8')) as Partial<LocalAccountsFile>;
  return {
    ownerA: validateTestnetAccount('ownerA', parsed.accounts?.ownerA),
    ownerB: validateTestnetAccount('ownerB', parsed.accounts?.ownerB),
    sponsor: validateTestnetAccount('sponsor', parsed.accounts?.sponsor),
  };
}

function signRawEd25519Hex(privKeyHex: string, msg: Buffer): string {
  const pkcs8Prefix = Buffer.from('302e020100300506032b657004220420', 'hex');
  const keyObj = createPrivateKey({
    key: Buffer.concat([pkcs8Prefix, Buffer.from(privKeyHex, 'hex')]),
    format: 'der',
    type: 'pkcs8',
  });
  return sign(null, msg, keyObj).toString('hex');
}

export async function reconcileRunState(opts: {
  runId: string;
  stateDir?: string;
}): Promise<{ runId: string; reconciled: Array<{ invoiceId: string; action: string; txHash: string | null }> }> {
  const profile = TESTNET_PROFILE;
  const stateDir = opts.stateDir ?? process.env.OFFBOARDZERO_STATE_DIR ?? resolve(process.cwd(), '.scratch', 'offboardzero', 'state');
  const gateStatePath = join(stateDir, `${opts.runId}-gate-state.sqlite`);
  const legacyJsonPath = join(stateDir, `${opts.runId}-gate-state.json`);
  if (!existsSync(gateStatePath) && existsSync(legacyJsonPath)) {
    throw new Error(
      `Legacy JSON gate state detected at ${legacyJsonPath} with no matching SQLite DB (${gateStatePath}). Refusing to open empty SQLite state; migrate or audit legacy JSON first.`,
    );
  }
  const grpc = getSharedGrpcClient(profile);
  await assertNodeGenesis(grpc, profile);

  const gate = new SponsoredSettlementGate(profile, opts.runId, new FileGateStateStore(gateStatePath));
  const pending = gate.listPendingInvoices();
  const reconciled: Array<{ invoiceId: string; action: string; txHash: string | null }> = [];

  for (const rec of pending) {
    if (!rec.txHash) {
      // Never auto-release an in_flight reservation that lacks a txHash: a broadcast may have occurred before crash.
      reconciled.push({ invoiceId: rec.invoiceId, action: 'kept_pending_missing_tx_hash_manual_audit', txHash: null });
      continue;
    }

    const fin = await readTxFinality(grpc, rec.txHash, 15_000);
    if (fin.finalized && fin.outcome === 'success') {
      await gate.reconcilePendingInvoice(rec.invoiceId, { resolution: 'finalized_success', txHash: rec.txHash });
      reconciled.push({ invoiceId: rec.invoiceId, action: 'marked_settled', txHash: rec.txHash });
      continue;
    }
    if (fin.finalized && fin.outcome === 'failed') {
      await gate.reconcilePendingInvoice(rec.invoiceId, {
        resolution: 'confirmed_failed_or_expired',
        expectedTxHash: rec.txHash,
      });
      reconciled.push({ invoiceId: rec.invoiceId, action: 'released_confirmed_failed', txHash: rec.txHash });
      continue;
    }
    if (fin.chainStatus === 'committed' || fin.chainStatus === 'received') {
      // Never release a committed or received tx based on local clock expiry — it can still finalize on-chain!
      reconciled.push({ invoiceId: rec.invoiceId, action: `kept_pending_${fin.chainStatus}`, txHash: rec.txHash });
      continue;
    }
    if (fin.chainStatus === 'absent' && rec.expiryIso && Date.now() > Date.parse(rec.expiryIso) + 60_000) {
      await gate.reconcilePendingInvoice(rec.invoiceId, {
        resolution: 'confirmed_failed_or_expired',
        expectedTxHash: rec.txHash,
      });
      reconciled.push({ invoiceId: rec.invoiceId, action: 'released_confirmed_absent_and_expired', txHash: rec.txHash });
    } else {
      reconciled.push({ invoiceId: rec.invoiceId, action: 'kept_pending_until_finality_or_absent_expiry', txHash: rec.txHash });
    }
  }
  return { runId: opts.runId, reconciled };
}

export async function runFullTestnetDemo(outputReceiptPath: string): Promise<RunReceipt> {
  const profile = TESTNET_PROFILE;
  const runId = `offboardzero-${new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19)}-${randomUUID().slice(0, 6)}`;
  const { ownerA, ownerB, sponsor } = loadDisposableTestnetAccounts();

  const stateDir = process.env.OFFBOARDZERO_STATE_DIR ?? resolve(process.cwd(), '.scratch', 'offboardzero', 'state');
  const gateStatePath = join(stateDir, `${runId}-gate-state.sqlite`);
  const operationLogPath = join(stateDir, `${runId}-oplog.jsonl`);

  const grpc = getSharedGrpcClient(profile);
  const mcp = new AgentRegistryMcpClient(profile);
  const chainReader = createLiveChainReader(grpc, mcp);
  const gate = new SponsoredSettlementGate(profile, runId, new FileGateStateStore(gateStatePath));

  console.log(`[OffboardZero] Starting live Concordium Testnet run ${runId}`);
  const net = await assertNodeGenesis(grpc, profile);
  console.log(`[OffboardZero] Genesis verified: ${net.genesisHash.slice(0, 16)}... (block #${net.finalizedBlockHeight})`);

  // =========================================================================
  // SCENARIO A: Permanent Agent Offboarding (CIS-8 -> CIS-8004 + 3-Probe AAuth + x402 Kill-List)
  // =========================================================================
  console.log('\n=== SCENARIO A: Permanent Agent Offboarding ===');
  const { privateKey } = generateKeyPairSync('ed25519');
  const privJwk = privateKey.export({ format: 'jwk' }) as unknown as Ed25519JwkPrivate;
  privJwk.alg = 'Ed25519';
  const pubHex = Buffer.from(privJwk.x, 'base64url').toString('hex');
  const externalKey: ExternalKeySpec = {
    namespace: 'aauth:agent',
    keyType: 'ed25519',
    publicKeyHex: pubHex,
  };

  // 1. Register CIS-8 external key binding
  const cis8CanonBytes = await mcp.buildCis8CanonicalBytes(ownerA.address, externalKey);
  const cis8SigHex = sign(
    null,
    cis8CanonBytes,
    createPrivateKey({ key: privJwk as unknown as Record<string, unknown>, format: 'jwk' }),
  ).toString('hex');
  const cis8RegCall = await mcp.buildCis8Register(ownerA.address, externalKey, cis8SigHex);
  const { receipt: cis8RegisterTx } = await executeContractUpdate({
    client: grpc,
    profile,
    runId,
    step: 'CIS8_REGISTER',
    senderAddress: ownerA.address,
    senderPrivateKeyHex: ownerA.privateKeyHex,
    expectedContract: profile.cis8,
    expectedReceiveName: 'CIS-8.registerExternalKey',
    call: cis8RegCall,
    operationLogPath,
    verifyReadback: async () => {
      const binding = await mcp.getCis8Binding(externalKey);
      if (!binding || binding.status !== 'Active') {
        throw new Error('CIS-8 readback did not confirm Active binding.');
      }
      return `CIS-8 binding Active for owner ${binding.owner.slice(0, 10)}...`;
    },
  });
  console.log(`[A.1] CIS-8 Register finalized: ${cis8RegisterTx.txHash} (block #${cis8RegisterTx.blockHeight})`);

  // 2. Register CIS-8004 Agent Badge referencing CIS-8 key
  const regAgentCall = await mcp.buildRegisterAgent(
    ownerA.address,
    `https://offboardzero.dev/agents/${runId}/offboard.json`,
    externalKey,
  );
  let offboardTokenId = '';
  let offboardTokenAddress = '';
  const { receipt: cis8004RegisterTx } = await executeContractUpdate({
    client: grpc,
    profile,
    runId,
    step: 'CIS8004_REGISTER',
    senderAddress: ownerA.address,
    senderPrivateKeyHex: ownerA.privateKeyHex,
    expectedContract: profile.cis8004,
    expectedReceiveName: 'CIS-8004.register',
    call: regAgentCall,
    operationLogPath,
    verifyReadback: async (fin) => {
      const byExt = await mcp.getAgentByExternalReference(externalKey);
      const parsedId = byExt?.tokenId ?? parseRegisteredTokenIdFromEvents(fin.rawEventsHex);
      if (!parsedId) throw new Error('Could not resolve minted CIS-8004 tokenId.');
      offboardTokenId = parsedId;
      const agent = byExt ?? (await mcp.getAgent(parsedId));
      if (!agent || agent.status !== 'Active') {
        throw new Error(`CIS-8004 badge #${parsedId} not Active on readback.`);
      }
      offboardTokenAddress = agent.tokenAddress;
      return `CIS-8004 Badge #${offboardTokenId} Active (owner=${agent.ownerAccount.slice(0, 10)}...)`;
    },
  });
  const offboardCanonicalId = buildCanonicalBadgeId(profile.genesisHash, profile.cis8004, offboardTokenId);
  console.log(`[A.2] CIS-8004 Badge #${offboardTokenId} finalized: ${cis8004RegisterTx.txHash} (block #${cis8004RegisterTx.blockHeight})`);

  // 3. Enroll at official Concordium AAuth Provider & run pre-revoke baseline probes
  const enroll = await enrollAauthAgent({
    profile,
    privJwk,
    tokenId: offboardTokenId,
    noncePrefix: 'offboardzero-enroll',
  });
  if (enroll.httpStatus !== 200 || !enroll.jwt || !enroll.summary) {
    throw new Error(`Pre-revoke AAuth enrollment failed: HTTP ${String(enroll.httpStatus)} (${enroll.upstreamReason})`);
  }
  const liveJwt = enroll.jwt;
  const jwtSummary = enroll.summary;
  console.log(`[A.3] AAuth enrolled (fp=${jwtSummary.tokenFingerprintSha256Prefix}, exp=${jwtSummary.expIso})`);

  const preRevokeWhoami = await runSameJwtWhoamiProbe({
    profile,
    privJwk,
    jwt: liveJwt,
    phase: 'pre_revoke',
    observedBlockHeight: cis8004RegisterTx.blockHeight,
  });
  const preRevokeChainVerify = await runDirectChainVerifyProbe({
    profile,
    jwt: liveJwt,
    phase: 'pre_revoke',
    reader: chainReader,
  });
  console.log(`[A.3] Pre-revoke baselines: whoami=${String(preRevokeWhoami.httpStatus)}, directChain=${preRevokeChainVerify.verdict}`);

  // 4. Crash-resumable Offboarding State Machine: Local Freeze -> CIS-8 Revoke -> CIS-8004 Revoke
  const stepFreeze = planOffboardNextStep(
    {
      canonicalBadgeId: offboardCanonicalId,
      freezeMode: gate.getLifecycleEntry(offboardCanonicalId)?.freezeMode ?? 'ACTIVE',
      inFlightInvoiceCount: gate.countInFlightForBadge(offboardCanonicalId),
      cis8RevokeTx: null,
      cis8004RevokeTx: null,
    },
    await mcp.getCis8Binding(externalKey),
    await mcp.getAgent(offboardTokenId),
  );
  if (stepFreeze.action !== 'FREEZE_LOCAL') {
    throw new Error(`Expected FREEZE_LOCAL, got ${stepFreeze.action}`);
  }
  await gate.setFreezeMode(offboardTokenId, 'FROZEN_OFFBOARDING', 'Emergency offboarding initiated');

  // Prove x402 sponsor gate blocks payment immediately upon local freeze (zero gas / zero sponsor sign)
  const blockedInvoice: InvoiceSnapshot = {
    invoiceId: `${runId}-inv-offboard-blocked`,
    version: 1,
    label: 'Blocked Post-Offboard Invoice',
    canonicalBadgeId: offboardCanonicalId,
    tokenId: offboardTokenId,
    amountMicroCcd: '500000',
    payTo: ownerA.address,
    ownerAtAcceptance: ownerA.address,
    agentWalletAtAcceptance: ownerA.address,
    custodyEpochTransferBlock: null,
    acceptedAtBlockHeight: cis8004RegisterTx.blockHeight,
    acceptedAt: new Date().toISOString(),
    status: 'open',
    settlementAttempt: 0,
  };
  const sponsorBlockReceipt = await gate.settleInvoice(
    {
      invoice: blockedInvoice,
      payloadCheck: {
        asset: 'CCD',
        amountMicroCcd: blockedInvoice.amountMicroCcd,
        payTo: blockedInvoice.payTo,
        hasMemo: false,
      },
      executeSponsoredSettlement: async () => {
        throw new Error('Sponsor must never execute for frozen/revoked badge!');
      },
    },
    chainReader,
  );
  console.log(`[A.4] Sponsor gate check: ${sponsorBlockReceipt.decision} (sponsorSignAttempted=${String(sponsorBlockReceipt.sponsorSignAttempted)})`);

  // Step 4b: CIS-8 Revoke FIRST
  const stepCis8 = planOffboardNextStep(
    {
      canonicalBadgeId: offboardCanonicalId,
      freezeMode: gate.getLifecycleEntry(offboardCanonicalId)?.freezeMode ?? 'ACTIVE',
      inFlightInvoiceCount: gate.countInFlightForBadge(offboardCanonicalId),
      cis8RevokeTx: null,
      cis8004RevokeTx: null,
    },
    await mcp.getCis8Binding(externalKey),
    await mcp.getAgent(offboardTokenId),
  );
  if (stepCis8.action !== 'SUBMIT_CIS8_REVOKE') {
    throw new Error(`Expected SUBMIT_CIS8_REVOKE, got ${stepCis8.action}`);
  }
  const cis8RevCall = await mcp.buildCis8Revoke(ownerA.address, externalKey);
  const { receipt: cis8RevokeTx } = await executeContractUpdate({
    client: grpc,
    profile,
    runId,
    step: 'CIS8_REVOKE',
    senderAddress: ownerA.address,
    senderPrivateKeyHex: ownerA.privateKeyHex,
    expectedContract: profile.cis8,
    expectedReceiveName: 'CIS-8.revoke',
    call: cis8RevCall,
    operationLogPath,
    verifyReadback: async () => {
      const binding = await mcp.getCis8Binding(externalKey);
      if (binding && binding.status === 'Active') {
        throw new Error('CIS-8 binding still Active after revoke!');
      }
      return `CIS-8 key binding confirmed Revoked on-chain.`;
    },
  });
  console.log(`[A.5] CIS-8 Revoke finalized: ${cis8RevokeTx.txHash} (block #${cis8RevokeTx.blockHeight})`);

  // Step 4c: CIS-8004 Revoke SECOND
  const stepCis8004 = planOffboardNextStep(
    {
      canonicalBadgeId: offboardCanonicalId,
      freezeMode: gate.getLifecycleEntry(offboardCanonicalId)?.freezeMode ?? 'ACTIVE',
      inFlightInvoiceCount: gate.countInFlightForBadge(offboardCanonicalId),
      cis8RevokeTx,
      cis8004RevokeTx: null,
    },
    await mcp.getCis8Binding(externalKey),
    await mcp.getAgent(offboardTokenId),
  );
  if (stepCis8004.action !== 'SUBMIT_CIS8004_REVOKE') {
    throw new Error(`Expected SUBMIT_CIS8004_REVOKE, got ${stepCis8004.action}`);
  }
  const cis8004RevCall = await mcp.buildRevokeAgent(
    ownerA.address,
    offboardTokenId,
    'OffboardZero ordered offboarding (CIS-8 revoked first)',
  );
  const { receipt: cis8004RevokeTx } = await executeContractUpdate({
    client: grpc,
    profile,
    runId,
    step: 'CIS8004_REVOKE',
    senderAddress: ownerA.address,
    senderPrivateKeyHex: ownerA.privateKeyHex,
    expectedContract: profile.cis8004,
    expectedReceiveName: 'CIS-8004.revoke',
    call: cis8004RevCall,
    operationLogPath,
    verifyReadback: async () => {
      const agent = await mcp.getAgent(offboardTokenId);
      if (!agent || agent.status !== 'Revoked') {
        throw new Error(`CIS-8004 badge #${offboardTokenId} not Revoked on readback.`);
      }
      return `CIS-8004 Badge #${offboardTokenId} confirmed Revoked on-chain.`;
    },
  });
  await gate.setFreezeMode(offboardTokenId, 'REVOKED_PERMANENT', 'Both CIS-8 and CIS-8004 finalized Revoked');
  const revokedFinalizedAt = new Date().toISOString();
  const revokedFinalizedAtMs = Date.now();
  console.log(`[A.6] CIS-8004 Revoke finalized: ${cis8004RevokeTx.txHash} (block #${cis8004RevokeTx.blockHeight})`);

  // 5. Post-revoke immediate contrast probes (Probe 1: same JWT -> whoami 200 vs Probe 2: direct chain -> REFUSED)
  const postRevokeSameJwtWhoami = await runSameJwtWhoamiProbe({
    profile,
    privJwk,
    jwt: liveJwt,
    phase: 'post_revoke',
    observedBlockHeight: cis8004RevokeTx.blockHeight,
  });
  const postRevokeDirectChainVerify = await runDirectChainVerifyProbe({
    profile,
    jwt: liveJwt,
    phase: 'post_revoke',
    reader: chainReader,
  });
  console.log(
    `[A.7] Immediate post-revoke contrast: whoami HTTP ${String(postRevokeSameJwtWhoami.httpStatus)} vs directChain ${postRevokeDirectChainVerify.verdict} (${postRevokeDirectChainVerify.upstreamReason})`,
  );

  // =========================================================================
  // SCENARIO B: Ownership Transfer A -> B + Pre/Post Invoice Split + Real x402 V1 Sponsored Settlement
  // =========================================================================
  console.log('\n=== SCENARIO B: Ownership Transfer A -> B & Payable Invoice Split ===');
  const regTransferCall = await mcp.buildRegisterAgent(
    ownerA.address,
    `https://offboardzero.dev/agents/${runId}/transfer.json`,
  );
  let transferTokenId = '';
  let transferTokenAddress = '';
  let walletBeforeTransfer: string | null = null;
  const { receipt: transferRegisterTx } = await executeContractUpdate({
    client: grpc,
    profile,
    runId,
    step: 'CIS8004_REGISTER',
    senderAddress: ownerA.address,
    senderPrivateKeyHex: ownerA.privateKeyHex,
    expectedContract: profile.cis8004,
    expectedReceiveName: 'CIS-8004.register',
    call: regTransferCall,
    operationLogPath,
    verifyReadback: async (fin) => {
      const parsedId = parseRegisteredTokenIdFromEvents(fin.rawEventsHex);
      if (!parsedId) throw new Error('Could not parse minted transfer badge tokenId from finalized events.');
      transferTokenId = parsedId;
      const agent = await mcp.getAgent(parsedId);
      if (!agent || agent.status !== 'Active') {
        throw new Error(`Transfer badge #${parsedId} not Active on readback.`);
      }
      transferTokenAddress = agent.tokenAddress;
      walletBeforeTransfer = agent.agentWallet ?? ownerA.address;
      return `Transfer Badge #${transferTokenId} Active (owner=${ownerA.address.slice(0, 10)}..., wallet=${walletBeforeTransfer.slice(0, 10)}...)`;
    },
  });
  const transferCanonicalId = buildCanonicalBadgeId(profile.genesisHash, profile.cis8004, transferTokenId);
  console.log(`[B.1] Transfer Badge #${transferTokenId} minted: ${transferRegisterTx.txHash} (walletBefore=${walletBeforeTransfer})`);

  // Snapshot Invoice A BEFORE transfer (accepted under Owner A)
  const preTransferInvoiceA: InvoiceSnapshot = {
    invoiceId: `${runId}-inv-pre-transfer-A`,
    version: 1,
    label: 'Pre-Transfer Invoice A (Accepted under Owner A)',
    canonicalBadgeId: transferCanonicalId,
    tokenId: transferTokenId,
    amountMicroCcd: '250000',
    payTo: ownerA.address,
    ownerAtAcceptance: ownerA.address,
    agentWalletAtAcceptance: walletBeforeTransfer ?? ownerA.address,
    custodyEpochTransferBlock: null,
    acceptedAtBlockHeight: transferRegisterTx.blockHeight,
    acceptedAt: new Date().toISOString(),
    status: 'open',
    settlementAttempt: 0,
  };

  // Start Transfer State Machine: Freeze hold -> CIS-8004 transfer A -> B -> Owner B setAgentWallet
  await gate.setFreezeMode(transferTokenId, 'FROZEN_TRANSFERRING', 'Ownership handover A -> B in progress');
  const stepXfer = planTransferNextStep(
    {
      canonicalBadgeId: transferCanonicalId,
      fromOwner: ownerA.address,
      toOwner: ownerB.address,
      freezeMode: gate.getLifecycleEntry(transferCanonicalId)?.freezeMode ?? 'ACTIVE',
      inFlightInvoiceCount: gate.countInFlightForBadge(transferCanonicalId),
      transferTx: null,
      setWalletTx: null,
    },
    await mcp.getAgent(transferTokenId),
  );
  if (stepXfer.action !== 'SUBMIT_CIS8004_TRANSFER') {
    throw new Error(`Expected SUBMIT_CIS8004_TRANSFER, got ${stepXfer.action}`);
  }

  const transferParamHex = encodeCis8004TransferParam(
    transferTokenId,
    AccountAddress.fromBase58(ownerA.address).decodedAddress,
    AccountAddress.fromBase58(ownerB.address).decodedAddress,
  );
  let walletImmediatelyAfterTransfer: string | null = 'UNCHECKED';
  const { receipt: transferAToBTx } = await executeContractUpdate({
    client: grpc,
    profile,
    runId,
    step: 'CIS8004_TRANSFER',
    senderAddress: ownerA.address,
    senderPrivateKeyHex: ownerA.privateKeyHex,
    expectedContract: profile.cis8004,
    expectedReceiveName: 'CIS-8004.transfer',
    call: {
      contractIndex: profile.cis8004.index,
      contractSubindex: profile.cis8004.subindex,
      receiveName: 'CIS-8004.transfer',
      parameterHex: transferParamHex,
    },
    operationLogPath,
    verifyReadback: async () => {
      const after = await mcp.getAgent(transferTokenId);
      if (!after || after.status !== 'Active' || after.ownerAccount !== ownerB.address) {
        throw new Error(`Transfer readback mismatch: status=${after?.status ?? 'null'}, owner=${after?.ownerAccount ?? 'null'}`);
      }
      if (after.agentWallet !== null) {
        throw new Error(`Expected CIS-8004.transfer to clear agentWallet to null, observed ${after.agentWallet}`);
      }
      walletImmediatelyAfterTransfer = after.agentWallet;
      return `Owner is now ${ownerB.address.slice(0, 10)}..., status=${after.status}, agentWallet cleared to null.`;
    },
  });
  console.log(
    `[B.2] CIS-8004 Transfer A->B finalized: ${transferAToBTx.txHash} (block #${transferAToBTx.blockHeight}, agentWallet=${String(walletImmediatelyAfterTransfer)})`,
  );

  // Owner B sets their new agentWallet
  const dlB = Date.now() + 600_000;
  const setWalletCanon = await mcp.buildSetAgentWalletCanonicalBytes(transferTokenId, ownerB.address, dlB);
  const setWalletSig = signRawEd25519Hex(ownerB.privateKeyHex, setWalletCanon);
  const setWalletCall = await mcp.buildSetAgentWallet(ownerB.address, transferTokenId, ownerB.address, dlB, setWalletSig);
  let walletAfterOwnerBSet: string | null = null;
  const { receipt: setWalletBTx } = await executeContractUpdate({
    client: grpc,
    profile,
    runId,
    step: 'CIS8004_SET_WALLET',
    senderAddress: ownerB.address,
    senderPrivateKeyHex: ownerB.privateKeyHex,
    expectedContract: profile.cis8004,
    expectedReceiveName: 'CIS-8004.setAgentWallet',
    call: setWalletCall,
    operationLogPath,
    verifyReadback: async () => {
      const after = await mcp.getAgent(transferTokenId);
      if (!after || after.status !== 'Active' || after.agentWallet !== ownerB.address) {
        throw new Error(`setAgentWallet readback failed: status=${after?.status ?? 'null'}, wallet=${after?.agentWallet ?? 'null'}`);
      }
      walletAfterOwnerBSet = after.agentWallet;
      return `Owner B agentWallet verified on-chain (${ownerB.address.slice(0, 10)}...).`;
    },
  });
  console.log(`[B.3] Owner B setAgentWallet finalized: ${setWalletBTx.txHash} (block #${setWalletBTx.blockHeight})`);

  const agentPostTransfer = await mcp.getAgent(transferTokenId);
  const custodyEpochTransferBlock =
    agentPostTransfer?.custodyEpoch.state === 'transferred'
      ? agentPostTransfer.custodyEpoch.lastTransferBlockHeight
      : transferAToBTx.blockHeight;
  const custodyEpochEventId =
    agentPostTransfer?.custodyEpoch.state === 'transferred'
      ? (agentPostTransfer.custodyEpoch.lastTransferEventId ?? null)
      : null;

  // Lift transfer hold now that ownership + new wallet are finalized on-chain
  await gate.setFreezeMode(transferTokenId, 'ACTIVE', 'Ownership handover finalized and verified');

  // Attempt to settle PRE-TRANSFER Invoice A -> MUST HALT_OWNER_CHANGED with ZERO sponsor signing!
  const invoiceADecision = await gate.settleInvoice(
    {
      invoice: preTransferInvoiceA,
      payloadCheck: {
        asset: 'CCD',
        amountMicroCcd: preTransferInvoiceA.amountMicroCcd,
        payTo: preTransferInvoiceA.payTo,
        hasMemo: false,
      },
      executeSponsoredSettlement: async () => {
        throw new Error('Pre-transfer Invoice A must NEVER settle after ownership changed A -> B!');
      },
    },
    chainReader,
  );
  if (invoiceADecision.decision !== 'HALTED_OWNER_CHANGED') {
    throw new Error(`Expected Invoice A HALTED_OWNER_CHANGED, got ${invoiceADecision.decision}`);
  }
  preTransferInvoiceA.status = 'halted';
  console.log(`[B.4] Pre-Transfer Invoice A: ${invoiceADecision.decision} (sponsorSignAttempted=${String(invoiceADecision.sponsorSignAttempted)})`);

  // Create POST-TRANSFER Invoice B (accepted under Owner B in the new custody epoch) -> Settle via REAL @x402/concordium V1 Sponsored Tx!
  const postTransferInvoiceB: InvoiceSnapshot = {
    invoiceId: `${runId}-inv-post-transfer-B`,
    version: 1,
    label: 'Post-Transfer Invoice B (Accepted under Owner B)',
    canonicalBadgeId: transferCanonicalId,
    tokenId: transferTokenId,
    amountMicroCcd: '500000', // 0.5 CCD
    payTo: ownerB.address,
    ownerAtAcceptance: ownerB.address,
    agentWalletAtAcceptance: ownerB.address,
    custodyEpochTransferBlock,
    custodyEpochEventId,
    acceptedAtBlockHeight: setWalletBTx.blockHeight,
    acceptedAt: new Date().toISOString(),
    status: 'open',
    settlementAttempt: 1,
  };

  // Build the actual `@x402/concordium` V1 sponsored payload BEFORE gate entry so the gate
  // validates the exact decoded amount, payTo, memo flag, and expiry of the transaction to be sponsored.
  const x402Client = new ClientExactScheme(
    { accountAddress: AccountAddress.fromBase58(ownerA.address), signer: buildBasicAccountSigner(ownerA.privateKeyHex) },
    { grpcUrl: `${profile.grpcHost}:${profile.grpcPort}`, useTls: true },
  );
  const sponsorSigner = toConcordiumFacilitatorSigner(
    sponsor.address,
    buildBasicAccountSigner(sponsor.privateKeyHex),
    { host: profile.grpcHost, port: profile.grpcPort, useTls: true, network: CONCORDIUM_TESTNET_CAIP2 },
  );
  const facilitator = new FacilitatorExactScheme({
    signer: sponsorSigner,
    requireFinalization: true,
    finalizationTimeoutMs: 90_000,
  });

  const requirements: PaymentRequirements = {
    scheme: 'exact',
    network: CONCORDIUM_TESTNET_CAIP2,
    amount: postTransferInvoiceB.amountMicroCcd,
    asset: 'CCD',
    payTo: postTransferInvoiceB.payTo,
    maxTimeoutSeconds: 60,
    extra: { feePayer: sponsor.address },
  };
  const partialPayload = await x402Client.createPaymentPayload(2, requirements);
  const fullPayload: PaymentPayload = {
    ...partialPayload,
    accepted: requirements,
  };
  const decodedPayloadCheck = inspectConcordiumX402Payload(fullPayload);

  const x402ReceiptRef: { current: TxReceipt | null } = { current: null };
  const invoiceBDecision = await gate.settleInvoice(
    {
      invoice: postTransferInvoiceB,
      payloadCheck: decodedPayloadCheck,
      executeSponsoredSettlement: async () => {
        const verifyRes = await facilitator.verify(fullPayload, requirements);
        if (!verifyRes.isValid) {
          return {
            success: false,
            txHash: null,
            blockHeight: null,
            preSubmitRejected: true,
            errorReason: verifyRes.invalidReason ?? 'x402_verify_failed',
          };
        }

        const submittedAt = new Date().toISOString();
        appendOperationLog(operationLogPath, {
          phase: 'x402_pre_settle',
          runId,
          invoiceId: postTransferInvoiceB.invoiceId,
          payTo: postTransferInvoiceB.payTo,
          amountMicroCcd: postTransferInvoiceB.amountMicroCcd,
          sponsor: sponsor.address,
        });

        const settleRes = await facilitator.settle(fullPayload, requirements);
        if (!settleRes.success || !settleRes.transaction) {
          // Treat any settle() failure as uncertain broadcast -> stays PENDING_RECONCILE (never auto-releases!).
          return {
            success: false,
            txHash: settleRes.transaction || null,
            blockHeight: null,
            timedOutAfterBroadcast: true,
            errorReason: settleRes.errorReason ?? 'x402_settle_uncertain',
          };
        }

        const txHash = settleRes.transaction;
        appendOperationLog(operationLogPath, {
          phase: 'x402_settle_returned',
          runId,
          invoiceId: postTransferInvoiceB.invoiceId,
          txHash,
        });

        let fin;
        try {
          fin = await waitForTxFinalized(grpc, txHash, 60_000);
        } catch (err) {
          return {
            success: false,
            txHash,
            blockHeight: null,
            timedOutAfterBroadcast: true,
            errorReason: err instanceof Error ? err.message : 'post_settle_finality_lookup_failed',
          };
        }

        if (!fin.finalized || fin.outcome !== 'success') {
          return {
            success: false,
            txHash,
            blockHeight: fin.blockHeight,
            timedOutAfterBroadcast: !fin.finalized,
            errorReason: fin.rejectReason ?? `finalized_outcome_${fin.outcome}`,
          };
        }

        const urls = buildExplorerUrls(profile, txHash);
        x402ReceiptRef.current = {
          runId,
          step: 'X402_SPONSORED_SETTLEMENT',
          source: 'x402_facilitator',
          networkGenesis: profile.genesisHash,
          rpcEndpoint: `${profile.grpcHost}:${profile.grpcPort}`,
          sender: ownerA.address,
          sponsor: sponsor.address,
          txHash,
          submittedAt,
          chainStatus: 'finalized',
          executionOutcome: 'success',
          rejectReason: null,
          blockHash: fin.blockHash,
          blockHeight: fin.blockHeight,
          observedAt: new Date().toISOString(),
          explorerUrl: urls.explorerUrl,
          ccdscanUrl: urls.ccdscanUrl,
          readbackConfirmed: true,
          readbackDetail: `Sponsored V1 CCD transfer (${postTransferInvoiceB.amountMicroCcd} microCCD -> ${ownerB.address.slice(0, 10)}..., feePayer=${sponsor.address.slice(0, 10)}...)`,
        };

        return { success: true, txHash, blockHeight: fin.blockHeight };
      },
    },
    chainReader,
  );

  if (invoiceBDecision.decision !== 'SETTLED_FINALIZED') {
    throw new Error(`Expected Invoice B SETTLED_FINALIZED, got ${invoiceBDecision.decision}: ${invoiceBDecision.explanation}`);
  }
  let x402TxReceipt = x402ReceiptRef.current;
  if ((!x402TxReceipt || x402TxReceipt.txHash !== invoiceBDecision.txHash) && invoiceBDecision.txHash) {
    const fin = await waitForTxFinalized(grpc, invoiceBDecision.txHash, 30_000);
    if (!fin.finalized || fin.outcome !== 'success') {
      throw new Error(
        `Previously settled tx ${invoiceBDecision.txHash} did not verify as finalized success (${fin.chainStatus}/${fin.outcome}).`,
      );
    }
    const urls = buildExplorerUrls(profile, invoiceBDecision.txHash);
    x402TxReceipt = {
      runId,
      step: 'X402_SPONSORED_SETTLEMENT',
      source: 'x402_facilitator',
      networkGenesis: profile.genesisHash,
      rpcEndpoint: `${profile.grpcHost}:${profile.grpcPort}`,
      sender: ownerA.address,
      sponsor: sponsor.address,
      txHash: invoiceBDecision.txHash,
      submittedAt: 'unknown',
      chainStatus: 'finalized',
      executionOutcome: 'success',
      rejectReason: null,
      blockHash: fin.blockHash,
      blockHeight: fin.blockHeight,
      observedAt: new Date().toISOString(),
      explorerUrl: urls.explorerUrl,
      ccdscanUrl: urls.ccdscanUrl,
      readbackConfirmed: true,
      readbackDetail: `Reconstructed finalized x402 V1 settlement (${invoiceBDecision.txHash.slice(0, 12)}...)`,
    };
  }
  if (!x402TxReceipt) {
    throw new Error('Invoice B reported SETTLED_FINALIZED without a finalized transaction receipt.');
  }
  postTransferInvoiceB.status = 'settled';
  console.log(`[B.5] Post-Transfer Invoice B: ${invoiceBDecision.decision} (x402 tx=${invoiceBDecision.txHash})`);

  // =========================================================================
  // SCENARIO A (Probe 3): Post-60s-Cache Fresh Re-Enroll against official AAuth Provider
  // =========================================================================
  const postCacheReenroll = await runPostCacheReenrollProbe({
    profile,
    privJwk,
    tokenId: offboardTokenId,
    preRevokeSummary: jwtSummary,
    revokedFinalizedAtMs,
    reader: chainReader,
    waitMsAfterRevoke: 64_000,
  });
  console.log(
    `[A.8] Post-cache AAuth re-enroll probe: HTTP ${String(postCacheReenroll.httpStatus)} (${postCacheReenroll.upstreamReason}, verdict=${postCacheReenroll.verdict})`,
  );

  const receipt: RunReceipt = {
    schemaVersion: '1.0.0',
    runId,
    generatedAt: new Date().toISOString(),
    network: 'testnet',
    networkCaip2: profile.caip2,
    genesisHash: profile.genesisHash,
    contracts: {
      cis8: `<${profile.cis8.index},${profile.cis8.subindex}>`,
      cis8004: `<${profile.cis8004.index},${profile.cis8004.subindex}>`,
    },
    aauthIssuer: profile.aauthIssuer,
    whoamiUrl: profile.whoamiUrl,
    accounts: {
      ownerA: ownerA.address,
      ownerB: ownerB.address,
      sponsor: sponsor.address,
    },
    offboardScenario: {
      canonicalBadgeId: offboardCanonicalId,
      tokenId: offboardTokenId,
      tokenAddress: offboardTokenAddress,
      ownerAccount: ownerA.address,
      externalKey,
      revokedFinalizedAt,
      firstIssuerRefusalAt: postCacheReenroll.verdict === 'refused' ? postCacheReenroll.requestAt : null,
      jwtExpIso: jwtSummary.expIso,
      transactions: {
        cis8Register: cis8RegisterTx,
        cis8004Register: cis8004RegisterTx,
        cis8Revoke: cis8RevokeTx,
        cis8004Revoke: cis8004RevokeTx,
      },
      probes: {
        preRevokeWhoami,
        preRevokeChainVerify,
        postRevokeSameJwtWhoami,
        postRevokeDirectChainVerify,
        postCacheReenroll,
      },
      sponsorBlockReceipt,
    },
    transferScenario: {
      canonicalBadgeId: transferCanonicalId,
      tokenId: transferTokenId,
      tokenAddress: transferTokenAddress,
      ownerA: ownerA.address,
      ownerB: ownerB.address,
      sponsorAccount: sponsor.address,
      walletBeforeTransfer,
      walletImmediatelyAfterTransfer,
      walletAfterOwnerBSet,
      custodyEpochTransferBlock,
      transactions: {
        cis8004Register: transferRegisterTx,
        transferAToB: transferAToBTx,
        setWalletB: setWalletBTx,
        x402SponsoredPaymentB: x402TxReceipt,
      },
      invoices: {
        preTransferInvoiceA: {
          snapshot: preTransferInvoiceA,
          decision: invoiceADecision,
        },
        postTransferInvoiceB: {
          snapshot: postTransferInvoiceB,
          decision: invoiceBDecision,
        },
      },
    },
  };

  mkdirSync(dirname(outputReceiptPath), { recursive: true });
  writeFileSync(outputReceiptPath, `${JSON.stringify(receipt, null, 2)}\n`, 'utf8');
  console.log(`\n[OffboardZero] Redacted receipt written to ${outputReceiptPath}`);
  return receipt;
}
