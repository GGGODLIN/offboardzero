import { createPrivateKey, generateKeyPairSync, randomUUID, sign } from 'node:crypto';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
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
import {
  enrollAauthAgent,
  runDirectChainVerifyProbe,
  runPostCacheReenrollProbe,
  runSameJwtWhoamiProbe,
  type Ed25519JwkPrivate,
} from './aauth-client';
import { AgentRegistryMcpClient } from './mcp-client';
import {
  assertNodeGenesis,
  createGrpcClient,
  createLiveChainReader,
  executeContractUpdate,
  parseRegisteredTokenIdFromEvents,
  waitForTxFinalized,
} from './network';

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

function loadDisposableTestnetAccounts(): LocalAccountsFile['accounts'] {
  const customPath = process.env.OFFBOARDZERO_ACCOUNTS_PATH;
  const filePath = customPath ?? join(homedir(), '.config', 'offboardzero-testnet', 'accounts.json');
  const parsed = JSON.parse(readFileSync(filePath, 'utf8')) as LocalAccountsFile;
  if (!parsed.accounts?.ownerA?.privateKeyHex || !parsed.accounts?.ownerB?.privateKeyHex || !parsed.accounts?.sponsor?.privateKeyHex) {
    throw new Error('Disposable testnet accounts file is missing ownerA, ownerB, or sponsor keys.');
  }
  return parsed.accounts;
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

export async function runFullTestnetDemo(outputReceiptPath: string): Promise<RunReceipt> {
  const profile = TESTNET_PROFILE;
  const runId = `offboardzero-${new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19)}-${randomUUID().slice(0, 6)}`;
  const { ownerA, ownerB, sponsor } = loadDisposableTestnetAccounts();

  const grpc = createGrpcClient(profile);
  const mcp = new AgentRegistryMcpClient(profile);
  const chainReader = createLiveChainReader(grpc, mcp);
  const gate = new SponsoredSettlementGate(profile, runId);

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
  const cis8SigHex = sign(null, cis8CanonBytes, createPrivateKey({ key: privJwk as unknown as Record<string, unknown>, format: 'jwk' })).toString('hex');
  const cis8RegCall = await mcp.buildCis8Register(ownerA.address, externalKey, cis8SigHex);
  const { receipt: cis8RegisterTx } = await executeContractUpdate({
    client: grpc,
    profile,
    runId,
    step: 'CIS8_REGISTER',
    senderAddress: ownerA.address,
    senderPrivateKeyHex: ownerA.privateKeyHex,
    call: cis8RegCall,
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
    call: regAgentCall,
    verifyReadback: async (fin) => {
      const byExt = await mcp.getAgentByExternalReference(externalKey);
      const parsedId = byExt?.tokenId ?? parseRegisteredTokenIdFromEvents(fin.rawEventsHex);
      if (!parsedId) throw new Error('Could not resolve minted CIS-8004 tokenId.');
      offboardTokenId = parsedId;
      const agent = byExt ?? (await mcp.getAgent(parsedId));
      offboardTokenAddress = agent?.tokenAddress ?? '';
      return `CIS-8004 Badge #${offboardTokenId} Active (owner=${agent?.ownerAccount.slice(0, 10)}...)`;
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
    throw new Error(`Pre-revoke AAuth enrollment failed: HTTP ${enroll.httpStatus} (${enroll.upstreamReason})`);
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
  console.log(`[A.3] Pre-revoke baselines: whoami=${preRevokeWhoami.httpStatus}, directChain=${preRevokeChainVerify.verdict}`);

  // 4. Crash-resumable Offboarding State Machine: Local Freeze -> CIS-8 Revoke -> CIS-8004 Revoke
  const stepFreeze = planOffboardNextStep(
    {
      canonicalBadgeId: offboardCanonicalId,
      freezeMode: gate.getLifecycleEntry(offboardCanonicalId)?.freezeMode ?? 'ACTIVE',
      inFlightInvoiceCount: 0,
      cis8RevokeTx: null,
      cis8004RevokeTx: null,
    },
    await mcp.getCis8Binding(externalKey),
    await mcp.getAgent(offboardTokenId),
  );
  if (stepFreeze.action !== 'FREEZE_LOCAL') {
    throw new Error(`Expected FREEZE_LOCAL, got ${stepFreeze.action}`);
  }
  await gate.setFreezeMode(offboardCanonicalId, offboardTokenId, 'FROZEN_OFFBOARDING', 'Emergency offboarding initiated');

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
  };
  const sponsorBlockReceipt = await gate.settleInvoice(
    {
      invoice: blockedInvoice,
      hasMemo: false,
      executeSponsoredSettlement: async () => {
        throw new Error('Sponsor must never execute for frozen/revoked badge!');
      },
    },
    chainReader,
  );
  console.log(`[A.4] Sponsor gate check: ${sponsorBlockReceipt.decision} (sponsorSignAttempted=${sponsorBlockReceipt.sponsorSignAttempted})`);

  // Step 4b: CIS-8 Revoke FIRST
  const stepCis8 = planOffboardNextStep(
    {
      canonicalBadgeId: offboardCanonicalId,
      freezeMode: 'FROZEN_OFFBOARDING',
      inFlightInvoiceCount: 0,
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
    call: cis8RevCall,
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
      freezeMode: 'FROZEN_OFFBOARDING',
      inFlightInvoiceCount: 0,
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
    call: cis8004RevCall,
    verifyReadback: async () => {
      const agent = await mcp.getAgent(offboardTokenId);
      if (!agent || agent.status !== 'Revoked') {
        throw new Error(`CIS-8004 badge #${offboardTokenId} not Revoked on readback.`);
      }
      return `CIS-8004 Badge #${offboardTokenId} confirmed Revoked on-chain.`;
    },
  });
  await gate.setFreezeMode(offboardCanonicalId, offboardTokenId, 'REVOKED_PERMANENT', 'Both CIS-8 and CIS-8004 finalized Revoked');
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
    `[A.7] Immediate post-revoke contrast: whoami HTTP ${postRevokeSameJwtWhoami.httpStatus} vs directChain ${postRevokeDirectChainVerify.verdict} (${postRevokeDirectChainVerify.upstreamReason})`,
  );

  // =========================================================================
  // SCENARIO B: Ownership Transfer A -> B + Pre/Post Invoice Split + Real x402 V1 Sponsored Settlement
  // (Runs right now while the 60s AAuth provider cache timer for Scenario A ticks down in parallel!)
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
    call: regTransferCall,
    verifyReadback: async (fin) => {
      const parsedId = parseRegisteredTokenIdFromEvents(fin.rawEventsHex);
      if (!parsedId) throw new Error('Could not parse minted transfer badge tokenId from finalized events.');
      transferTokenId = parsedId;
      const agent = await mcp.getAgent(parsedId);
      transferTokenAddress = agent?.tokenAddress ?? '';
      walletBeforeTransfer = agent?.agentWallet ?? ownerA.address;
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
  };

  // Start Transfer State Machine: Freeze hold -> CIS-8004 transfer A -> B -> Owner B setAgentWallet
  await gate.setFreezeMode(transferCanonicalId, transferTokenId, 'FROZEN_TRANSFERRING', 'Ownership handover A -> B in progress');
  const stepXfer = planTransferNextStep(
    {
      canonicalBadgeId: transferCanonicalId,
      fromOwner: ownerA.address,
      toOwner: ownerB.address,
      freezeMode: 'FROZEN_TRANSFERRING',
      inFlightInvoiceCount: 0,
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
    call: {
      contractIndex: profile.cis8004.index,
      contractSubindex: profile.cis8004.subindex,
      receiveName: 'CIS-8004.transfer',
      parameterHex: transferParamHex,
    },
    verifyReadback: async () => {
      const after = await mcp.getAgent(transferTokenId);
      if (!after || after.ownerAccount !== ownerB.address) {
        throw new Error(`Transfer readback mismatch: owner=${after?.ownerAccount ?? 'null'}`);
      }
      walletImmediatelyAfterTransfer = after.agentWallet;
      return `Owner is now ${ownerB.address.slice(0, 10)}..., status=${after.status}, agentWallet cleared to ${String(after.agentWallet)}.`;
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
    call: setWalletCall,
    verifyReadback: async () => {
      const after = await mcp.getAgent(transferTokenId);
      if (!after || after.agentWallet !== ownerB.address) {
        throw new Error(`setAgentWallet readback failed: wallet=${after?.agentWallet ?? 'null'}`);
      }
      walletAfterOwnerBSet = after.agentWallet;
      return `Owner B agentWallet verified on-chain (${ownerB.address.slice(0, 10)}...).`;
    },
  });
  console.log(`[B.3] Owner B setAgentWallet finalized: ${setWalletBTx.txHash} (block #${setWalletBTx.blockHeight})`);

  const agentPostTransfer = await mcp.getAgent(transferTokenId);
  const custodyEpochTransferBlock = agentPostTransfer?.lastTransferBlockHeight ?? transferAToBTx.blockHeight;

  // Lift transfer hold now that ownership + new wallet are finalized on-chain
  await gate.setFreezeMode(transferCanonicalId, transferTokenId, 'ACTIVE', 'Ownership handover finalized and verified');

  // Attempt to settle PRE-TRANSFER Invoice A -> MUST HALT_OWNER_CHANGED with ZERO sponsor signing!
  const invoiceADecision = await gate.settleInvoice(
    {
      invoice: preTransferInvoiceA,
      hasMemo: false,
      executeSponsoredSettlement: async () => {
        throw new Error('Pre-transfer Invoice A must NEVER settle after ownership changed A -> B!');
      },
    },
    chainReader,
  );
  if (invoiceADecision.decision !== 'HALTED_OWNER_CHANGED') {
    throw new Error(`Expected Invoice A HALTED_OWNER_CHANGED, got ${invoiceADecision.decision}`);
  }
  console.log(`[B.4] Pre-Transfer Invoice A: ${invoiceADecision.decision} (sponsorSignAttempted=${invoiceADecision.sponsorSignAttempted})`);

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
    acceptedAtBlockHeight: setWalletBTx.blockHeight,
    acceptedAt: new Date().toISOString(),
  };

  let x402TxReceipt: TxReceipt | null = null;
  const invoiceBDecision = await gate.settleInvoice(
    {
      invoice: postTransferInvoiceB,
      hasMemo: false,
      executeSponsoredSettlement: async () => {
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

        const verifyRes = await facilitator.verify(fullPayload, requirements);
        if (!verifyRes.isValid) {
          return { success: false, txHash: null, blockHeight: null, errorReason: verifyRes.invalidReason ?? 'x402_verify_failed' };
        }

        const submittedAt = new Date().toISOString();
        const settleRes = await facilitator.settle(fullPayload, requirements);
        if (!settleRes.success || !settleRes.transaction) {
          return {
            success: false,
            txHash: settleRes.transaction || null,
            blockHeight: null,
            timedOutAfterBroadcast: Boolean(settleRes.transaction),
            errorReason: settleRes.errorReason ?? 'x402_settle_failed',
          };
        }

        const fin = await waitForTxFinalized(grpc, settleRes.transaction, 60_000);
        const urls = buildExplorerUrls(profile, settleRes.transaction);
        x402TxReceipt = {
          runId,
          step: 'X402_SPONSORED_SETTLEMENT',
          source: 'x402_facilitator',
          networkGenesis: profile.genesisHash,
          rpcEndpoint: `${profile.grpcHost}:${profile.grpcPort}`,
          sender: ownerA.address,
          sponsor: sponsor.address,
          txHash: settleRes.transaction,
          submittedAt,
          chainStatus: fin.finalized ? 'finalized' : 'timeout_unknown',
          executionOutcome: fin.outcome,
          rejectReason: fin.rejectReason,
          blockHash: fin.blockHash,
          blockHeight: fin.blockHeight,
          observedAt: new Date().toISOString(),
          explorerUrl: urls.explorerUrl,
          ccdscanUrl: urls.ccdscanUrl,
          readbackConfirmed: fin.finalized && fin.outcome === 'success',
          readbackDetail: `Sponsored V1 CCD transfer (${postTransferInvoiceB.amountMicroCcd} microCCD -> ${ownerB.address.slice(0, 10)}..., feePayer=${sponsor.address.slice(0, 10)}...)`,
        };

        return { success: true, txHash: settleRes.transaction, blockHeight: fin.blockHeight };
      },
    },
    chainReader,
  );

  if (invoiceBDecision.decision !== 'SETTLED_FINALIZED' || !x402TxReceipt) {
    throw new Error(`Expected Invoice B SETTLED_FINALIZED, got ${invoiceBDecision.decision}: ${invoiceBDecision.explanation}`);
  }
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
    `[A.8] Post-cache AAuth re-enroll probe: HTTP ${postCacheReenroll.httpStatus} (${postCacheReenroll.upstreamReason}, verdict=${postCacheReenroll.verdict})`,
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
