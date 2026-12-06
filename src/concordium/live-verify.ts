import {
  diagnoseRun,
  getNetworkProfile,
  type DiagnosticReport,
  type LiveDiagnosticSnapshot,
  type RunReceipt,
} from '../core';
import { AgentRegistryMcpClient } from './mcp-client';
import { createGrpcClient, getObservedNetworkStatus, readTxFinality } from './network';

export interface LiveVerificationBundle {
  verifiedAt: string;
  network: string;
  genesisHash: string;
  genesisMatched: boolean;
  latestFinalizedBlockHeight: number | null;
  offboardBadge: {
    tokenId: string;
    liveCis8Status: 'Active' | 'Revoked' | 'missing' | 'unknown';
    liveCis8004Status: 'Active' | 'Revoked' | 'missing' | 'unknown';
    liveOwner: string | null;
  };
  transferBadge: {
    tokenId: string;
    liveStatus: 'Active' | 'Revoked' | 'missing' | 'unknown';
    liveOwner: string | null;
    liveAgentWallet: string | null;
  };
  transactions: Array<{
    step: string;
    txHash: string;
    finalized: boolean;
    outcome: 'success' | 'failed' | 'unknown';
    blockHeight: number | null;
    explorerUrl: string;
  }>;
  diagnostic: DiagnosticReport;
}

/**
 * 100% read-only live Concordium Testnet verifier used by both `npm run cli:diagnose`
 * and the Next.js Judge Console (`/api/live-verify` & `/api/diagnose`). Requires ZERO private keys.
 */
export async function verifyRunLiveOnConcordium(receipt: RunReceipt): Promise<LiveVerificationBundle> {
  const profile = getNetworkProfile(receipt.network);
  const grpc = createGrpcClient(profile);
  const mcp = new AgentRegistryMcpClient(profile);

  const txEntries = [
    receipt.offboardScenario.transactions.cis8Register,
    receipt.offboardScenario.transactions.cis8004Register,
    receipt.offboardScenario.transactions.cis8Revoke,
    receipt.offboardScenario.transactions.cis8004Revoke,
    receipt.transferScenario.transactions.cis8004Register,
    receipt.transferScenario.transactions.transferAToB,
    receipt.transferScenario.transactions.setWalletB,
    receipt.transferScenario.transactions.x402SponsoredPaymentB,
  ];

  const [netResult, offboardAgent, offboardCis8, transferAgent, txFinalities] = await Promise.all([
    getObservedNetworkStatus(grpc).catch(() => ({
      caip2: 'unknown',
      genesisHash: '',
      finalizedBlockHeight: null,
    })),
    mcp.getAgent(receipt.offboardScenario.tokenId).catch(() => null),
    mcp.getCis8Binding(receipt.offboardScenario.externalKey).catch(() => null),
    mcp.getAgent(receipt.transferScenario.tokenId).catch(() => null),
    Promise.all(
      txEntries.map(async (tx) => {
        const res = await readTxFinality(grpc, tx.txHash).catch(() => ({
          finalized: false,
          outcome: 'unknown' as const,
          blockHash: null,
          blockHeight: null,
          rejectReason: null,
          rawEventsHex: [],
        }));
        return { tx, res };
      }),
    ),
  ]);

  const txFinalityByHash: LiveDiagnosticSnapshot['txFinalityByHash'] = {};
  for (const { tx, res } of txFinalities) {
    txFinalityByHash[tx.txHash] = {
      finalized: res.finalized,
      outcome: res.outcome,
      blockHeight: res.blockHeight,
    };
  }

  // Note: CIS-8 owner_of_key returns null/not-found once revoked on Concordium testnet
  const liveCis8Status: LiveDiagnosticSnapshot['offboardCis8Status'] =
    offboardCis8 === null ? 'Revoked' : offboardCis8.status;
  const liveOffboardBadgeStatus: LiveDiagnosticSnapshot['offboardBadgeStatus'] =
    offboardAgent === null ? 'missing' : offboardAgent.status;

  const liveSnap: LiveDiagnosticSnapshot = {
    observedGenesis: netResult.genesisHash || null,
    latestFinalizedBlockHeight: netResult.finalizedBlockHeight,
    offboardBadgeStatus: liveOffboardBadgeStatus,
    offboardCis8Status: liveCis8Status,
    transferBadgeOwner: transferAgent?.ownerAccount ?? null,
    transferBadgeWallet: transferAgent?.agentWallet ?? null,
    txFinalityByHash,
  };

  const diagnostic = diagnoseRun(receipt, liveSnap);

  return {
    verifiedAt: new Date().toISOString(),
    network: receipt.network,
    genesisHash: netResult.genesisHash,
    genesisMatched: diagnostic.genesisMatched,
    latestFinalizedBlockHeight: netResult.finalizedBlockHeight,
    offboardBadge: {
      tokenId: receipt.offboardScenario.tokenId,
      liveCis8Status,
      liveCis8004Status: liveOffboardBadgeStatus,
      liveOwner: offboardAgent?.ownerAccount ?? null,
    },
    transferBadge: {
      tokenId: receipt.transferScenario.tokenId,
      liveStatus: transferAgent === null ? 'missing' : transferAgent.status,
      liveOwner: transferAgent?.ownerAccount ?? null,
      liveAgentWallet: transferAgent?.agentWallet ?? null,
    },
    transactions: txFinalities.map(({ tx, res }) => ({
      step: tx.step,
      txHash: tx.txHash,
      finalized: res.finalized,
      outcome: res.outcome,
      blockHeight: res.blockHeight,
      explorerUrl: tx.explorerUrl,
    })),
    diagnostic,
  };
}
