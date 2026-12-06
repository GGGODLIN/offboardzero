import type { DiagnosticCheckItem, DiagnosticReport, RunReceipt, TxReceipt } from './types';

export interface LiveDiagnosticSnapshot {
  observedGenesis: string | null;
  latestFinalizedBlockHeight: number | null;
  offboardBadgeStatus: 'Active' | 'Revoked' | 'missing' | 'unknown';
  offboardCis8Status: 'Active' | 'Revoked' | 'missing' | 'unknown';
  transferBadgeOwner: string | null;
  transferBadgeWallet: string | null;
  txFinalityByHash: Record<string, { finalized: boolean; outcome: 'success' | 'failed' | 'unknown'; blockHeight: number | null }>;
}

/**
 * Pure 3-minute diagnostic evaluator matching Seat 5's on-call troubleshooting criteria:
 * detects node genesis mismatch, unfinalized/failed txs, incomplete revocation layers,
 * AAuth cache window behavior, and transfer invoice split integrity.
 */
export function diagnoseRun(receipt: RunReceipt, live: LiveDiagnosticSnapshot): DiagnosticReport {
  const checks: DiagnosticCheckItem[] = [];
  let firstStuckStep: string | null = null;
  let lastTrustedBlockHeight: number | null = live.latestFinalizedBlockHeight;

  const markStuck = (step: string) => {
    if (!firstStuckStep) firstStuckStep = step;
  };

  // 1. Network genesis check
  const genesisMatched =
    live.observedGenesis !== null && live.observedGenesis.toLowerCase() === receipt.genesisHash.toLowerCase();
  checks.push({
    id: 'network_genesis',
    label: 'Concordium Node Genesis Guard',
    status: genesisMatched ? 'pass' : 'fail',
    detail: genesisMatched
      ? `Connected node matches ${receipt.network} genesis (${receipt.genesisHash.slice(0, 12)}...).`
      : `Node genesis mismatch: expected ${receipt.genesisHash.slice(0, 12)}, observed ${live.observedGenesis?.slice(0, 12) ?? 'unavailable'}.`,
    blockHeight: live.latestFinalizedBlockHeight,
  });
  if (!genesisMatched) markStuck('network_genesis');

  // 2. Verify all 8 core transactions finalized with success
  const allTxs: Array<{ label: string; tx: TxReceipt }> = [
    { label: 'Offboard: CIS-8 Register', tx: receipt.offboardScenario.transactions.cis8Register },
    { label: 'Offboard: CIS-8004 Register', tx: receipt.offboardScenario.transactions.cis8004Register },
    { label: 'Offboard: CIS-8 Revoke', tx: receipt.offboardScenario.transactions.cis8Revoke },
    { label: 'Offboard: CIS-8004 Revoke', tx: receipt.offboardScenario.transactions.cis8004Revoke },
    { label: 'Transfer: CIS-8004 Register', tx: receipt.transferScenario.transactions.cis8004Register },
    { label: 'Transfer: Owner A -> Owner B', tx: receipt.transferScenario.transactions.transferAToB },
    { label: 'Transfer: Owner B setAgentWallet', tx: receipt.transferScenario.transactions.setWalletB },
    { label: 'Transfer: x402 Sponsored Settlement', tx: receipt.transferScenario.transactions.x402SponsoredPaymentB },
  ];

  for (const { label, tx } of allTxs) {
    const liveTx = live.txFinalityByHash[tx.txHash];
    const ok = liveTx ? liveTx.finalized && liveTx.outcome === 'success' : tx.chainStatus === 'finalized' && tx.executionOutcome === 'success';
    const bh = liveTx?.blockHeight ?? tx.blockHeight;
    if (ok && bh !== null && (lastTrustedBlockHeight === null || bh > lastTrustedBlockHeight)) {
      lastTrustedBlockHeight = bh;
    }
    checks.push({
      id: `tx_${tx.step}_${tx.txHash.slice(0, 8)}`,
      label,
      status: ok ? 'pass' : 'fail',
      detail: ok
        ? `Finalized success at block #${bh ?? 'n/a'} (${tx.txHash.slice(0, 12)}...).`
        : `Tx ${tx.txHash.slice(0, 12)}... is ${liveTx?.outcome ?? tx.executionOutcome} (finalized=${String(liveTx?.finalized ?? false)}).`,
      txHash: tx.txHash,
      blockHeight: bh,
    });
    if (!ok) markStuck(label);
  }

  // 3. Offboard on-chain double-layer state check
  const offboardRevoked = live.offboardCis8Status === 'Revoked' && live.offboardBadgeStatus === 'Revoked';
  checks.push({
    id: 'offboard_dual_layer',
    label: 'Offboard Dual-Layer On-Chain State (CIS-8 + CIS-8004)',
    status: offboardRevoked ? 'pass' : 'fail',
    detail: `Live CIS-8=${live.offboardCis8Status}, Live CIS-8004=${live.offboardBadgeStatus} (both must be Revoked).`,
  });
  if (!offboardRevoked) markStuck('offboard_dual_layer');

  // 4. AAuth 3-probe causal proof integrity
  const p = receipt.offboardScenario.probes;
  const directRefused = p.postRevokeDirectChainVerify.verdict === 'refused';
  const reenrollRefused = p.postCacheReenroll.verdict === 'refused';
  checks.push({
    id: 'aauth_three_probe_proof',
    label: 'AAuth 3-Probe Revocation Evidence',
    status: directRefused && reenrollRefused ? 'pass' : directRefused ? 'warn' : 'fail',
    detail: `Same pre-revoke JWT -> whoami HTTP ${p.postRevokeSameJwtWhoami.httpStatus ?? 'n/a'} (exp ${p.postRevokeSameJwtWhoami.jwtSummary.expIso}); Direct on-chain -> ${p.postRevokeDirectChainVerify.verdict} (${p.postRevokeDirectChainVerify.upstreamReason ?? 'n/a'}); Post-cache re-enroll -> HTTP ${p.postCacheReenroll.httpStatus ?? 'n/a'} (${p.postCacheReenroll.upstreamReason ?? 'n/a'}).`,
  });
  if (!directRefused) markStuck('aauth_three_probe_proof');

  // 5. Ownership Transfer & Invoice Split integrity
  const invA = receipt.transferScenario.invoices.preTransferInvoiceA.decision;
  const invB = receipt.transferScenario.invoices.postTransferInvoiceB.decision;
  const transferOk =
    live.transferBadgeOwner === receipt.transferScenario.ownerB &&
    live.transferBadgeWallet === receipt.transferScenario.ownerB &&
    invA.decision === 'HALTED_OWNER_CHANGED' &&
    invB.decision === 'SETTLED_FINALIZED';
  checks.push({
    id: 'transfer_invoice_split',
    label: 'Ownership Transfer & Pre/Post Invoice Split',
    status: transferOk ? 'pass' : 'fail',
    detail: `Live owner=${live.transferBadgeOwner?.slice(0, 10) ?? 'n/a'}, wallet=${live.transferBadgeWallet?.slice(0, 10) ?? 'n/a'}; Pre-transfer Invoice A=${invA.decision}; Post-transfer Invoice B=${invB.decision}.`,
  });
  if (!transferOk) markStuck('transfer_invoice_split');

  const hasFail = checks.some((c) => c.status === 'fail');
  const hasWarn = checks.some((c) => c.status === 'warn');

  return {
    runId: receipt.runId,
    diagnosedAt: new Date().toISOString(),
    network: receipt.network,
    genesisMatched,
    overallStatus: hasFail ? 'STUCK_OR_MISMATCH' : hasWarn ? 'ATTENTION_REQUIRED' : 'HEALTHY_VERIFIED',
    firstStuckStep,
    lastTrustedBlockHeight,
    nextAction: hasFail
      ? `Inspect "${firstStuckStep}" on CCDExplorer and verify connected node genesis before retrying.`
      : hasWarn
        ? 'Direct on-chain revocation is confirmed; re-run post-cache AAuth re-enroll probe after 65s if issuer cache was warm.'
        : 'All on-chain revocations, transfer states, AAuth probes, and x402 sponsored settlement receipts verified.',
    checks,
  };
}
