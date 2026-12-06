import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import type { RunReceipt } from '../core';
import { verifyRunLiveOnConcordium } from '../concordium/live-verify';
import { runFullTestnetDemo } from '../concordium/runner';

const DEFAULT_RECEIPT_PATH = resolve(process.cwd(), 'data', 'testnet-run-receipt.json');

function loadReceipt(pathArg?: string): RunReceipt {
  const filePath = pathArg ? resolve(process.cwd(), pathArg) : DEFAULT_RECEIPT_PATH;
  return JSON.parse(readFileSync(filePath, 'utf8')) as RunReceipt;
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const cmd = args[0] ?? 'help';
  const jsonFlag = args.includes('--json');
  const receiptIdx = args.indexOf('--receipt');
  const receiptPath = receiptIdx >= 0 ? args[receiptIdx + 1] : undefined;

  if (cmd === 'run-testnet-demo') {
    const receipt = await runFullTestnetDemo(receiptPath ? resolve(process.cwd(), receiptPath) : DEFAULT_RECEIPT_PATH);
    console.log(
      JSON.stringify(
        {
          ok: true,
          runId: receipt.runId,
          offboardBadge: receipt.offboardScenario.tokenId,
          transferBadge: receipt.transferScenario.tokenId,
          whoamiPostRevokeHttp: receipt.offboardScenario.probes.postRevokeSameJwtWhoami.httpStatus,
          directChainVerdict: receipt.offboardScenario.probes.postRevokeDirectChainVerify.verdict,
          postCacheReenrollHttp: receipt.offboardScenario.probes.postCacheReenroll.httpStatus,
          invoiceADecision: receipt.transferScenario.invoices.preTransferInvoiceA.decision.decision,
          invoiceBDecision: receipt.transferScenario.invoices.postTransferInvoiceB.decision.decision,
          x402TxHash: receipt.transferScenario.transactions.x402SponsoredPaymentB.txHash,
        },
        null,
        2,
      ),
    );
    return;
  }

  if (cmd === 'diagnose' || cmd === 'verify-live') {
    const receipt = loadReceipt(receiptPath);
    const live = await verifyRunLiveOnConcordium(receipt);
    if (jsonFlag) {
      console.log(JSON.stringify(cmd === 'diagnose' ? live.diagnostic : live, null, 2));
    } else {
      console.log(`=== OffboardZero Live Diagnostic (${live.diagnostic.runId}) ===`);
      console.log(`Network:       ${live.network} (genesisMatched=${String(live.genesisMatched)}, block=#${live.latestFinalizedBlockHeight ?? 'n/a'})`);
      console.log(`Overall:       ${live.diagnostic.overallStatus}`);
      console.log(`First Stuck:   ${live.diagnostic.firstStuckStep ?? 'none'}`);
      console.log(`Next Action:   ${live.diagnostic.nextAction}`);
      console.log('');
      for (const chk of live.diagnostic.checks) {
        const icon = chk.status === 'pass' ? '[PASS]' : chk.status === 'warn' ? '[WARN]' : '[FAIL]';
        console.log(`${icon} ${chk.label}: ${chk.detail}`);
      }
    }
    if (live.diagnostic.overallStatus === 'STUCK_OR_MISMATCH') {
      process.exitCode = 1;
    }
    return;
  }

  console.log('Usage: tsx src/cli/index.ts <run-testnet-demo | diagnose | verify-live> [--receipt <path>] [--json]');
}

main().catch((err) => {
  console.error('[OffboardZero CLI Error]', err instanceof Error ? err.message : String(err));
  process.exit(1);
});
