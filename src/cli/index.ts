import { resolve } from 'node:path';
import { verifyRunLiveOnConcordium } from '../concordium/live-verify';
import { reconcileRunState, runFullTestnetDemo } from '../concordium/runner';
import { loadRunReceiptSync } from '../lib/receipt-loader';

const DEFAULT_RECEIPT_PATH = resolve(process.cwd(), 'data', 'testnet-run-receipt.json');

function readFlagValue(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx < 0) return undefined;
  const val = args[idx + 1];
  if (!val || val.startsWith('--')) {
    throw new Error(`Flag ${flag} requires a value.`);
  }
  return val;
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const cmd = args[0] ?? 'help';
  const jsonFlag = args.includes('--json');
  const receiptArg = readFlagValue(args, '--receipt');
  const runIdArg = readFlagValue(args, '--run');
  const stateDirArg = readFlagValue(args, '--state-dir');

  if (cmd === 'run-testnet-demo') {
    if (runIdArg) {
      throw new Error('run-testnet-demo always creates a fresh runId; use "reconcile --run <run_id>" or "diagnose --run <run_id>" for existing runs.');
    }
    const outPath = receiptArg ? resolve(process.cwd(), receiptArg) : DEFAULT_RECEIPT_PATH;
    const receipt = await runFullTestnetDemo(outPath);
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

  if (cmd === 'reconcile') {
    if (!runIdArg) {
      throw new Error('reconcile requires --run <run_id>.');
    }
    const res = await reconcileRunState({
      runId: runIdArg,
      stateDir: stateDirArg ? resolve(process.cwd(), stateDirArg) : undefined,
    });
    console.log(JSON.stringify(res, null, 2));
    return;
  }

  if (cmd === 'diagnose' || cmd === 'verify-live') {
    const receiptPath = receiptArg ? resolve(process.cwd(), receiptArg) : DEFAULT_RECEIPT_PATH;
    const receipt = loadRunReceiptSync(receiptPath);
    if (runIdArg && receipt.runId !== runIdArg) {
      throw new Error(`Requested run "${runIdArg}" not found in receipt (loaded runId="${receipt.runId}").`);
    }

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

  console.log(
    'Usage: tsx src/cli/index.ts <run-testnet-demo | reconcile | diagnose | verify-live> [--receipt <path>] [--run <run_id>] [--state-dir <dir>] [--json]',
  );
}

main().catch((err) => {
  console.error('[OffboardZero CLI Error]', err instanceof Error ? err.message : String(err));
  process.exit(1);
});
