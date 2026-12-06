import { randomUUID } from 'node:crypto';
import { NextResponse } from 'next/server';
import { verifyRunLiveOnConcordium } from '@/concordium/live-verify';
import { loadDefaultRunReceiptAsync } from '@/lib/receipt-loader';

export const dynamic = 'force-dynamic';

export async function GET(): Promise<NextResponse> {
  try {
    const receipt = await loadDefaultRunReceiptAsync();
    const live = await verifyRunLiveOnConcordium(receipt);
    return NextResponse.json(live.diagnostic, { status: 200 });
  } catch (err) {
    const traceId = randomUUID().slice(0, 8);
    console.error(`[api/diagnose trace=${traceId}]`, err instanceof Error ? err.message : String(err));
    return NextResponse.json(
      {
        error: 'diagnose_failed',
        message: 'Unable to complete live Concordium Testnet diagnostic query.',
        traceId,
      },
      { status: 503 },
    );
  }
}
