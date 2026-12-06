import { randomUUID } from 'node:crypto';
import { NextResponse } from 'next/server';
import { verifyRunLiveOnConcordium } from '@/concordium/live-verify';
import { loadDefaultRunReceiptAsync } from '@/lib/receipt-loader';

export const dynamic = 'force-dynamic';

export async function GET(): Promise<NextResponse> {
  try {
    const receipt = await loadDefaultRunReceiptAsync();
    const live = await verifyRunLiveOnConcordium(receipt);
    return NextResponse.json(live, { status: 200 });
  } catch (err) {
    const traceId = randomUUID().slice(0, 8);
    console.error(`[api/live-verify trace=${traceId}]`, err instanceof Error ? err.message : String(err));
    return NextResponse.json(
      {
        error: 'live_verify_failed',
        message: 'Unable to complete live Concordium Testnet verification.',
        traceId,
      },
      { status: 503 },
    );
  }
}
