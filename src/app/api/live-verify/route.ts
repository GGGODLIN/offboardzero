import { NextResponse } from 'next/server';
import { verifyRunLiveOnConcordium } from '@/concordium/live-verify';
import { loadDefaultRunReceipt } from '@/lib/receipt-loader';

export const dynamic = 'force-dynamic';

export async function GET(): Promise<NextResponse> {
  try {
    const receipt = loadDefaultRunReceipt();
    const live = await verifyRunLiveOnConcordium(receipt);
    return NextResponse.json(live, { status: 200 });
  } catch (err) {
    return NextResponse.json(
      {
        error: 'live_verify_failed',
        message: err instanceof Error ? err.message : 'Unable to reach Concordium Testnet',
      },
      { status: 503 },
    );
  }
}
