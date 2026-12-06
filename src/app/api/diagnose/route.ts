import { NextResponse } from 'next/server';
import { verifyRunLiveOnConcordium } from '@/concordium/live-verify';
import { loadDefaultRunReceipt } from '@/lib/receipt-loader';

export const dynamic = 'force-dynamic';

export async function GET(): Promise<NextResponse> {
  try {
    const receipt = loadDefaultRunReceipt();
    const live = await verifyRunLiveOnConcordium(receipt);
    return NextResponse.json(live.diagnostic, { status: 200 });
  } catch (err) {
    return NextResponse.json(
      {
        error: 'diagnose_failed',
        message: err instanceof Error ? err.message : 'Diagnostic query failed',
      },
      { status: 503 },
    );
  }
}
