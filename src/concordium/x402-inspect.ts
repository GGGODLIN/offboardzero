import type { PaymentPayload } from '@x402/core/types';
import type { DecodedSponsoredPayloadCheck } from '../core';

function asRec(v: unknown): Record<string, unknown> {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

/**
 * Inspects the actual signed `@x402/concordium` V1 transaction payload BEFORE passing it
 * into `SponsoredSettlementGate`, extracting real asset, amount, recipient, expiry, and
 * memo presence directly from the transaction object that will be co-signed by the sponsor.
 */
export function inspectConcordiumX402Payload(fullPayload: PaymentPayload): DecodedSponsoredPayloadCheck {
  const outer = asRec(fullPayload.payload);
  const tx = asRec(outer.transaction ?? outer);
  const header = asRec(tx.header);
  const body = asRec(tx.payload);

  const txType = String(tx.type ?? body.type ?? '').toLowerCase();
  const hasMemo =
    txType.includes('memo') ||
    body.memo !== undefined ||
    outer.memo !== undefined;

  const amountRaw = body.amount ?? fullPayload.accepted?.amount ?? '';
  const payToRaw = body.toAddress ?? body.to ?? body.recipient ?? fullPayload.accepted?.payTo ?? '';
  const assetRaw = fullPayload.accepted?.asset ?? 'CCD';

  let expiryIso: string | undefined;
  const expiryRaw = header.expiry;
  if (typeof expiryRaw === 'number' && Number.isFinite(expiryRaw)) {
    expiryIso = new Date(expiryRaw > 1e12 ? expiryRaw : expiryRaw * 1000).toISOString();
  } else if (typeof expiryRaw === 'string' && expiryRaw.length > 0) {
    const num = Number(expiryRaw);
    if (Number.isFinite(num)) {
      expiryIso = new Date(num > 1e12 ? num : num * 1000).toISOString();
    } else if (!Number.isNaN(Date.parse(expiryRaw))) {
      expiryIso = new Date(expiryRaw).toISOString();
    }
  }

  return {
    asset: String(assetRaw),
    amountMicroCcd: String(amountRaw),
    payTo: String(payToRaw),
    hasMemo,
    expiryIso,
  };
}
