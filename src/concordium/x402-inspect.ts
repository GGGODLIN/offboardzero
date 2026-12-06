import type { PaymentPayload } from '@x402/core/types';
import type { DecodedSponsoredPayloadCheck } from '../core';

function asRec(v: unknown): Record<string, unknown> {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
}

/**
 * Strictly inspects the actual `@x402/concordium@2.32.0` `payload.signedTransaction`
 * V1 transaction BEFORE entering `SponsoredSettlementGate`.
 * Never falls back to `fullPayload.accepted` for amount, recipient, memo, or expiry,
 * guaranteeing that the sponsor gate validates the exact transaction to be co-signed.
 */
export function inspectConcordiumX402Payload(fullPayload: PaymentPayload): DecodedSponsoredPayloadCheck {
  const outer = asRec(fullPayload.payload);
  const signedTx = outer.signedTransaction;
  if (!signedTx || typeof signedTx !== 'object' || Array.isArray(signedTx)) {
    throw new Error('Malformed @x402/concordium payload: missing payload.signedTransaction object.');
  }

  const tx = signedTx as Record<string, unknown>;
  if (tx.version !== 1) {
    throw new Error(`Unsupported Concordium transaction version: ${String(tx.version)} (expected V1 sponsored tx).`);
  }

  const header = asRec(tx.header);
  const body = asRec(tx.payload);

  if (typeof header.expiry !== 'number' || !Number.isFinite(header.expiry)) {
    throw new Error('Malformed @x402/concordium signedTransaction: missing numeric header.expiry.');
  }
  const expiryIso = new Date(header.expiry > 1e12 ? header.expiry : header.expiry * 1000).toISOString();

  const bodyType = typeof body.type === 'string' ? body.type : '';
  const hasMemo = bodyType === 'transferWithMemo' || body.memo !== undefined;

  if (bodyType !== 'transfer' && bodyType !== 'transferWithMemo') {
    throw new Error(`Unsupported Concordium demo settlement payload type: "${bodyType}" (expected simple CCD transfer).`);
  }

  const amountStr = typeof body.amount === 'string' || typeof body.amount === 'number' ? String(body.amount) : '';
  const payToStr = typeof body.toAddress === 'string' ? body.toAddress : '';
  if (!/^\d+$/.test(amountStr) || payToStr.length === 0) {
    throw new Error('Malformed @x402/concordium signedTransaction payload: missing numeric amount or toAddress.');
  }

  return {
    asset: 'CCD',
    amountMicroCcd: amountStr,
    payTo: payToStr,
    hasMemo,
    expiryIso,
  };
}
