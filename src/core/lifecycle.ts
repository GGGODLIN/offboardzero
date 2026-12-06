import type {
  FreezeMode,
  OffboardNextAction,
  OnChainAgentRecord,
  OnChainCis8Binding,
  TransferNextAction,
  TxReceipt,
} from './types';

export interface OffboardOperationSnapshot {
  canonicalBadgeId: string;
  freezeMode: FreezeMode;
  inFlightInvoiceCount: number;
  cis8RevokeTx: TxReceipt | null;
  cis8004RevokeTx: TxReceipt | null;
}

/**
 * Pure crash-resumable state machine for permanent agent offboarding.
 * Strictly enforces: local freeze -> drain/reconcile in-flight payments -> CIS-8 revoke finalized
 * -> CIS-8004 revoke finalized -> permanent kill-list lock.
 */
export function planOffboardNextStep(
  op: OffboardOperationSnapshot,
  onChainCis8: OnChainCis8Binding | null,
  onChainBadge: OnChainAgentRecord | null,
): OffboardNextAction {
  if (op.freezeMode !== 'FROZEN_OFFBOARDING' && op.freezeMode !== 'REVOKED_PERMANENT') {
    return {
      action: 'FREEZE_LOCAL',
      reason: 'Persist FROZEN_OFFBOARDING kill-list entry before broadcasting any on-chain revocation.',
    };
  }

  if (op.inFlightInvoiceCount > 0) {
    return {
      action: 'WAIT_INFLIGHT',
      reason: `${op.inFlightInvoiceCount} in-flight sponsored payment(s) must finish reconciliation before revocation proceeds.`,
    };
  }

  const cis8AlreadyRevoked =
    (onChainCis8 !== null && onChainCis8.status === 'Revoked') ||
    (onChainCis8 === null &&
      op.cis8RevokeTx !== null &&
      op.cis8RevokeTx.chainStatus === 'finalized' &&
      op.cis8RevokeTx.executionOutcome === 'success');
  if (!cis8AlreadyRevoked) {
    if (op.cis8RevokeTx && (op.cis8RevokeTx.chainStatus === 'submitted' || op.cis8RevokeTx.chainStatus === 'timeout_unknown')) {
      return {
        action: 'WAIT_CIS8_FINALITY',
        txHash: op.cis8RevokeTx.txHash,
        reason: 'CIS-8 revoke transaction already submitted; check finality before re-signing.',
      };
    }
    return {
      action: 'SUBMIT_CIS8_REVOKE',
      reason: 'CIS-8 external key binding is still Active; revoke CIS-8 first before revoking CIS-8004 badge.',
    };
  }

  const badgeAlreadyRevoked = onChainBadge !== null && onChainBadge.status === 'Revoked';
  if (!badgeAlreadyRevoked) {
    if (
      op.cis8004RevokeTx &&
      (op.cis8004RevokeTx.chainStatus === 'submitted' || op.cis8004RevokeTx.chainStatus === 'timeout_unknown')
    ) {
      return {
        action: 'WAIT_CIS8004_FINALITY',
        txHash: op.cis8004RevokeTx.txHash,
        reason: 'CIS-8004 revoke transaction already submitted; verify finality before retrying.',
      };
    }
    return {
      action: 'SUBMIT_CIS8004_REVOKE',
      reason: 'CIS-8 revocation confirmed on-chain; proceed with irreversible CIS-8004 badge revocation.',
    };
  }

  return {
    action: 'COMPLETE_REVOKED_PERMANENT',
    reason: 'Both CIS-8 key binding and CIS-8004 badge are finalized Revoked on-chain; keep kill-list permanently locked.',
  };
}

export interface TransferOperationSnapshot {
  canonicalBadgeId: string;
  fromOwner: string;
  toOwner: string;
  freezeMode: FreezeMode;
  inFlightInvoiceCount: number;
  transferTx: TxReceipt | null;
  setWalletTx: TxReceipt | null;
}

/**
 * Pure crash-resumable state machine for CIS-8004 badge ownership handover.
 * Completely separate from permanent offboarding: keeps the badge Active, transfers owner A -> B
 * (clearing agentWallet on-chain), then requires owner B to set their new agentWallet before
 * post-transfer invoices can settle.
 */
export function planTransferNextStep(
  op: TransferOperationSnapshot,
  onChainBadge: OnChainAgentRecord | null,
): TransferNextAction {
  if (!onChainBadge || onChainBadge.status !== 'Active') {
    throw new Error(`Cannot transfer badge ${op.canonicalBadgeId}: badge is missing or not Active.`);
  }

  if (op.freezeMode === 'REVOKED_PERMANENT' || op.freezeMode === 'FROZEN_OFFBOARDING') {
    throw new Error(`Cannot transfer badge ${op.canonicalBadgeId}: badge is in ${op.freezeMode} state.`);
  }

  if (op.freezeMode !== 'FROZEN_TRANSFERRING') {
    return {
      action: 'FREEZE_TRANSFER_HOLD',
      reason: 'Persist FROZEN_TRANSFERRING hold before broadcasting transfer to prevent mid-handover settlement races.',
    };
  }

  if (op.inFlightInvoiceCount > 0) {
    return {
      action: 'WAIT_INFLIGHT',
      reason: `${op.inFlightInvoiceCount} in-flight sponsored payment(s) must finish reconciliation before ownership transfer.`,
    };
  }

  if (onChainBadge.ownerAccount !== op.toOwner) {
    if (op.transferTx && (op.transferTx.chainStatus === 'submitted' || op.transferTx.chainStatus === 'timeout_unknown')) {
      return {
        action: 'WAIT_TRANSFER_FINALITY',
        txHash: op.transferTx.txHash,
        reason: 'CIS-8004 transfer transaction already broadcast; wait for finality before retrying.',
      };
    }
    return {
      action: 'SUBMIT_CIS8004_TRANSFER',
      reason: `Transfer Active badge from ${op.fromOwner} to ${op.toOwner} (clears agentWallet on-chain).`,
    };
  }

  if (onChainBadge.agentWallet !== op.toOwner) {
    if (op.setWalletTx && (op.setWalletTx.chainStatus === 'submitted' || op.setWalletTx.chainStatus === 'timeout_unknown')) {
      return {
        action: 'WAIT_SET_WALLET_FINALITY',
        txHash: op.setWalletTx.txHash,
        reason: 'Owner B setAgentWallet transaction already broadcast; wait for finality.',
      };
    }
    return {
      action: 'SUBMIT_SET_WALLET_B',
      reason: `Badge owner is now ${op.toOwner} and agentWallet is ${onChainBadge.agentWallet ?? 'null'}; submit Owner B setAgentWallet.`,
    };
  }

  const epochBlock =
    op.transferTx?.blockHeight ??
    (onChainBadge.custodyEpoch.state === 'transferred' ? onChainBadge.custodyEpoch.lastTransferBlockHeight : null);

  return {
    action: 'COMPLETE_TRANSFER_READY',
    custodyEpochTransferBlock: epochBlock,
    reason: `Ownership transfer finalized and Owner B (${op.toOwner}) agentWallet verified on-chain.`,
  };
}
