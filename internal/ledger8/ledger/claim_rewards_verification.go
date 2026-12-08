// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"errors"
	"fmt"
)

var (
	ErrClaimRewardsNetworkMismatch = errors.New(
		"ledger-8 claim rewards network identifier does not match",
	)
	ErrClaimRewardsSignatureVerification = errors.New(
		"ledger-8 claim rewards signature verification failed",
	)
)

// VerifiedClaimRewardsTransaction is an immutable snapshot of a claim whose
// network identifier and owner signature have been verified.
type VerifiedClaimRewardsTransaction struct {
	transaction ClaimRewardsTransaction
	verified    bool
}

// VerifyClaimRewardsTransaction verifies the ledger-8 stateless claim rules.
func VerifyClaimRewardsTransaction(
	transaction ClaimRewardsTransaction,
	networkID string,
) (VerifiedClaimRewardsTransaction, error) {
	if transaction.NetworkID != networkID {
		return VerifiedClaimRewardsTransaction{}, fmt.Errorf(
			"%w: got %q, want %q",
			ErrClaimRewardsNetworkMismatch,
			transaction.NetworkID,
			networkID,
		)
	}
	if _, err := encodeClaimRewardsPayload(transaction); err != nil {
		return VerifiedClaimRewardsTransaction{}, err
	}
	if !transaction.Owner.Verify(
		transaction.SigningMessage(),
		transaction.Signature,
	) {
		return VerifiedClaimRewardsTransaction{},
			ErrClaimRewardsSignatureVerification
	}
	return VerifiedClaimRewardsTransaction{
		transaction: transaction,
		verified:    true,
	}, nil
}
