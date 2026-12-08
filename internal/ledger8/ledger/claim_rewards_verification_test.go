// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"errors"
	"testing"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
)

func TestVerifyClaimRewardsTransaction(t *testing.T) {
	key, owner := testUnshieldedKey(t, 5)
	transaction := ClaimRewardsTransaction{
		NetworkID: "undeployed",
		Value:     coin.Amount{Low: 17, High: 2},
		Owner:     owner,
		Nonce:     filledNonce(0x44),
		Kind:      RewardClaim,
	}
	transaction.Signature = testUnshieldedSignature(
		t,
		key,
		transaction.SigningMessage(),
		0x55,
	)
	verified, err := VerifyClaimRewardsTransaction(transaction, "undeployed")
	if err != nil {
		t.Fatalf("VerifyClaimRewardsTransaction(): %v", err)
	}

	transaction.NetworkID = "changed"
	transaction.Value.Low++
	if verified.transaction.NetworkID != "undeployed" ||
		verified.transaction.Value != (coin.Amount{Low: 17, High: 2}) {
		t.Fatalf("verified transaction changed: %+v", verified.transaction)
	}
}

func TestVerifyClaimRewardsTransactionRejectsInvalid(t *testing.T) {
	key, owner := testUnshieldedKey(t, 6)
	transaction := ClaimRewardsTransaction{
		NetworkID: "undeployed",
		Value:     coin.Amount{Low: 9},
		Owner:     owner,
		Nonce:     filledNonce(0x66),
		Kind:      CardanoBridgeClaim,
	}
	transaction.Signature = testUnshieldedSignature(
		t,
		key,
		transaction.SigningMessage(),
		0x77,
	)

	if _, err := VerifyClaimRewardsTransaction(
		transaction,
		"other",
	); !errors.Is(err, ErrClaimRewardsNetworkMismatch) {
		t.Fatalf("network mismatch error = %v", err)
	}

	invalidKind := transaction
	invalidKind.Kind = ClaimKind(2)
	if _, err := VerifyClaimRewardsTransaction(
		invalidKind,
		"undeployed",
	); !errors.Is(err, ErrInvalidClaimRewardsTransaction) {
		t.Fatalf("invalid kind error = %v", err)
	}

	transaction.Value.Low++
	if _, err := VerifyClaimRewardsTransaction(
		transaction,
		"undeployed",
	); !errors.Is(err, ErrClaimRewardsSignatureVerification) {
		t.Fatalf("changed value error = %v", err)
	}
}
