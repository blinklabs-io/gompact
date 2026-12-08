// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"errors"
	"testing"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
)

func TestClaimRewardsTransactionIdentityRustVectors(t *testing.T) {
	transaction, err := DecodeTaggedClaimRewardsLedgerTransaction(
		claimRewardsLedgerTransactionRustBytes(t),
	)
	if err != nil {
		t.Fatalf("decode transaction: %v", err)
	}
	wantHash, err := ParseTransactionHash(mustDecodeLedgerHex(
		t,
		"4195a8844734950aea9b5b39320116b922da709f3924d7230c5f079cba183f9b",
	))
	if err != nil {
		t.Fatalf("parse expected hash: %v", err)
	}
	hash, err := transaction.TransactionHash()
	if err != nil {
		t.Fatalf("transaction hash: %v", err)
	}
	if hash != wantHash {
		t.Fatalf("transaction hash = %x, want %x", hash, wantHash)
	}

	identifiers := transaction.Identifiers()
	if len(identifiers) != 1 {
		t.Fatalf("identifier count = %d, want 1", len(identifiers))
	}
	wantIdentifier := append(
		[]byte{byte(UniqueTransactionIdentifier)},
		mustDecodeLedgerHex(
			t,
			"921a85ce36d3c4b8474cea5080dea8678b79e4b8b84983bc8cbc948a935a9810",
		)...,
	)
	encoded, err := identifiers[0].MarshalBinary()
	if err != nil {
		t.Fatalf("encode identifier: %v", err)
	}
	if string(encoded) != string(wantIdentifier) {
		t.Fatalf("identifier = %x, want %x", encoded, wantIdentifier)
	}
	decoded, err := ParseTransactionIdentifier(encoded)
	if err != nil {
		t.Fatalf("parse identifier: %v", err)
	}
	if decoded != identifiers[0] ||
		decoded.Kind() != UniqueTransactionIdentifier {
		t.Fatalf("decoded identifier = %#v", decoded)
	}
}

func TestVerifiedClaimRewardsRetainsIdentity(t *testing.T) {
	verified := testVerifiedClaimRewards(t, RewardClaim, 17, 41)
	transaction := verified.transaction
	wantHash, err := transaction.TransactionHash()
	if err != nil {
		t.Fatalf("transaction hash: %v", err)
	}
	wantIdentifiers := transaction.Identifiers()
	transaction.Value.Low++

	hash, ok := verified.TransactionHash()
	if !ok || hash != wantHash {
		t.Fatalf("verified hash = %x, %v, want %x", hash, ok, wantHash)
	}
	identifiers := verified.Identifiers()
	if len(identifiers) != 1 || identifiers[0] != wantIdentifiers[0] {
		t.Fatalf("verified identifiers = %#v", identifiers)
	}
	if hash, ok = (VerifiedClaimRewardsTransaction{}).TransactionHash(); ok || hash != (TransactionHash{}) {
		t.Fatalf("zero verified hash = %x, %v", hash, ok)
	}
	if identifiers = (VerifiedClaimRewardsTransaction{}).Identifiers(); identifiers != nil {
		t.Fatalf("zero verified identifiers = %#v", identifiers)
	}
}

func TestSystemTransactionHashRustVector(t *testing.T) {
	transaction := DistributeNightSystemTransaction{
		Kind: RewardClaim,
		Outputs: []OutputInstructionUnshielded{{
			Amount: coin.AmountFromUint64(65),
		}},
	}
	want, err := ParseTransactionHash(mustDecodeLedgerHex(
		t,
		"fd3a5ef4ffd189174fc00b011b2827df70eb2151541ebef609d01100527cb332",
	))
	if err != nil {
		t.Fatalf("parse expected hash: %v", err)
	}
	hash, err := SystemTransactionHash(transaction)
	if err != nil {
		t.Fatalf("hash system transaction: %v", err)
	}
	if hash != want {
		t.Fatalf("system transaction hash = %x, want %x", hash, want)
	}
	pointerHash, err := SystemTransactionHash(&transaction)
	if err != nil || pointerHash != want {
		t.Fatalf("pointer system transaction hash = %x, %v", pointerHash, err)
	}

	var invalid *DistributeNightSystemTransaction
	if _, err := SystemTransactionHash(invalid); !errors.Is(
		err,
		ErrInvalidSystemTransaction,
	) {
		t.Fatalf("nil system transaction error = %v", err)
	}
}

func TestTransactionIdentityRejectsMalformed(t *testing.T) {
	if _, err := ParseTransactionHash(make([]byte, TransactionHashSize-1)); !errors.Is(err, ErrInvalidTransactionHash) {
		t.Fatalf("transaction hash error = %v", err)
	}
	if _, err := ParseTransactionIdentifier(
		make([]byte, TransactionIdentifierSize-1),
	); !errors.Is(err, ErrInvalidTransactionIdentifier) {
		t.Fatalf("short identifier error = %v", err)
	}
	invalid := make([]byte, TransactionIdentifierSize)
	invalid[0] = 2
	if _, err := ParseTransactionIdentifier(invalid); !errors.Is(
		err,
		ErrInvalidTransactionIdentifier,
	) {
		t.Fatalf("identifier variant error = %v", err)
	}
	if _, err := (TransactionIdentifier{kind: 2}).MarshalBinary(); !errors.Is(
		err,
		ErrInvalidTransactionIdentifier,
	) {
		t.Fatalf("marshal identifier error = %v", err)
	}
}
