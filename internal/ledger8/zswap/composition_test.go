// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package zswap

import (
	"errors"
	"testing"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
	ledgercrypto "github.com/blinklabs-io/gompact/internal/ledger8/crypto"
)

func TestTransientProjectionsRustRoot(t *testing.T) {
	address := coin.ContractAddress{0: 0xa1}
	ciphertext := CoinCiphertext{}
	transient := Transient{
		Nullifier:             testNullifier(64),
		CoinCommitment:        testCommitment(0),
		InputValueCommitment:  ledgercrypto.PedersenBlinding(ledgercrypto.JubjubScalarFromUint64(3)),
		OutputValueCommitment: ledgercrypto.PedersenBlinding(ledgercrypto.JubjubScalarFromUint64(5)),
		ContractAddress:       &address,
		Ciphertext:            &ciphertext,
		InputProof:            []byte{1, 2},
		OutputProof:           []byte{3, 4},
	}
	input := transient.AsInput()
	output := transient.AsOutput()
	if input.Nullifier != transient.Nullifier ||
		!input.ValueCommitment.Point().Equal(
			transient.InputValueCommitment.Point(),
		) || output.CoinCommitment != transient.CoinCommitment ||
		!output.ValueCommitment.Point().Equal(
			transient.OutputValueCommitment.Point(),
		) {
		t.Fatal("transient projection lost shared fields")
	}
	if got := fieldHex(input.MerkleTreeRoot.Field()); got !=
		"8b9e781d6c681d3b317b1533b569ef1bdaa3f019bad5f759a3d36eca3b13d243" {
		t.Fatalf("transient input root = %s", got)
	}
	if input.ContractAddress == transient.ContractAddress ||
		output.ContractAddress == transient.ContractAddress ||
		output.Ciphertext == transient.Ciphertext {
		t.Fatal("transient projection retained mutable pointers")
	}
	transient.InputProof[0] = 9
	transient.OutputProof[0] = 9
	if input.Proof[0] != 1 || output.Proof[0] != 3 {
		t.Fatal("transient projection retained mutable proof slices")
	}
}

func TestOfferMergeNormalizesAndCopies(t *testing.T) {
	tokenA := coin.ShieldedTokenType{0: 1}
	tokenB := coin.ShieldedTokenType{0: 2}
	left := Offer{
		Inputs: []Input{
			{Nullifier: testNullifier(2), Proof: []byte{2}},
			{Nullifier: testNullifier(2), Proof: []byte{2}},
		},
		Outputs:    []Output{{CoinCommitment: testCommitment(4)}},
		Transients: []Transient{{Nullifier: testNullifier(6)}},
		Deltas: []Delta{
			{TokenType: tokenB, Value: SignedAmountFromInt64(5)},
			{TokenType: tokenA, Value: SignedAmountFromInt64(3)},
		},
	}
	right := Offer{
		Inputs:     []Input{{Nullifier: testNullifier(1), Proof: []byte{1}}},
		Outputs:    []Output{{CoinCommitment: testCommitment(3)}},
		Transients: []Transient{{Nullifier: testNullifier(5)}},
		Deltas: []Delta{
			{TokenType: tokenA, Value: SignedAmountFromInt64(-1)},
			{TokenType: tokenB, Value: SignedAmountFromInt64(-5)},
		},
	}
	merged, err := left.Merge(right)
	if err != nil {
		t.Fatalf("Merge(): %v", err)
	}
	if !merged.IsNormalized() {
		t.Fatal("merged offer is not normalized")
	}
	if len(merged.Inputs) != 2 || len(merged.Outputs) != 2 ||
		len(merged.Transients) != 2 || len(merged.Deltas) != 1 {
		t.Fatalf("merged offer sizes = %d, %d, %d, %d",
			len(merged.Inputs),
			len(merged.Outputs),
			len(merged.Transients),
			len(merged.Deltas),
		)
	}
	if merged.Inputs[0].Nullifier != right.Inputs[0].Nullifier ||
		merged.Deltas[0].TokenType != tokenA ||
		merged.Deltas[0].Value != SignedAmountFromInt64(2) {
		t.Fatalf("merged offer = %#v", merged)
	}
	left.Inputs[0].Proof[0] = 9
	if merged.Inputs[1].Proof[0] != 2 {
		t.Fatal("Merge() retained mutable proof slices")
	}
}

func TestOfferMergeRejectsOnlyExactOverlap(t *testing.T) {
	input := Input{Nullifier: testNullifier(1), Proof: []byte{1}}
	if _, err := (Offer{Inputs: []Input{input}}).Merge(
		Offer{Inputs: []Input{input}},
	); !errors.Is(err, ErrNonDisjointOffer) {
		t.Fatalf("exact-overlap Merge() error = %v", err)
	}

	differentProof := input
	differentProof.Proof = []byte{2}
	merged, err := (Offer{Inputs: []Input{input}}).Merge(
		Offer{Inputs: []Input{differentProof}},
	)
	if err != nil || len(merged.Inputs) != 2 {
		t.Fatalf("structurally distinct Merge() = %#v, %v", merged, err)
	}
}

func TestOfferEraseProofs(t *testing.T) {
	address := coin.ContractAddress{0: 1}
	offer := Offer{
		Inputs:  []Input{{ContractAddress: &address, Proof: []byte{1}}},
		Outputs: []Output{{ContractAddress: &address, Proof: []byte{2}}},
		Transients: []Transient{{
			ContractAddress: &address,
			InputProof:      []byte{3},
			OutputProof:     []byte{4},
		}},
	}
	erased := offer.EraseProofs()
	if erased.Inputs[0].Proof != nil || erased.Outputs[0].Proof != nil ||
		erased.Transients[0].InputProof != nil ||
		erased.Transients[0].OutputProof != nil {
		t.Fatal("EraseProofs() retained a proof")
	}
	if erased.Inputs[0].ContractAddress == offer.Inputs[0].ContractAddress ||
		erased.Outputs[0].ContractAddress == offer.Outputs[0].ContractAddress ||
		erased.Transients[0].ContractAddress ==
			offer.Transients[0].ContractAddress {
		t.Fatal("EraseProofs() retained mutable pointers")
	}
}
