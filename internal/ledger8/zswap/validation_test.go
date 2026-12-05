// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package zswap

import (
	"encoding/hex"
	"errors"
	"testing"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
	ledgercrypto "github.com/blinklabs-io/gompact/internal/ledger8/crypto"
)

func TestOfferBindingRustVector(t *testing.T) {
	var tokenA, tokenB coin.ShieldedTokenType
	for index := range tokenA {
		tokenA[index] = byte(index)
		tokenB[index] = byte(index + 32)
	}
	const segment = 7
	commit := func(
		tokenType coin.ShieldedTokenType,
		value uint64,
		randomness uint64,
	) ledgercrypto.Pedersen {
		return ledgercrypto.CommitPedersen(
			deltaTypeFields(tokenType, segment),
			ledgercrypto.JubjubScalarFromUint64(value),
			ledgercrypto.JubjubScalarFromUint64(randomness),
		)
	}
	offer := Offer{
		Inputs: []Input{{
			ValueCommitment: commit(tokenA, 3, 7),
		}},
		Outputs: []Output{{
			ValueCommitment: commit(tokenA, 5, 11),
		}},
		Transients: []Transient{{
			InputValueCommitment:  commit(tokenB, 9, 13),
			OutputValueCommitment: commit(tokenB, 4, 17),
		}},
		Deltas: []Delta{
			{TokenType: tokenA, Value: SignedAmountFromInt64(-2)},
			{TokenType: tokenB, Value: SignedAmountFromInt64(5)},
		},
	}
	binding, err := offer.Validate(segment)
	if err != nil {
		t.Fatalf("Validate(): %v", err)
	}
	encoded := binding.Bytes()
	if got := hex.EncodeToString(encoded[:]); got !=
		"11bbe753a524e8b88ccdc3fca6553b5603e2d343b31deeb5668e3a3f3959ae0a" {
		t.Fatalf("binding = %s", got)
	}
}

func TestOfferNormalize(t *testing.T) {
	tokenA := coin.ShieldedTokenType{0: 1}
	tokenB := coin.ShieldedTokenType{0: 2}
	offer := Offer{
		Inputs: []Input{
			{Nullifier: testNullifier(2)},
			{Nullifier: testNullifier(1)},
		},
		Outputs: []Output{
			{CoinCommitment: testCommitment(2)},
			{CoinCommitment: testCommitment(1)},
		},
		Transients: []Transient{
			{
				Nullifier:      testNullifier(4),
				CoinCommitment: testCommitment(4),
			},
			{
				Nullifier:      testNullifier(3),
				CoinCommitment: testCommitment(3),
			},
		},
		Deltas: []Delta{
			{TokenType: tokenB, Value: SignedAmountFromInt64(3)},
			{TokenType: tokenA, Value: SignedAmountFromInt64(4)},
			{TokenType: tokenB, Value: SignedAmountFromInt64(-1)},
		},
	}
	if offer.IsNormalized() {
		t.Fatal("unsorted offer reported normalized")
	}
	offer.Normalize()
	if !offer.IsNormalized() {
		t.Fatal("Normalize() did not produce normal form")
	}
	if offer.Inputs[0].Nullifier != testNullifier(1) ||
		offer.Outputs[0].CoinCommitment != testCommitment(1) ||
		offer.Transients[0].Nullifier != testNullifier(3) {
		t.Fatal("Normalize() did not sort offer sets")
	}
	if len(offer.Deltas) != 2 || offer.Deltas[0].TokenType != tokenA ||
		offer.Deltas[1].TokenType != tokenB ||
		offer.Deltas[1].Value != SignedAmountFromInt64(2) {
		t.Fatalf("normalized deltas = %#v", offer.Deltas)
	}
}

func TestOfferValidateRejectsMalformed(t *testing.T) {
	address := coin.ContractAddress{0: 1}
	ciphertext := CoinCiphertext{}
	testCases := []struct {
		name  string
		offer Offer
		want  error
	}{
		{
			name: "unsorted inputs",
			offer: Offer{Inputs: []Input{
				{Nullifier: testNullifier(2)},
				{Nullifier: testNullifier(1)},
			}},
			want: ErrOfferNotNormalized,
		},
		{
			name: "duplicate delta type",
			offer: Offer{Deltas: []Delta{
				{
					TokenType: coin.ShieldedTokenType{0: 1},
					Value:     SignedAmountFromInt64(1),
				},
				{
					TokenType: coin.ShieldedTokenType{0: 1},
					Value:     SignedAmountFromInt64(2),
				},
			}},
			want: ErrOfferNotNormalized,
		},
		{
			name: "zero delta",
			offer: Offer{Deltas: []Delta{{
				TokenType: coin.ShieldedTokenType{0: 1},
			}}},
			want: ErrOfferNotNormalized,
		},
		{
			name: "contract output ciphertext",
			offer: Offer{Outputs: []Output{{
				ContractAddress: &address,
				Ciphertext:      &ciphertext,
			}}},
			want: ErrContractCiphertext,
		},
		{
			name: "contract transient ciphertext",
			offer: Offer{Transients: []Transient{{
				ContractAddress: &address,
				Ciphertext:      &ciphertext,
			}}},
			want: ErrContractCiphertext,
		},
	}
	for _, test := range testCases {
		t.Run(test.name, func(t *testing.T) {
			if _, err := test.offer.Validate(0); !errors.Is(err, test.want) {
				t.Fatalf("Validate() error = %v, want %v", err, test.want)
			}
		})
	}
}

func TestStateRejectsMalformedOfferBeforeMutation(t *testing.T) {
	state := NewState()
	beforeRoot := state.TreeRoot()
	offer := Offer{Outputs: []Output{
		{CoinCommitment: testCommitment(2)},
		{CoinCommitment: testCommitment(1)},
	}}
	if _, err := state.ApplyOffer(VerifiedOffer{
		offer:   cloneOffer(offer),
		segment: 0,
	}); !errors.Is(
		err,
		ErrOfferNotNormalized,
	) {
		t.Fatalf("ApplyOffer() error = %v", err)
	}
	if state.FirstFree() != 0 || !state.TreeRoot().Equal(beforeRoot) {
		t.Fatal("malformed offer mutated state")
	}
}
