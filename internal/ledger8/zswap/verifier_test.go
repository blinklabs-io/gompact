// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package zswap

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
)

func TestNewVerifierRustKeys(t *testing.T) {
	testCases := []struct {
		name    string
		encoded string
		digest  string
	}{
		{
			name:    "sign",
			encoded: signVerifierKeyBase64,
			digest:  "e39a727caa0de167e6dd6122a9e3b758fecf48f9093ab77c0309648de8ce07e1",
		},
		{
			name:    "spend",
			encoded: spendVerifierKeyBase64,
			digest:  "544554effd7ae9fb9063be52a9ec2a986756301071fcd97bb4598fb45a335658",
		},
		{
			name:    "output",
			encoded: outputVerifierKeyBase64,
			digest:  "72e8074856f2f5c504ade25a86a2b8902c64aeb9497c4c8e6b26dea842a0ab08",
		},
	}
	for _, test := range testCases {
		t.Run(test.name, func(t *testing.T) {
			encoded, err := base64.StdEncoding.DecodeString(test.encoded)
			if err != nil {
				t.Fatalf("decode verifier key: %v", err)
			}
			digest := sha256.Sum256(encoded)
			if got := hex.EncodeToString(digest[:]); got != test.digest {
				t.Fatalf("verifier-key digest = %s, want %s", got, test.digest)
			}
		})
	}

	verifier, err := NewVerifier()
	if err != nil {
		t.Fatalf("NewVerifier(): %v", err)
	}
	verified, err := verifier.VerifyOffer(Offer{}, 0)
	if err != nil {
		t.Fatalf("VerifyOffer(empty): %v", err)
	}
	if !verified.Binding().Point().IsIdentity() {
		t.Fatal("empty offer has a non-identity binding")
	}
}

func TestVerifierRejectsMalformedProofs(t *testing.T) {
	verifier, err := NewVerifier()
	if err != nil {
		t.Fatalf("NewVerifier(): %v", err)
	}
	claim := AuthorizedClaim{Proof: []byte{1}}
	if err := verifier.VerifyAuthorizedClaim(claim); !errors.Is(
		err,
		ErrInvalidProof,
	) {
		t.Fatalf("VerifyAuthorizedClaim() error = %v", err)
	}
	input := Input{Proof: []byte{1}}
	if err := verifier.VerifyInput(input, 0); !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("VerifyInput() error = %v", err)
	}
	output := Output{Proof: []byte{1}}
	if err := verifier.VerifyOutput(output, 0); !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("VerifyOutput() error = %v", err)
	}
	if _, err := verifier.VerifyOffer(
		Offer{Inputs: []Input{input}},
		0,
	); !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("VerifyOffer(input) error = %v", err)
	}
	if _, err := verifier.VerifyOffer(
		Offer{Outputs: []Output{output}},
		0,
	); !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("VerifyOffer(output) error = %v", err)
	}
	if _, err := verifier.VerifyOffer(Offer{Transients: []Transient{{
		InputProof:  []byte{1},
		OutputProof: []byte{1},
	}}}, 0); !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("VerifyOffer(transient) error = %v", err)
	}
}

func TestVerifierRejectsContractCiphertextBeforeProof(t *testing.T) {
	verifier, err := NewVerifier()
	if err != nil {
		t.Fatalf("NewVerifier(): %v", err)
	}
	address := coin.ContractAddress{0: 1}
	output := Output{
		ContractAddress: &address,
		Ciphertext:      &CoinCiphertext{},
		Proof:           []byte{1},
	}
	if err := verifier.VerifyOutput(output, 0); !errors.Is(
		err,
		ErrContractCiphertext,
	) {
		t.Fatalf("VerifyOutput() error = %v", err)
	}
	if _, err := verifier.VerifyOffer(
		Offer{Outputs: []Output{output}},
		0,
	); !errors.Is(err, ErrContractCiphertext) {
		t.Fatalf("VerifyOffer() error = %v", err)
	}
}

func TestVerifiedOfferSnapshotsMutableInput(t *testing.T) {
	verifier, err := NewVerifier()
	if err != nil {
		t.Fatalf("NewVerifier(): %v", err)
	}
	offer := Offer{Deltas: []Delta{{
		TokenType: coin.ShieldedTokenType{0: 1},
		Value:     SignedAmountFromInt64(1),
	}}}
	verified, err := verifier.VerifyOffer(offer, 7)
	if err != nil {
		t.Fatalf("VerifyOffer(): %v", err)
	}
	want := verified.Binding()
	offer.Deltas[0].Value = SignedAmountFromInt64(2)

	state := NewState()
	applied, err := state.ApplyOffer(verified)
	if err != nil {
		t.Fatalf("ApplyOffer(): %v", err)
	}
	if !applied.Binding.Point().Equal(want.Point()) {
		t.Fatal("verified offer changed after its source was mutated")
	}
}
