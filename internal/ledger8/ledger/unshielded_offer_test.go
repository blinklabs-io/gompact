// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"errors"
	"testing"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
	ledgercrypto "github.com/blinklabs-io/gompact/internal/ledger8/crypto"
)

func TestVerifyUnshieldedOffer(t *testing.T) {
	message := []byte("ledger-8 parent intent and segment")
	key0, verifyingKey0 := testUnshieldedKey(t, 3)
	key1, verifyingKey1 := testUnshieldedKey(t, 4)
	input0 := UTXOSpend{
		Value:      coin.Amount{Low: 1},
		Owner:      verifyingKey0,
		Type:       filledUnshieldedTokenType(1),
		IntentHash: filledIntentHash(2),
		OutputNo:   3,
	}
	input1 := UTXOSpend{
		Value:      coin.Amount{Low: 2},
		Owner:      verifyingKey1,
		Type:       filledUnshieldedTokenType(4),
		IntentHash: filledIntentHash(5),
		OutputNo:   6,
	}
	output0 := UTXOOutput{
		Value: coin.Amount{Low: 7},
		Owner: filledUserAddress(8),
		Type:  filledUnshieldedTokenType(9),
	}
	output1 := UTXOOutput{
		Value: coin.Amount{Low: 8},
		Owner: filledUserAddress(10),
		Type:  filledUnshieldedTokenType(11),
	}
	offer := UnshieldedOffer{
		Inputs:  []UTXOSpend{input0, input1},
		Outputs: []UTXOOutput{output0, output1},
		Signatures: []ledgercrypto.Signature{
			testUnshieldedSignature(t, key0, message, 0x11),
			testUnshieldedSignature(t, key1, message, 0x22),
		},
	}
	verified, err := VerifyUnshieldedOffer(offer, message)
	if err != nil {
		t.Fatalf("VerifyUnshieldedOffer(): %v", err)
	}

	offer.Inputs[0].OutputNo++
	offer.Outputs[0].Value.Low++
	offer.Signatures = nil
	if verified.offer.Inputs[0] != input0 ||
		verified.offer.Outputs[0] != output0 ||
		len(verified.offer.Signatures) != 2 {
		t.Fatal("verified offer changed with caller-owned slices")
	}
}

func TestVerifyUnshieldedOfferRejectsMalformedOffers(t *testing.T) {
	message := []byte("ledger-8 intent")
	key0, verifyingKey0 := testUnshieldedKey(t, 3)
	key1, verifyingKey1 := testUnshieldedKey(t, 4)
	input0 := UTXOSpend{Value: coin.Amount{Low: 1}, Owner: verifyingKey0}
	input1 := UTXOSpend{Value: coin.Amount{Low: 2}, Owner: verifyingKey1}
	output0 := UTXOOutput{Value: coin.Amount{Low: 1}}
	output1 := UTXOOutput{Value: coin.Amount{Low: 2}}
	signature0 := testUnshieldedSignature(t, key0, message, 0x33)
	signature1 := testUnshieldedSignature(t, key1, message, 0x44)

	testCases := []struct {
		name  string
		offer UnshieldedOffer
		want  error
	}{
		{
			name: "unsorted inputs",
			offer: UnshieldedOffer{
				Inputs:     []UTXOSpend{input1, input0},
				Signatures: []ledgercrypto.Signature{signature1, signature0},
			},
			want: ErrUnshieldedOfferNotNormalized,
		},
		{
			name: "unsorted outputs",
			offer: UnshieldedOffer{
				Outputs: []UTXOOutput{output1, output0},
			},
			want: ErrUnshieldedOfferNotNormalized,
		},
		{
			name: "duplicate input",
			offer: UnshieldedOffer{
				Inputs:     []UTXOSpend{input0, input0},
				Signatures: []ledgercrypto.Signature{signature0, signature0},
			},
			want: ErrDuplicateUnshieldedInput,
		},
		{
			name: "missing signature",
			offer: UnshieldedOffer{
				Inputs: []UTXOSpend{input0},
			},
			want: ErrUnshieldedSignatureCount,
		},
		{
			name: "extra signature",
			offer: UnshieldedOffer{
				Signatures: []ledgercrypto.Signature{signature0},
			},
			want: ErrUnshieldedSignatureCount,
		},
		{
			name: "wrong signer",
			offer: UnshieldedOffer{
				Inputs:     []UTXOSpend{input0},
				Signatures: []ledgercrypto.Signature{signature1},
			},
			want: ErrUnshieldedSignatureVerification,
		},
		{
			name: "wrong message",
			offer: UnshieldedOffer{
				Inputs: []UTXOSpend{input0},
				Signatures: []ledgercrypto.Signature{
					testUnshieldedSignature(t, key0, []byte("other"), 0x55),
				},
			},
			want: ErrUnshieldedSignatureVerification,
		},
	}
	for _, test := range testCases {
		t.Run(test.name, func(t *testing.T) {
			if _, err := VerifyUnshieldedOffer(test.offer, message); !errors.Is(
				err,
				test.want,
			) {
				t.Fatalf(
					"VerifyUnshieldedOffer() error = %v, want %v",
					err,
					test.want,
				)
			}
		})
	}
}

func TestVerifyUnshieldedOfferOrdering(t *testing.T) {
	key, verifyingKey := testUnshieldedKey(t, 3)
	message := []byte("ordering")
	lowMaximum := UTXOSpend{
		Value: coin.Amount{Low: ^uint64(0)},
		Owner: verifyingKey,
	}
	highOne := UTXOSpend{
		Value: coin.Amount{High: 1},
		Owner: verifyingKey,
	}
	offer := UnshieldedOffer{
		Inputs: []UTXOSpend{lowMaximum, highOne},
		Signatures: []ledgercrypto.Signature{
			testUnshieldedSignature(t, key, message, 0x66),
			testUnshieldedSignature(t, key, message, 0x77),
		},
		Outputs: []UTXOOutput{{}, {}},
	}
	if _, err := VerifyUnshieldedOffer(offer, message); err != nil {
		t.Fatalf("VerifyUnshieldedOffer(): %v", err)
	}

	offer.Inputs[0], offer.Inputs[1] = offer.Inputs[1], offer.Inputs[0]
	if _, err := VerifyUnshieldedOffer(offer, message); !errors.Is(
		err,
		ErrUnshieldedOfferNotNormalized,
	) {
		t.Fatalf("reversed uint128 ordering error = %v", err)
	}
}

func TestVerifyUnshieldedOfferAcceptsEmptyAndDuplicateOutputs(t *testing.T) {
	if _, err := VerifyUnshieldedOffer(UnshieldedOffer{}, nil); err != nil {
		t.Fatalf("empty offer: %v", err)
	}
	output := UTXOOutput{Value: coin.Amount{Low: 1}}
	if _, err := VerifyUnshieldedOffer(UnshieldedOffer{
		Outputs: []UTXOOutput{output, output},
	}, nil); err != nil {
		t.Fatalf("duplicate outputs: %v", err)
	}
}

func testUnshieldedKey(
	t *testing.T,
	lastByte byte,
) (ledgercrypto.SigningKey, ledgercrypto.VerifyingKey) {
	t.Helper()
	encoded := make([]byte, ledgercrypto.SchnorrKeySize)
	encoded[len(encoded)-1] = lastByte
	key, err := ledgercrypto.ParseSigningKey(encoded)
	if err != nil {
		t.Fatalf("ParseSigningKey(): %v", err)
	}
	verifyingKey, err := key.VerifyingKey()
	if err != nil {
		t.Fatalf("VerifyingKey(): %v", err)
	}
	return key, verifyingKey
}

func testUnshieldedSignature(
	t *testing.T,
	key ledgercrypto.SigningKey,
	message []byte,
	auxiliary byte,
) ledgercrypto.Signature {
	t.Helper()
	signature, err := key.Sign(
		bytes.NewReader(
			bytes.Repeat([]byte{auxiliary}, ledgercrypto.SchnorrKeySize),
		),
		message,
	)
	if err != nil {
		t.Fatalf("Sign(): %v", err)
	}
	return signature
}
