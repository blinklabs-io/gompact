// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"errors"
	"testing"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
	ledgercrypto "github.com/blinklabs-io/gompact/internal/ledger8/crypto"
)

func TestUTXOStateAppliesVerifiedOffer(t *testing.T) {
	message := []byte("ledger-8 state transition")
	key0, verifyingKey0 := testUnshieldedKey(t, 3)
	key1, verifyingKey1 := testUnshieldedKey(t, 4)
	input0 := UTXOSpend{
		Value:      coin.Amount{Low: 1},
		Owner:      verifyingKey0,
		Type:       coin.NightTokenType(),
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
		Type:  coin.NightTokenType(),
	}
	output1 := UTXOOutput{
		Value: coin.Amount{Low: 8},
		Owner: filledUserAddress(10),
		Type:  filledUnshieldedTokenType(11),
	}
	verified, err := VerifyUnshieldedOffer(UnshieldedOffer{
		Inputs:  []UTXOSpend{input0, input1},
		Outputs: []UTXOOutput{output0, output1},
		Signatures: []ledgercrypto.Signature{
			testUnshieldedSignature(t, key0, message, 0x11),
			testUnshieldedSignature(t, key1, message, 0x22),
		},
	}, message)
	if err != nil {
		t.Fatalf("VerifyUnshieldedOffer(): %v", err)
	}

	state := NewUTXOState()
	oldMetadata := UTXOMetadata{CreationTime: 99}
	if err := state.Insert(input0.UTXO(), oldMetadata); err != nil {
		t.Fatalf("Insert(input 0): %v", err)
	}
	if err := state.Insert(input1.UTXO(), oldMetadata); err != nil {
		t.Fatalf("Insert(input 1): %v", err)
	}
	if err := state.ApplyOffer(verified, 1234); err != nil {
		t.Fatalf("ApplyOffer(): %v", err)
	}
	if state.Len() != 2 {
		t.Fatalf("Len() = %d, want 2", state.Len())
	}
	nightBalance, err := state.NightBalance()
	if err != nil {
		t.Fatalf("NightBalance(): %v", err)
	}
	if nightBalance != (coin.Amount{Low: 7}) {
		t.Fatalf("NightBalance() = %#v, want 7", nightBalance)
	}
	if _, ok := state.Lookup(input0.UTXO()); ok {
		t.Fatal("input 0 remains unspent")
	}
	if _, ok := state.Lookup(input1.UTXO()); ok {
		t.Fatal("input 1 remains unspent")
	}

	intentHash := IntentHash(ledgercrypto.PersistentHash(message))
	for outputNo, output := range []UTXOOutput{output0, output1} {
		utxo := UTXO{
			Value:      output.Value,
			Owner:      output.Owner,
			Type:       output.Type,
			IntentHash: intentHash,
			OutputNo:   uint32(outputNo),
		}
		metadata, ok := state.Lookup(utxo)
		if !ok {
			t.Fatalf("output %d is absent", outputNo)
		}
		if metadata.CreationTime != 1234 {
			t.Fatalf(
				"output %d creation time = %d",
				outputNo,
				metadata.CreationTime,
			)
		}
	}
}

func TestUTXOStateNightBalance(t *testing.T) {
	state := NewUTXOState()
	outputs := []UTXO{
		{
			Value: coin.Amount{Low: 4},
			Type:  coin.NightTokenType(),
		},
		{
			Value:    coin.Amount{Low: 9},
			Type:     coin.NightTokenType(),
			OutputNo: 1,
		},
		{
			Value:    coin.Amount{High: 1},
			Type:     filledUnshieldedTokenType(1),
			OutputNo: 2,
		},
	}
	for _, output := range outputs {
		if err := state.Insert(output, UTXOMetadata{}); err != nil {
			t.Fatalf("Insert(): %v", err)
		}
	}

	got, err := state.NightBalance()
	if err != nil {
		t.Fatalf("NightBalance(): %v", err)
	}
	if got != (coin.Amount{Low: 13}) {
		t.Fatalf("NightBalance() = %#v, want 13", got)
	}
}

func TestUTXOStateNightBalanceSaturatesOverflow(t *testing.T) {
	state := NewUTXOState()
	outputs := []UTXO{
		{
			Value: coin.Amount{Low: ^uint64(0), High: ^uint64(0)},
			Type:  coin.NightTokenType(),
		},
		{
			Value:    coin.Amount{Low: 1},
			Type:     coin.NightTokenType(),
			OutputNo: 1,
		},
	}
	for _, output := range outputs {
		if err := state.Insert(output, UTXOMetadata{}); err != nil {
			t.Fatalf("Insert(): %v", err)
		}
	}

	got, err := state.NightBalance()
	if err != nil {
		t.Fatalf("NightBalance() error = %v", err)
	}
	want := coin.Amount{Low: ^uint64(0), High: ^uint64(0)}
	if got != want {
		t.Fatalf("NightBalance() = %#v, want %#v", got, want)
	}
}

func TestUTXOStateRejectsMissingInputAtomically(t *testing.T) {
	message := []byte("ledger-8 atomic transition")
	key0, verifyingKey0 := testUnshieldedKey(t, 3)
	key1, verifyingKey1 := testUnshieldedKey(t, 4)
	input0 := UTXOSpend{Value: coin.Amount{Low: 1}, Owner: verifyingKey0}
	input1 := UTXOSpend{Value: coin.Amount{Low: 2}, Owner: verifyingKey1}
	verified, err := VerifyUnshieldedOffer(UnshieldedOffer{
		Inputs:  []UTXOSpend{input0, input1},
		Outputs: []UTXOOutput{{Value: coin.Amount{Low: 3}}},
		Signatures: []ledgercrypto.Signature{
			testUnshieldedSignature(t, key0, message, 0x33),
			testUnshieldedSignature(t, key1, message, 0x44),
		},
	}, message)
	if err != nil {
		t.Fatalf("VerifyUnshieldedOffer(): %v", err)
	}

	state := NewUTXOState()
	metadata := UTXOMetadata{CreationTime: 88}
	if err := state.Insert(input0.UTXO(), metadata); err != nil {
		t.Fatalf("Insert(): %v", err)
	}
	if err := state.ApplyOffer(verified, 1234); !errors.Is(
		err,
		ErrUnshieldedInputNotFound,
	) {
		t.Fatalf("ApplyOffer() error = %v", err)
	}
	if state.Len() != 1 {
		t.Fatalf("Len() = %d, want 1", state.Len())
	}
	if got, ok := state.Lookup(input0.UTXO()); !ok || got != metadata {
		t.Fatalf("input 0 metadata = %#v, %v", got, ok)
	}
	intentHash := IntentHash(ledgercrypto.PersistentHash(message))
	if _, ok := state.Lookup(UTXO{
		Value:      coin.Amount{Low: 3},
		IntentHash: intentHash,
	}); ok {
		t.Fatal("failed transition created an output")
	}
}

func TestUTXOStateRejectsInvalidState(t *testing.T) {
	var zero UTXOState
	if err := zero.Insert(UTXO{}, UTXOMetadata{}); !errors.Is(
		err,
		ErrInvalidUTXOState,
	) {
		t.Fatalf("zero state Insert() error = %v", err)
	}
	if err := zero.ApplyOffer(VerifiedUnshieldedOffer{}, 0); !errors.Is(
		err,
		ErrInvalidUTXOState,
	) {
		t.Fatalf("zero state ApplyOffer() error = %v", err)
	}
	if _, err := zero.NightBalance(); !errors.Is(
		err,
		ErrInvalidUTXOState,
	) {
		t.Fatalf("zero state NightBalance() error = %v", err)
	}
	var state *UTXOState
	if err := state.Insert(UTXO{}, UTXOMetadata{}); !errors.Is(
		err,
		ErrInvalidUTXOState,
	) {
		t.Fatalf("nil state Insert() error = %v", err)
	}
	if state.Len() != 0 {
		t.Fatal("nil state has non-zero length")
	}
	if _, ok := state.Lookup(UTXO{}); ok {
		t.Fatal("nil state contains an output")
	}
	if _, err := state.NightBalance(); !errors.Is(
		err,
		ErrInvalidUTXOState,
	) {
		t.Fatalf("nil state NightBalance() error = %v", err)
	}
}
