// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"errors"
	"testing"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
)

func TestApplyClaimedOutput(t *testing.T) {
	utxos := NewUTXOState()
	replayProtection := NewReplayProtectionState()
	instruction := OutputInstructionUnshielded{
		Amount:        coin.Amount{Low: 123},
		TargetAddress: filledUserAddress(0x22),
		Nonce:         filledNonce(0x33),
	}
	tokenType := filledUnshieldedTokenType(0x11)
	output, err := ApplyClaimedOutput(
		&utxos,
		&replayProtection,
		instruction,
		tokenType,
		100,
		DurationFromSeconds(60),
	)
	if err != nil {
		t.Fatalf("ApplyClaimedOutput(): %v", err)
	}
	wantOutput := UTXO{
		Value:      instruction.Amount,
		Owner:      instruction.TargetAddress,
		Type:       tokenType,
		IntentHash: instruction.IntentHash(tokenType),
		OutputNo:   0,
	}
	if output != wantOutput {
		t.Fatalf("output = %#v, want %#v", output, wantOutput)
	}
	metadata, ok := utxos.Lookup(wantOutput)
	if !ok || metadata.CreationTime != 100 {
		t.Fatalf("UTXO metadata = %#v, %v", metadata, ok)
	}
	expiration, ok := replayProtection.Expiration(wantOutput.IntentHash)
	if !ok || expiration != 160 {
		t.Fatalf("replay expiration = %d, %v", expiration, ok)
	}
}

func TestApplyClaimedOutputRejectsReplayAtomically(t *testing.T) {
	utxos := NewUTXOState()
	replayProtection := NewReplayProtectionState()
	instruction := OutputInstructionUnshielded{
		Amount:        coin.Amount{Low: 123},
		TargetAddress: filledUserAddress(0x22),
		Nonce:         filledNonce(0x33),
	}
	tokenType := coin.NightTokenType()
	output, err := ApplyClaimedOutput(
		&utxos,
		&replayProtection,
		instruction,
		tokenType,
		100,
		DurationFromSeconds(60),
	)
	if err != nil {
		t.Fatalf("first ApplyClaimedOutput(): %v", err)
	}
	if _, err := ApplyClaimedOutput(
		&utxos,
		&replayProtection,
		instruction,
		tokenType,
		101,
		DurationFromSeconds(60),
	); !errors.Is(err, ErrIntentAlreadyExists) {
		t.Fatalf("second ApplyClaimedOutput() error = %v", err)
	}
	if utxos.Len() != 1 || replayProtection.Len() != 1 {
		t.Fatalf(
			"state lengths = %d, %d, want 1, 1",
			utxos.Len(),
			replayProtection.Len(),
		)
	}
	metadata, ok := utxos.Lookup(output)
	if !ok || metadata.CreationTime != 100 {
		t.Fatalf("UTXO metadata after replay = %#v, %v", metadata, ok)
	}
	expiration, ok := replayProtection.Expiration(output.IntentHash)
	if !ok || expiration != 160 {
		t.Fatalf("replay expiration after replay = %d, %v", expiration, ok)
	}
}

func TestApplyClaimedOutputRejectsInvalidStateAtomically(t *testing.T) {
	instruction := OutputInstructionUnshielded{Nonce: filledNonce(0x33)}
	replayProtection := NewReplayProtectionState()
	if _, err := ApplyClaimedOutput(
		nil,
		&replayProtection,
		instruction,
		coin.NightTokenType(),
		100,
		DurationFromSeconds(60),
	); !errors.Is(err, ErrInvalidUTXOState) {
		t.Fatalf("nil UTXO state error = %v", err)
	}

	utxos := NewUTXOState()
	if _, err := ApplyClaimedOutput(
		&utxos,
		nil,
		instruction,
		coin.NightTokenType(),
		100,
		DurationFromSeconds(60),
	); !errors.Is(err, ErrInvalidReplayProtectionState) {
		t.Fatalf("nil replay state error = %v", err)
	}
	var invalidReplayProtection ReplayProtectionState
	if _, err := ApplyClaimedOutput(
		&utxos,
		&invalidReplayProtection,
		instruction,
		coin.NightTokenType(),
		100,
		DurationFromSeconds(60),
	); !errors.Is(err, ErrInvalidReplayProtectionState) {
		t.Fatalf("invalid replay state error = %v", err)
	}
	if utxos.Len() != 0 {
		t.Fatalf("UTXO state length = %d, want 0", utxos.Len())
	}

	var invalidUTXOs UTXOState
	replayProtection = NewReplayProtectionState()
	if _, err := ApplyClaimedOutput(
		&invalidUTXOs,
		&replayProtection,
		instruction,
		coin.NightTokenType(),
		100,
		DurationFromSeconds(60),
	); !errors.Is(err, ErrInvalidUTXOState) {
		t.Fatalf("invalid UTXO state error = %v", err)
	}
	if replayProtection.Len() != 0 {
		t.Fatalf(
			"replay-protection length = %d, want 0",
			replayProtection.Len(),
		)
	}
}

func TestApplyClaimedOutputSaturatesExpiration(t *testing.T) {
	const maxTimestamp = Timestamp(^uint64(0))
	utxos := NewUTXOState()
	replayProtection := NewReplayProtectionState()
	instruction := OutputInstructionUnshielded{Nonce: filledNonce(0x33)}
	output, err := ApplyClaimedOutput(
		&utxos,
		&replayProtection,
		instruction,
		coin.NightTokenType(),
		maxTimestamp-5,
		DurationFromSeconds(10),
	)
	if err != nil {
		t.Fatalf("ApplyClaimedOutput(): %v", err)
	}
	expiration, ok := replayProtection.Expiration(output.IntentHash)
	if !ok || expiration != maxTimestamp {
		t.Fatalf("replay expiration = %d, %v", expiration, ok)
	}
}

func filledNonce(value byte) coin.Nonce {
	var result coin.Nonce
	for index := range result {
		result[index] = value
	}
	return result
}
