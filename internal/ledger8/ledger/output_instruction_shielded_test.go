// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"encoding/hex"
	"errors"
	"testing"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
)

func TestOutputInstructionShieldedRustVector(t *testing.T) {
	const vector = "0501" +
		"1111111111111111111111111111111111111111111111111111111111111111"
	value := OutputInstructionShielded{
		Amount:    coin.AmountFromUint64(65),
		TargetKey: filledPublicKey(0x11),
	}
	encoded, err := value.MarshalBinary()
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if got := hex.EncodeToString(encoded); got != vector {
		t.Fatalf("encoded = %s, want %s", got, vector)
	}
	decoded, err := ParseOutputInstructionShielded(encoded)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if decoded != value {
		t.Fatalf("decoded = %#v, want %#v", decoded, value)
	}
}

func TestOutputInstructionShieldedRejectsMalformed(t *testing.T) {
	valid, err := (OutputInstructionShielded{}).MarshalBinary()
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	testCases := [][]byte{
		nil,
		valid[:len(valid)-1],
		append(append([]byte(nil), valid...), 0),
		append([]byte{1, 0}, make([]byte, coin.IdentifierSize)...),
	}
	for _, testCase := range testCases {
		if _, err := ParseOutputInstructionShielded(testCase); !errors.Is(
			err,
			ErrInvalidShieldedOutputInstruction,
		) {
			t.Fatalf("parse %x error = %v", testCase, err)
		}
	}
}
