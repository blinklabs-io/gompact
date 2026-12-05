// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package zswap

import (
	"encoding/hex"
	"errors"
	"testing"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
)

func TestSignedAmountSaturatingAddition(t *testing.T) {
	max := MaxSignedAmount()
	min := MinSignedAmount()
	tests := []struct {
		name  string
		left  SignedAmount
		right SignedAmount
		want  SignedAmount
	}{
		{
			name:  "ordinary positive",
			left:  SignedAmountFromInt64(7),
			right: SignedAmountFromInt64(11),
			want:  SignedAmountFromInt64(18),
		},
		{
			name:  "ordinary negative",
			left:  SignedAmountFromInt64(-7),
			right: SignedAmountFromInt64(-11),
			want:  SignedAmountFromInt64(-18),
		},
		{
			name:  "positive overflow",
			left:  max,
			right: SignedAmountFromInt64(1),
			want:  max,
		},
		{
			name:  "negative overflow",
			left:  min,
			right: SignedAmountFromInt64(-1),
			want:  min,
		},
		{
			name:  "cross zero",
			left:  SignedAmountFromInt64(7),
			right: SignedAmountFromInt64(-11),
			want:  SignedAmountFromInt64(-4),
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := test.left.AddSaturating(test.right); got != test.want {
				t.Fatalf("AddSaturating() = %#v, want %#v", got, test.want)
			}
		})
	}
	if min.Compare(max) >= 0 || max.Compare(min) <= 0 || max.Compare(max) != 0 {
		t.Fatal("Compare() does not implement signed ordering")
	}
}

func TestSignedAmountEncoding(t *testing.T) {
	negativeOne := SignedAmountFromInt64(-1)
	if got := hex.EncodeToString(negativeOne.AppendBinary(nil)); got != "ffffffffffffffffffffffffffffffff" {
		t.Fatalf("-1 encoding = %s", got)
	}
	for _, value := range []SignedAmount{
		{},
		SignedAmountFromInt64(-1),
		MinSignedAmount(),
		MaxSignedAmount(),
	} {
		decoded, err := ParseSignedAmount(value.AppendBinary(nil))
		if err != nil || decoded != value {
			t.Fatalf("round trip = %#v, %v; want %#v", decoded, err, value)
		}
	}
	if _, err := ParseSignedAmount(make([]byte, SignedAmountSize-1)); !errors.Is(
		err,
		ErrInvalidDelta,
	) {
		t.Fatalf("short ParseSignedAmount() error = %v", err)
	}
}

func TestNormalizeDeltas(t *testing.T) {
	tokenA := coin.ShieldedTokenType{0: 1}
	tokenB := coin.ShieldedTokenType{0: 2}
	tokenZero := coin.ShieldedTokenType{0: 3}
	max := MaxSignedAmount()
	input := []Delta{
		{TokenType: tokenB, Value: SignedAmountFromInt64(5)},
		{TokenType: tokenA, Value: max},
		{TokenType: tokenZero, Value: SignedAmountFromInt64(9)},
		{TokenType: tokenB, Value: SignedAmountFromInt64(-2)},
		{TokenType: tokenA, Value: SignedAmountFromInt64(1)},
		{TokenType: tokenA, Value: SignedAmountFromInt64(-1)},
		{TokenType: tokenZero, Value: SignedAmountFromInt64(-9)},
	}
	result := NormalizeDeltas(input)
	if len(result) != 2 {
		t.Fatalf("NormalizeDeltas() length = %d, want 2", len(result))
	}
	if result[0].TokenType != tokenA ||
		result[0].Value != max.AddSaturating(SignedAmountFromInt64(-1)) {
		t.Fatalf("first delta = %#v", result[0])
	}
	if result[1].TokenType != tokenB ||
		result[1].Value != SignedAmountFromInt64(3) {
		t.Fatalf("second delta = %#v", result[1])
	}
	if input[0].Value != SignedAmountFromInt64(5) {
		t.Fatal("NormalizeDeltas() mutated input")
	}
}

func TestDeltaRoundTrip(t *testing.T) {
	delta := Delta{
		TokenType: coin.ShieldedTokenType{0: 0x11, 31: 0x22},
		Value:     SignedAmountFromInt64(-42),
	}
	encoded, err := delta.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary() error = %v", err)
	}
	decoded, err := ParseDelta(encoded)
	if err != nil || decoded != delta {
		t.Fatalf("round trip = %#v, %v; want %#v", decoded, err, delta)
	}
	if _, err := ParseDelta(encoded[:len(encoded)-1]); !errors.Is(
		err,
		ErrInvalidDelta,
	) {
		t.Fatalf("short ParseDelta() error = %v", err)
	}
}
