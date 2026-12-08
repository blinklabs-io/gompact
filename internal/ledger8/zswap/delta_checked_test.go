// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package zswap

import (
	"math"
	"testing"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
)

func TestSignedAmountCheckedArithmetic(t *testing.T) {
	one := SignedAmountFromInt64(1)
	negativeOne := SignedAmountFromInt64(-1)
	if got, ok := one.AddChecked(negativeOne); !ok || !got.IsZero() {
		t.Fatalf("1 + -1 = %#v, %v", got, ok)
	}
	if got, ok := one.SubChecked(negativeOne); !ok ||
		got != SignedAmountFromInt64(2) {
		t.Fatalf("1 - -1 = %#v, %v", got, ok)
	}
	if _, ok := MaxSignedAmount().AddChecked(one); ok {
		t.Fatal("maximum + 1 did not overflow")
	}
	if _, ok := MinSignedAmount().SubChecked(one); ok {
		t.Fatal("minimum - 1 did not underflow")
	}
	if got := MaxSignedAmount().AddSaturating(one); got != MaxSignedAmount() {
		t.Fatalf("saturating maximum + 1 = %#v", got)
	}
	if got := MinSignedAmount().AddSaturating(negativeOne); got !=
		MinSignedAmount() {
		t.Fatalf("saturating minimum - 1 = %#v", got)
	}
}

func TestSignedAmountUnsignedAbs(t *testing.T) {
	testCases := []struct {
		value SignedAmount
		want  coin.Amount
	}{
		{value: SignedAmount{}, want: coin.Amount{}},
		{value: SignedAmountFromInt64(1), want: coin.Amount{Low: 1}},
		{value: SignedAmountFromInt64(-1), want: coin.Amount{Low: 1}},
		{
			value: MaxSignedAmount(),
			want:  coin.Amount{Low: math.MaxUint64, High: math.MaxInt64},
		},
		{
			value: MinSignedAmount(),
			want:  coin.Amount{High: uint64(1) << 63},
		},
	}
	for _, test := range testCases {
		if got := test.value.UnsignedAbs(); got != test.want {
			t.Fatalf(
				"UnsignedAbs(%#v) = %#v, want %#v",
				test.value,
				got,
				test.want,
			)
		}
	}
	if !SignedAmountFromInt64(-1).IsNegative() {
		t.Fatal("-1 is not negative")
	}
	if SignedAmountFromInt64(1).IsNegative() {
		t.Fatal("1 is negative")
	}
}
