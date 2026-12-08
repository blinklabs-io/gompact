// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package coin

import (
	"encoding/hex"
	"errors"
	"testing"
)

func TestAmountBinaryVector(t *testing.T) {
	want := Amount{
		Low:  0x0807060504030201,
		High: 0x100f0e0d0c0b0a09,
	}
	encoded, err := want.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary(): %v", err)
	}
	if got := hex.EncodeToString(encoded); got !=
		"0102030405060708090a0b0c0d0e0f10" {
		t.Fatalf("encoding = %s", got)
	}
	decoded, err := ParseAmount(encoded)
	if err != nil {
		t.Fatalf("ParseAmount(): %v", err)
	}
	if decoded != want {
		t.Fatalf("ParseAmount() = %#v, want %#v", decoded, want)
	}
	for _, size := range []int{AmountSize - 1, AmountSize + 1} {
		if _, err := ParseAmount(make([]byte, size)); !errors.Is(
			err,
			ErrInvalidAmount,
		) {
			t.Fatalf("ParseAmount(%d bytes) error = %v", size, err)
		}
	}
}

func TestAmountCheckedAddition(t *testing.T) {
	testCases := []struct {
		name  string
		left  Amount
		right Amount
		want  Amount
		ok    bool
	}{
		{
			name:  "zero",
			left:  Amount{},
			right: Amount{},
			want:  Amount{},
			ok:    true,
		},
		{
			name:  "low limb",
			left:  Amount{Low: 2},
			right: Amount{Low: 3},
			want:  Amount{Low: 5},
			ok:    true,
		},
		{
			name:  "carry",
			left:  Amount{Low: ^uint64(0)},
			right: Amount{Low: 1},
			want:  Amount{High: 1},
			ok:    true,
		},
		{
			name:  "overflow",
			left:  Amount{Low: ^uint64(0), High: ^uint64(0)},
			right: Amount{Low: 1},
			want:  Amount{},
			ok:    false,
		},
	}
	for _, test := range testCases {
		t.Run(test.name, func(t *testing.T) {
			got, ok := test.left.Add(test.right)
			if got != test.want || ok != test.ok {
				t.Fatalf(
					"Add() = %#v, %v; want %#v, %v",
					got,
					ok,
					test.want,
					test.ok,
				)
			}
		})
	}
}

func TestAmountCheckedSubtraction(t *testing.T) {
	testCases := []struct {
		name  string
		left  Amount
		right Amount
		want  Amount
		ok    bool
	}{
		{
			name:  "zero",
			left:  Amount{},
			right: Amount{},
			want:  Amount{},
			ok:    true,
		},
		{
			name:  "low limb",
			left:  Amount{Low: 5},
			right: Amount{Low: 3},
			want:  Amount{Low: 2},
			ok:    true,
		},
		{
			name:  "borrow",
			left:  Amount{High: 1},
			right: Amount{Low: 1},
			want:  Amount{Low: ^uint64(0)},
			ok:    true,
		},
		{
			name:  "underflow",
			left:  Amount{},
			right: Amount{Low: 1},
			want:  Amount{},
			ok:    false,
		},
	}
	for _, test := range testCases {
		t.Run(test.name, func(t *testing.T) {
			got, ok := test.left.Sub(test.right)
			if got != test.want || ok != test.ok {
				t.Fatalf(
					"Sub() = %#v, %v; want %#v, %v",
					got,
					ok,
					test.want,
					test.ok,
				)
			}
		})
	}
}

func TestAmountComparisonAndZero(t *testing.T) {
	zero := AmountFromUint64(0)
	if !zero.IsZero() {
		t.Fatal("zero amount is non-zero")
	}
	one := AmountFromUint64(1)
	if one.IsZero() {
		t.Fatal("one is zero")
	}
	values := []Amount{
		zero,
		one,
		{Low: ^uint64(0)},
		{High: 1},
		{Low: ^uint64(0), High: ^uint64(0)},
	}
	for index := range values {
		if values[index].Compare(values[index]) != 0 {
			t.Fatalf("value %d does not compare equal to itself", index)
		}
		if index == 0 {
			continue
		}
		if values[index-1].Compare(values[index]) >= 0 ||
			values[index].Compare(values[index-1]) <= 0 {
			t.Fatalf("values %d and %d are out of order", index-1, index)
		}
	}
}
