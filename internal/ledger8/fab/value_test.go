// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package fab

import "testing"

func TestUint128Value(t *testing.T) {
	const (
		low  uint64 = 0x8899aabbccddeeff
		high uint64 = 0x0011223344556677
	)
	value := Uint128Value(low, high)
	atoms := value.Value().Atoms()
	if len(atoms) != 1 {
		t.Fatalf("Uint128Value() has %d atoms, want 1", len(atoms))
	}
	gotLow, gotHigh, ok := atoms[0].Uint128()
	if !ok || gotLow != low || gotHigh != high {
		t.Fatalf(
			"Uint128() = (%#x, %#x, %v), want (%#x, %#x, true)",
			gotLow,
			gotHigh,
			ok,
			low,
			high,
		)
	}
	encoded, err := EncodeAlignedValue(value)
	if err != nil {
		t.Fatalf("EncodeAlignedValue() error = %v", err)
	}
	decoded, err := DecodeAlignedValue(encoded)
	if err != nil {
		t.Fatalf("DecodeAlignedValue() error = %v", err)
	}
	if !decoded.Equal(value) {
		t.Fatal("uint128 FAB encoding did not round trip")
	}
}

func TestUint128RejectsOversizedAtom(t *testing.T) {
	oversized := make([]byte, 17)
	oversized[len(oversized)-1] = 1
	value, ok := NewAlignedValue(
		NewValue(NewAtom(oversized)),
		NewAlignment(AtomSegment(BytesAlignment(17))),
	)
	if !ok {
		t.Fatal("test value is not aligned")
	}
	atoms := value.Value().Atoms()
	if _, _, ok := atoms[0].Uint128(); ok {
		t.Fatal("Uint128() accepted a 17-byte atom")
	}
}
