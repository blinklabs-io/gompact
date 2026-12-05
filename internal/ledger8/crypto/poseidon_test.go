// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"fmt"
	"testing"

	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

func TestPoseidonHash2Vector(t *testing.T) {
	result := PoseidonHash2(blsfr.Element{}, blsfr.Element{})
	const want = "6c7fd72427ede22f339cd3b0deb35ae98ce8c0bd9c9423036b30f4eb0adf140f"
	if got := fmt.Sprintf("%x", FieldLittleEndian(result)); got != want {
		t.Fatalf("PoseidonHash2(0, 0) = %s, want %s", got, want)
	}
}

func TestUpgradeTransientHash(t *testing.T) {
	encoded := [32]byte{
		0xff, 0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xff,
		0xfe, 0x5b, 0xfe, 0xff, 0x02, 0xa4, 0xbd, 0x53,
		0x05, 0xd8, 0xa1, 0x09, 0x08, 0xd8, 0x39, 0x33,
		0x48, 0x7d, 0x9d, 0x29, 0x53, 0xa7, 0xed, 0x72,
	}
	value, err := FieldFromLittleEndian(encoded[:])
	if err != nil {
		t.Fatalf("FieldFromLittleEndian() error = %v", err)
	}
	want := encoded
	want[31] = 0
	if got := UpgradeTransientHash(value); got != want {
		t.Fatalf("UpgradeTransientHash() = %x, want %x", got, want)
	}
	if got := UpgradeTransientHash(blsfr.Element{}); got != ([32]byte{}) {
		t.Fatalf("zero UpgradeTransientHash() = %x", got)
	}
}
