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
