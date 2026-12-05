// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package coin

import (
	"errors"
	"testing"

	ledgercrypto "github.com/blinklabs-io/gompact/internal/ledger8/crypto"
	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

func TestInfoFieldElementsRustVector(t *testing.T) {
	var nonce Nonce
	var tokenType ShieldedTokenType
	for index := range nonce {
		nonce[index] = byte(index)
		tokenType[index] = byte(index + 32)
	}
	info := Info{
		Nonce: nonce,
		Type:  tokenType,
		Value: Amount{
			Low:  0x99aabbccddeeff00,
			High: 0x1122334455667788,
		},
	}
	want := []string{
		"1f00000000000000000000000000000000000000000000000000000000000000",
		"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e00",
		"3f00000000000000000000000000000000000000000000000000000000000000",
		"202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e00",
		"00ffeeddccbbaa99887766554433221100000000000000000000000000000000",
	}
	fields := info.FieldElements()
	for index, field := range fields {
		if got := fieldHexLittleEndian(field); got != want[index] {
			t.Fatalf("field %d = %s, want %s", index, got, want[index])
		}
	}
	decoded, err := InfoFromFieldElements(fields[:])
	if err != nil || decoded != info {
		t.Fatalf("InfoFromFieldElements() = %#v, %v", decoded, err)
	}
}

func TestInfoFromFieldElementsRejectsMalformed(t *testing.T) {
	valid := Info{}.FieldElements()
	testCases := [][]blsfr.Element{
		nil,
		append([]blsfr.Element{fieldFromBytes(t, []byte{0, 1})}, valid[1:]...),
		append(
			append([]blsfr.Element{}, valid[:3]...),
			fieldFromBytes(t, make([]byte, 32)),
			valid[4],
		),
		append(
			append([]blsfr.Element{}, valid[:4]...),
			fieldFromBytes(t, make([]byte, 17)),
		),
	}
	testCases[2][3] = fieldFromBytes(t, append(make([]byte, 31), 1))
	testCases[3][4] = fieldFromBytes(t, append(make([]byte, 16), 1))
	for _, fields := range testCases {
		if _, err := InfoFromFieldElements(fields); !errors.Is(
			err,
			ErrInvalidInfo,
		) {
			t.Fatalf("InfoFromFieldElements(%v) error = %v", fields, err)
		}
	}
}

func fieldFromBytes(t *testing.T, value []byte) blsfr.Element {
	t.Helper()
	field, err := ledgercrypto.FieldFromLittleEndian(value)
	if err != nil {
		t.Fatalf("FieldFromLittleEndian(%x): %v", value, err)
	}
	return field
}

func fieldHexLittleEndian(value blsfr.Element) string {
	encoded := ledgercrypto.FieldLittleEndian(value)
	result := make([]byte, blsfr.Bytes)
	copy(result, encoded)
	const alphabet = "0123456789abcdef"
	hexadecimal := make([]byte, len(result)*2)
	for index, current := range result {
		hexadecimal[index*2] = alphabet[current>>4]
		hexadecimal[index*2+1] = alphabet[current&0x0f]
	}
	return string(hexadecimal)
}
