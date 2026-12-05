// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package coin

import (
	"errors"
	"testing"
)

func TestTokenTypeEncoding(t *testing.T) {
	shielded := NewShieldedToken(ShieldedTokenType{0: 0x55, 31: 0xaa})
	unshielded := NewUnshieldedToken(UnshieldedTokenType{0: 0xaa, 31: 0x55})
	tests := []struct {
		name  string
		value TokenType
		kind  TokenTypeKind
		len   int
	}{
		{name: "shielded", value: shielded, kind: ShieldedToken, len: 33},
		{name: "unshielded", value: unshielded, kind: UnshieldedToken, len: 33},
		{name: "dust", value: NewDustToken(), kind: DustToken, len: 1},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			encoded, err := test.value.MarshalBinary()
			if err != nil {
				t.Fatalf("MarshalBinary() error = %v", err)
			}
			if len(encoded) != test.len ||
				TokenTypeKind(encoded[0]) != test.kind {
				t.Fatalf("encoding = %x", encoded)
			}
			decoded, err := ParseTokenType(encoded)
			if err != nil {
				t.Fatalf("ParseTokenType() error = %v", err)
			}
			if decoded != test.value {
				t.Fatalf("decoded = %#v, want %#v", decoded, test.value)
			}
		})
	}
	if got, ok := shielded.Shielded(); !ok || got[0] != 0x55 ||
		got[31] != 0xaa {
		t.Fatalf("Shielded() = %x, %v", got, ok)
	}
	if _, ok := shielded.Unshielded(); ok {
		t.Fatal("Unshielded() accepted shielded token")
	}
	if got, ok := unshielded.Unshielded(); !ok || got[0] != 0xaa ||
		got[31] != 0x55 {
		t.Fatalf("Unshielded() = %x, %v", got, ok)
	}
	if _, ok := unshielded.Shielded(); ok {
		t.Fatal("Shielded() accepted unshielded token")
	}
	if NightTokenType() != (UnshieldedTokenType{}) {
		t.Fatal("NIGHT token type is not zero")
	}
}

func TestTokenTypeRejectsInvalidEncodings(t *testing.T) {
	for _, encoded := range [][]byte{
		nil,
		{byte(UnshieldedToken)},
		append([]byte{byte(ShieldedToken)}, make([]byte, IdentifierSize-1)...),
		{byte(DustToken), 0},
		{3},
	} {
		if _, err := ParseTokenType(encoded); !errors.Is(
			err,
			ErrInvalidTokenType,
		) {
			t.Fatalf("ParseTokenType(%x) error = %v", encoded, err)
		}
	}
}
