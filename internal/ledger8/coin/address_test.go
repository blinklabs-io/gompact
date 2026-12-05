// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package coin

import (
	"errors"
	"testing"
)

func TestPublicAddressEncoding(t *testing.T) {
	contract := NewContractPublicAddress(ContractAddress{0: 0x11, 31: 0x22})
	user := NewUserPublicAddress(UserAddress{0: 0x33, 31: 0x44})
	for _, value := range []PublicAddress{contract, user} {
		encoded, err := value.MarshalBinary()
		if err != nil {
			t.Fatalf("MarshalBinary() error = %v", err)
		}
		if len(encoded) != 1+IdentifierSize ||
			PublicAddressKind(encoded[0]) != value.Kind() {
			t.Fatalf("encoding = %x", encoded)
		}
		decoded, err := ParsePublicAddress(encoded)
		if err != nil {
			t.Fatalf("ParsePublicAddress() error = %v", err)
		}
		if decoded != value {
			t.Fatalf("decoded = %#v, want %#v", decoded, value)
		}
	}
	if got, ok := contract.Contract(); !ok || got[0] != 0x11 ||
		got[31] != 0x22 {
		t.Fatalf("Contract() = %x, %v", got, ok)
	}
	if _, ok := contract.User(); ok {
		t.Fatal("User() accepted contract address")
	}
	if got, ok := user.User(); !ok || got[0] != 0x33 || got[31] != 0x44 {
		t.Fatalf("User() = %x, %v", got, ok)
	}
	if _, ok := user.Contract(); ok {
		t.Fatal("Contract() accepted user address")
	}
}

func TestPublicAddressRejectsInvalidEncodings(t *testing.T) {
	for _, encoded := range [][]byte{
		nil,
		make([]byte, IdentifierSize),
		make([]byte, IdentifierSize+2),
		append([]byte{2}, make([]byte, IdentifierSize)...),
	} {
		if _, err := ParsePublicAddress(encoded); !errors.Is(
			err,
			ErrInvalidPublicAddress,
		) {
			t.Fatalf("ParsePublicAddress(%x) error = %v", encoded, err)
		}
	}
}
