// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package coin

import (
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	ledgercrypto "github.com/blinklabs-io/gompact/internal/ledger8/crypto"
)

const (
	rustCoinPublicKey = "0323683dbf4495815bd17df4d1cd5cc0" +
		"19b7e5e57d763aef0b5365f8ba88ec9f"
	rustUserAddress = "7c79f3071e28344e8153bf6c73c294eb" +
		"e3754aec4e2cb8cb4471b2f44cb5f22d"
	rustCustomToken = "8e82fa946db7327ef4bdddf56cadccd4" +
		"d91308096807a435210ba003ebe1182b"
)

func TestCoinPublicKeyRustVector(t *testing.T) {
	var secret SecretKey
	for index := range secret {
		secret[index] = byte(index)
	}
	public := secret.PublicKey()
	if got := hex.EncodeToString(public[:]); got != rustCoinPublicKey {
		t.Fatalf("public key = %s, want %s", got, rustCoinPublicKey)
	}
	if strings.Contains(secret.String(), hex.EncodeToString(secret[:4])) {
		t.Fatal("String() exposed secret key bytes")
	}
}

func TestUserAddressRustVector(t *testing.T) {
	secret := make([]byte, ledgercrypto.SchnorrKeySize)
	secret[len(secret)-1] = 3
	signing, err := ledgercrypto.ParseSigningKey(secret)
	if err != nil {
		t.Fatalf("ParseSigningKey() error = %v", err)
	}
	verifying, err := signing.VerifyingKey()
	if err != nil {
		t.Fatalf("VerifyingKey() error = %v", err)
	}
	address := UserAddressFromVerifyingKey(verifying)
	if got := hex.EncodeToString(address[:]); got != rustUserAddress {
		t.Fatalf("user address = %s, want %s", got, rustUserAddress)
	}
}

func TestCustomTokenTypeRustVector(t *testing.T) {
	var contract ContractAddress
	var domain [IdentifierSize]byte
	for index := range contract {
		contract[index] = 0x20 + byte(index)
		domain[index] = 0xa0 + byte(index)
	}
	shielded := contract.CustomShieldedTokenType(domain)
	unshielded := contract.CustomUnshieldedTokenType(domain)
	if got := hex.EncodeToString(shielded[:]); got != rustCustomToken {
		t.Fatalf("shielded token = %s, want %s", got, rustCustomToken)
	}
	if got := hex.EncodeToString(unshielded[:]); got != rustCustomToken {
		t.Fatalf("unshielded token = %s, want %s", got, rustCustomToken)
	}
}

func TestIdentifierParsing(t *testing.T) {
	data := make([]byte, IdentifierSize)
	for index := range data {
		data[index] = byte(index)
	}
	parsers := []struct {
		name  string
		parse func([]byte) error
	}{
		{
			name: "nullifier",
			parse: func(data []byte) error {
				_, err := ParseNullifier(data)
				return err
			},
		},
		{
			name: "commitment",
			parse: func(data []byte) error {
				_, err := ParseCommitment(data)
				return err
			},
		},
		{
			name: "nonce",
			parse: func(data []byte) error {
				_, err := ParseNonce(data)
				return err
			},
		},
		{
			name: "secret key",
			parse: func(data []byte) error {
				_, err := ParseSecretKey(data)
				return err
			},
		},
		{
			name: "public key",
			parse: func(data []byte) error {
				_, err := ParsePublicKey(data)
				return err
			},
		},
		{
			name: "shielded token",
			parse: func(data []byte) error {
				_, err := ParseShieldedTokenType(data)
				return err
			},
		},
		{
			name: "unshielded token",
			parse: func(data []byte) error {
				_, err := ParseUnshieldedTokenType(data)
				return err
			},
		},
		{
			name: "contract address",
			parse: func(data []byte) error {
				_, err := ParseContractAddress(data)
				return err
			},
		},
		{
			name: "user address",
			parse: func(data []byte) error {
				_, err := ParseUserAddress(data)
				return err
			},
		},
	}
	for _, parser := range parsers {
		t.Run(parser.name, func(t *testing.T) {
			if err := parser.parse(data); err != nil {
				t.Fatalf("parse full identifier: %v", err)
			}
			if err := parser.parse(data[:IdentifierSize-1]); !errors.Is(
				err,
				ErrInvalidIdentifier,
			) {
				t.Fatalf("parse short identifier: %v", err)
			}
		})
	}
	nullifier, err := ParseNullifier(data)
	if err != nil {
		t.Fatalf("ParseNullifier() error = %v", err)
	}
	data[0] = 0xff
	if nullifier[0] == data[0] {
		t.Fatal("ParseNullifier() retained input storage")
	}
	encoded, err := nullifier.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary() error = %v", err)
	}
	encoded[0] = 0xee
	if nullifier[0] == encoded[0] {
		t.Fatal("MarshalBinary() exposed identifier storage")
	}
}
