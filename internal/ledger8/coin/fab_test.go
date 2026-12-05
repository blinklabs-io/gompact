// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package coin

import (
	"errors"
	"testing"

	"github.com/blinklabs-io/gompact/internal/ledger8/fab"
)

func TestIdentifierFABRoundTrips(t *testing.T) {
	var raw [IdentifierSize]byte
	for index := range raw {
		raw[index] = byte(index + 1)
	}
	tests := []struct {
		name   string
		value  fab.AlignedValue
		decode func(fab.Value) ([IdentifierSize]byte, error)
	}{
		{
			name:  "contract address",
			value: ContractAddress(raw).ToFAB(),
			decode: func(value fab.Value) ([IdentifierSize]byte, error) {
				result, err := ContractAddressFromFAB(value)
				return [IdentifierSize]byte(result), err
			},
		},
		{
			name:  "user address",
			value: UserAddress(raw).ToFAB(),
			decode: func(value fab.Value) ([IdentifierSize]byte, error) {
				result, err := UserAddressFromFAB(value)
				return [IdentifierSize]byte(result), err
			},
		},
		{
			name:  "nonce",
			value: Nonce(raw).ToFAB(),
			decode: func(value fab.Value) ([IdentifierSize]byte, error) {
				result, err := NonceFromFAB(value)
				return [IdentifierSize]byte(result), err
			},
		},
		{
			name:  "nullifier",
			value: Nullifier(raw).ToFAB(),
			decode: func(value fab.Value) ([IdentifierSize]byte, error) {
				result, err := NullifierFromFAB(value)
				return [IdentifierSize]byte(result), err
			},
		},
		{
			name:  "commitment",
			value: Commitment(raw).ToFAB(),
			decode: func(value fab.Value) ([IdentifierSize]byte, error) {
				result, err := CommitmentFromFAB(value)
				return [IdentifierSize]byte(result), err
			},
		},
		{
			name:  "public key",
			value: PublicKey(raw).ToFAB(),
			decode: func(value fab.Value) ([IdentifierSize]byte, error) {
				result, err := PublicKeyFromFAB(value)
				return [IdentifierSize]byte(result), err
			},
		},
		{
			name:  "secret key",
			value: SecretKey(raw).ToFAB(),
			decode: func(value fab.Value) ([IdentifierSize]byte, error) {
				result, err := SecretKeyFromFAB(value)
				return [IdentifierSize]byte(result), err
			},
		},
		{
			name:  "shielded token",
			value: ShieldedTokenType(raw).ToFAB(),
			decode: func(value fab.Value) ([IdentifierSize]byte, error) {
				result, err := ShieldedTokenTypeFromFAB(value)
				return [IdentifierSize]byte(result), err
			},
		},
		{
			name:  "unshielded token",
			value: UnshieldedTokenType(raw).ToFAB(),
			decode: func(value fab.Value) ([IdentifierSize]byte, error) {
				result, err := UnshieldedTokenTypeFromFAB(value)
				return [IdentifierSize]byte(result), err
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			result, err := test.decode(test.value.Value())
			if err != nil {
				t.Fatalf("decode error = %v", err)
			}
			if result != raw {
				t.Fatalf("decoded = %x, want %x", result, raw)
			}
		})
	}
	short := [IdentifierSize]byte{0: 1}
	decoded, err := NullifierFromFAB(Nullifier(short).ToFAB().Value())
	if err != nil || decoded != Nullifier(short) {
		t.Fatalf("normalized identifier = %x, %v", decoded, err)
	}
	tooLong := make([]byte, IdentifierSize+1)
	tooLong[len(tooLong)-1] = 1
	if _, err := NullifierFromFAB(fab.NewValue(fab.NewAtom(tooLong))); !errors.Is(
		err,
		ErrInvalidFAB,
	) {
		t.Fatalf("oversized identifier error = %v", err)
	}
}

func TestCoinSumFABRoundTrips(t *testing.T) {
	shielded := NewShieldedToken(ShieldedTokenType{0: 1, 31: 2})
	unshielded := NewUnshieldedToken(UnshieldedTokenType{0: 3, 31: 4})
	for _, value := range []TokenType{shielded, unshielded, NewDustToken()} {
		decoded, err := TokenTypeFromFAB(value.ToFAB().Value())
		if err != nil || decoded != value {
			t.Fatalf(
				"token round trip = %#v, %v; want %#v",
				decoded,
				err,
				value,
			)
		}
	}
	addresses := []PublicAddress{
		NewContractPublicAddress(ContractAddress{0: 5, 31: 6}),
		NewUserPublicAddress(UserAddress{0: 7, 31: 8}),
	}
	for _, value := range addresses {
		decoded, err := PublicAddressFromFAB(value.ToFAB().Value())
		if err != nil || decoded != value {
			t.Fatalf(
				"address round trip = %#v, %v; want %#v",
				decoded,
				err,
				value,
			)
		}
	}
	recipients := []Recipient{
		NewContractRecipient(ContractAddress{0: 9, 31: 10}),
		NewUserRecipient(PublicKey{0: 11, 31: 12}),
	}
	for _, value := range recipients {
		decoded, err := RecipientFromFAB(value.ToFAB().Value())
		if err != nil || decoded != value {
			t.Fatalf(
				"recipient round trip = %#v, %v; want %#v",
				decoded,
				err,
				value,
			)
		}
	}
	senders := []SenderEvidence{
		NewContractSender(ContractAddress{0: 13, 31: 14}),
		NewUserSender(SecretKey{0: 15, 31: 16}),
	}
	for _, value := range senders {
		decoded, err := SenderEvidenceFromFAB(value.ToFAB().Value())
		if err != nil || decoded != value {
			t.Fatalf(
				"sender round trip = %#v, %v; want %#v",
				decoded,
				err,
				value,
			)
		}
	}
}

func TestCoinInfoFABRoundTrips(t *testing.T) {
	info := referenceInfo()
	decoded, err := InfoFromFAB(info.ToFAB().Value())
	if err != nil || decoded != info {
		t.Fatalf("info round trip = %#v, %v; want %#v", decoded, err, info)
	}
	qualified := info.Qualify(0x0123456789abcdef)
	decodedQualified, err := QualifiedInfoFromFAB(qualified.ToFAB().Value())
	if err != nil || decodedQualified != qualified {
		t.Fatalf(
			"qualified round trip = %#v, %v; want %#v",
			decodedQualified,
			err,
			qualified,
		)
	}
}

func TestCoinFABRejectsInactiveData(t *testing.T) {
	nonblank := [IdentifierSize]byte{0: 1}
	tests := []struct {
		name   string
		value  fab.Value
		decode func(fab.Value) error
	}{
		{
			name:  "shielded token",
			value: tripleFAB(0, nonblank, [IdentifierSize]byte{}).Value(),
			decode: func(value fab.Value) error {
				_, err := TokenTypeFromFAB(value)
				return err
			},
		},
		{
			name:  "contract recipient",
			value: tripleFAB(0, nonblank, [IdentifierSize]byte{}).Value(),
			decode: func(value fab.Value) error {
				_, err := RecipientFromFAB(value)
				return err
			},
		},
		{
			name:  "user sender",
			value: tripleFAB(1, [IdentifierSize]byte{}, nonblank).Value(),
			decode: func(value fab.Value) error {
				_, err := SenderEvidenceFromFAB(value)
				return err
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := test.decode(test.value); !errors.Is(err, ErrInvalidFAB) {
				t.Fatalf("decode error = %v", err)
			}
		})
	}
	if _, err := TokenTypeFromFAB(tripleFAB(3, [IdentifierSize]byte{}, [IdentifierSize]byte{}).Value()); !errors.Is(
		err,
		ErrInvalidFAB,
	) {
		t.Fatalf("unknown token tag error = %v", err)
	}
}
