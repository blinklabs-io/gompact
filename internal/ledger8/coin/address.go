// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package coin

import (
	"fmt"

	ledgercrypto "github.com/blinklabs-io/gompact/internal/ledger8/crypto"
)

// ContractAddress identifies a deployed contract.
type ContractAddress [IdentifierSize]byte

// ParseContractAddress decodes a fixed-width contract address.
func ParseContractAddress(data []byte) (ContractAddress, error) {
	return parseIdentifier[ContractAddress](data, "contract address")
}

// AppendBinary appends the canonical contract-address representation.
func (value ContractAddress) AppendBinary(dst []byte) []byte {
	return append(dst, value[:]...)
}

// MarshalBinary returns the canonical contract-address representation.
func (value ContractAddress) MarshalBinary() ([]byte, error) {
	return identifierBytes(value), nil
}

func (value ContractAddress) customTokenType(
	domain [IdentifierSize]byte,
) [IdentifierSize]byte {
	var opening [IdentifierSize]byte
	copy(opening[:], "midnight:derive_token")
	return ledgercrypto.PersistentCommit(
		ledgercrypto.BinaryTuple{
			ledgercrypto.BinaryBytes(domain[:]),
			ledgercrypto.BinaryBytes(value[:]),
		},
		opening,
	)
}

// CustomShieldedTokenType derives a contract-scoped shielded token type.
func (value ContractAddress) CustomShieldedTokenType(
	domain [IdentifierSize]byte,
) ShieldedTokenType {
	return ShieldedTokenType(value.customTokenType(domain))
}

// CustomUnshieldedTokenType derives a contract-scoped unshielded token type.
func (value ContractAddress) CustomUnshieldedTokenType(
	domain [IdentifierSize]byte,
) UnshieldedTokenType {
	return UnshieldedTokenType(value.customTokenType(domain))
}

// UserAddress identifies a Schnorr-authorized account.
type UserAddress [IdentifierSize]byte

// ParseUserAddress decodes a fixed-width user address.
func ParseUserAddress(data []byte) (UserAddress, error) {
	return parseIdentifier[UserAddress](data, "user address")
}

// UserAddressFromVerifyingKey derives an address from a Schnorr key.
func UserAddressFromVerifyingKey(key ledgercrypto.VerifyingKey) UserAddress {
	encoded := key.Bytes()
	return UserAddress(ledgercrypto.PersistentHash(encoded[:]))
}

// AppendBinary appends the canonical user-address representation.
func (value UserAddress) AppendBinary(dst []byte) []byte {
	return append(dst, value[:]...)
}

// MarshalBinary returns the canonical user-address representation.
func (value UserAddress) MarshalBinary() ([]byte, error) {
	return identifierBytes(value), nil
}

// PublicAddressKind is a public-address wire discriminator.
type PublicAddressKind uint8

const (
	ContractPublicAddress PublicAddressKind = iota
	UserPublicAddress
)

// PublicAddress is a tagged contract or user address.
type PublicAddress struct {
	kind PublicAddressKind
	raw  [IdentifierSize]byte
}

// NewContractPublicAddress returns a tagged contract address.
func NewContractPublicAddress(value ContractAddress) PublicAddress {
	return PublicAddress{kind: ContractPublicAddress, raw: value}
}

// NewUserPublicAddress returns a tagged user address.
func NewUserPublicAddress(value UserAddress) PublicAddress {
	return PublicAddress{kind: UserPublicAddress, raw: value}
}

// ParsePublicAddress decodes a strictly sized tagged public address.
func ParsePublicAddress(data []byte) (PublicAddress, error) {
	if len(data) != 1+IdentifierSize {
		return PublicAddress{}, fmt.Errorf(
			"%w: got %d bytes, want %d",
			ErrInvalidPublicAddress,
			len(data),
			1+IdentifierSize,
		)
	}
	var raw [IdentifierSize]byte
	copy(raw[:], data[1:])
	switch PublicAddressKind(data[0]) {
	case ContractPublicAddress, UserPublicAddress:
		return PublicAddress{kind: PublicAddressKind(data[0]), raw: raw}, nil
	default:
		return PublicAddress{}, fmt.Errorf(
			"%w: unknown discriminator %d",
			ErrInvalidPublicAddress,
			data[0],
		)
	}
}

// Kind returns the public-address discriminator.
func (value PublicAddress) Kind() PublicAddressKind {
	return value.kind
}

// Contract returns the contract address, when present.
func (value PublicAddress) Contract() (ContractAddress, bool) {
	if value.kind != ContractPublicAddress {
		return ContractAddress{}, false
	}
	return ContractAddress(value.raw), true
}

// User returns the user address, when present.
func (value PublicAddress) User() (UserAddress, bool) {
	if value.kind != UserPublicAddress {
		return UserAddress{}, false
	}
	return UserAddress(value.raw), true
}

// AppendBinary appends the canonical tagged public-address representation.
func (value PublicAddress) AppendBinary(dst []byte) []byte {
	dst = ledgercrypto.BinaryUint8(value.kind).AppendBinary(dst)
	return append(dst, value.raw[:]...)
}

// MarshalBinary returns the canonical tagged public-address representation.
func (value PublicAddress) MarshalBinary() ([]byte, error) {
	return value.AppendBinary(nil), nil
}
