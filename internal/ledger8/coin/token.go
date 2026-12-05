// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package coin

import (
	"fmt"

	ledgercrypto "github.com/blinklabs-io/gompact/internal/ledger8/crypto"
)

// ShieldedTokenType identifies a shielded asset class.
type ShieldedTokenType [IdentifierSize]byte

// ParseShieldedTokenType decodes a fixed-width shielded token type.
func ParseShieldedTokenType(data []byte) (ShieldedTokenType, error) {
	return parseIdentifier[ShieldedTokenType](data, "shielded token type")
}

// AppendBinary appends the canonical shielded token-type representation.
func (value ShieldedTokenType) AppendBinary(dst []byte) []byte {
	return append(dst, value[:]...)
}

// MarshalBinary returns the canonical shielded token-type representation.
func (value ShieldedTokenType) MarshalBinary() ([]byte, error) {
	return identifierBytes(value), nil
}

// UnshieldedTokenType identifies a public asset class.
type UnshieldedTokenType [IdentifierSize]byte

// ParseUnshieldedTokenType decodes a fixed-width unshielded token type.
func ParseUnshieldedTokenType(data []byte) (UnshieldedTokenType, error) {
	return parseIdentifier[UnshieldedTokenType](data, "unshielded token type")
}

// AppendBinary appends the canonical unshielded token-type representation.
func (value UnshieldedTokenType) AppendBinary(dst []byte) []byte {
	return append(dst, value[:]...)
}

// MarshalBinary returns the canonical unshielded token-type representation.
func (value UnshieldedTokenType) MarshalBinary() ([]byte, error) {
	return identifierBytes(value), nil
}

// NightTokenType returns the native NIGHT token identifier.
func NightTokenType() UnshieldedTokenType {
	return UnshieldedTokenType{}
}

// TokenTypeKind is a token-type wire discriminator.
type TokenTypeKind uint8

const (
	UnshieldedToken TokenTypeKind = iota
	ShieldedToken
	DustToken
)

// TokenType is a shielded, unshielded, or dust asset class.
type TokenType struct {
	kind TokenTypeKind
	raw  [IdentifierSize]byte
}

// NewShieldedToken returns a tagged shielded token type.
func NewShieldedToken(value ShieldedTokenType) TokenType {
	return TokenType{kind: ShieldedToken, raw: value}
}

// NewUnshieldedToken returns a tagged unshielded token type.
func NewUnshieldedToken(value UnshieldedTokenType) TokenType {
	return TokenType{kind: UnshieldedToken, raw: value}
}

// NewDustToken returns the dust token type.
func NewDustToken() TokenType {
	return TokenType{kind: DustToken}
}

// ParseTokenType decodes a strictly sized tagged token type.
func ParseTokenType(data []byte) (TokenType, error) {
	if len(data) == 0 {
		return TokenType{}, fmt.Errorf(
			"%w: missing discriminator",
			ErrInvalidTokenType,
		)
	}
	switch TokenTypeKind(data[0]) {
	case UnshieldedToken, ShieldedToken:
		if len(data) != 1+IdentifierSize {
			return TokenType{}, fmt.Errorf(
				"%w: discriminator %d has %d bytes, want %d",
				ErrInvalidTokenType,
				data[0],
				len(data),
				1+IdentifierSize,
			)
		}
		var raw [IdentifierSize]byte
		copy(raw[:], data[1:])
		return TokenType{kind: TokenTypeKind(data[0]), raw: raw}, nil
	case DustToken:
		if len(data) != 1 {
			return TokenType{}, fmt.Errorf(
				"%w: dust has %d bytes, want 1",
				ErrInvalidTokenType,
				len(data),
			)
		}
		return NewDustToken(), nil
	default:
		return TokenType{}, fmt.Errorf(
			"%w: unknown discriminator %d",
			ErrInvalidTokenType,
			data[0],
		)
	}
}

// Kind returns the token-type discriminator.
func (value TokenType) Kind() TokenTypeKind {
	return value.kind
}

// Shielded returns the shielded token identifier, when present.
func (value TokenType) Shielded() (ShieldedTokenType, bool) {
	if value.kind != ShieldedToken {
		return ShieldedTokenType{}, false
	}
	return ShieldedTokenType(value.raw), true
}

// Unshielded returns the unshielded token identifier, when present.
func (value TokenType) Unshielded() (UnshieldedTokenType, bool) {
	if value.kind != UnshieldedToken {
		return UnshieldedTokenType{}, false
	}
	return UnshieldedTokenType(value.raw), true
}

// AppendBinary appends the canonical tagged token-type representation.
func (value TokenType) AppendBinary(dst []byte) []byte {
	dst = ledgercrypto.BinaryUint8(value.kind).AppendBinary(dst)
	if value.kind != DustToken {
		dst = append(dst, value.raw[:]...)
	}
	return dst
}

// MarshalBinary returns the canonical tagged token-type representation.
func (value TokenType) MarshalBinary() ([]byte, error) {
	return value.AppendBinary(nil), nil
}
