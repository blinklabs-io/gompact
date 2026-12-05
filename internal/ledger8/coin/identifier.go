// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

// Package coin implements ledger-8 coin, token, and address identifiers.
package coin

import (
	"errors"
	"fmt"

	ledgercrypto "github.com/blinklabs-io/gompact/internal/ledger8/crypto"
)

const IdentifierSize = ledgercrypto.PersistentHashSize

var (
	ErrInvalidIdentifier    = errors.New("invalid ledger-8 identifier")
	ErrInvalidTokenType     = errors.New("invalid ledger-8 token type")
	ErrInvalidPublicAddress = errors.New("invalid ledger-8 public address")
)

func parseIdentifier[T ~[IdentifierSize]byte](
	data []byte,
	name string,
) (T, error) {
	if len(data) != IdentifierSize {
		return T{}, fmt.Errorf(
			"%w: %s has %d bytes, want %d",
			ErrInvalidIdentifier,
			name,
			len(data),
			IdentifierSize,
		)
	}
	var result T
	copy(result[:], data)
	return result, nil
}

func identifierBytes[T ~[IdentifierSize]byte](value T) []byte {
	result := make([]byte, IdentifierSize)
	copy(result, value[:])
	return result
}

// Nullifier identifies a spent shielded coin.
type Nullifier [IdentifierSize]byte

// ParseNullifier decodes a fixed-width nullifier.
func ParseNullifier(data []byte) (Nullifier, error) {
	return parseIdentifier[Nullifier](data, "nullifier")
}

// AppendBinary appends the canonical nullifier representation.
func (value Nullifier) AppendBinary(dst []byte) []byte {
	return append(dst, value[:]...)
}

// MarshalBinary returns the canonical nullifier representation.
func (value Nullifier) MarshalBinary() ([]byte, error) {
	return identifierBytes(value), nil
}

// Commitment identifies a committed shielded coin.
type Commitment [IdentifierSize]byte

// ParseCommitment decodes a fixed-width coin commitment.
func ParseCommitment(data []byte) (Commitment, error) {
	return parseIdentifier[Commitment](data, "commitment")
}

// AppendBinary appends the canonical coin commitment representation.
func (value Commitment) AppendBinary(dst []byte) []byte {
	return append(dst, value[:]...)
}

// MarshalBinary returns the canonical coin commitment representation.
func (value Commitment) MarshalBinary() ([]byte, error) {
	return identifierBytes(value), nil
}

// Nonce is a shielded coin nonce.
type Nonce [IdentifierSize]byte

// ParseNonce decodes a fixed-width coin nonce.
func ParseNonce(data []byte) (Nonce, error) {
	return parseIdentifier[Nonce](data, "nonce")
}

// AppendBinary appends the canonical coin nonce representation.
func (value Nonce) AppendBinary(dst []byte) []byte {
	return append(dst, value[:]...)
}

// MarshalBinary returns the canonical coin nonce representation.
func (value Nonce) MarshalBinary() ([]byte, error) {
	return identifierBytes(value), nil
}

// SecretKey is the secret input to a shielded coin public key.
type SecretKey [IdentifierSize]byte

// ParseSecretKey decodes a fixed-width shielded coin secret key.
func ParseSecretKey(data []byte) (SecretKey, error) {
	return parseIdentifier[SecretKey](data, "coin secret key")
}

// AppendBinary appends the canonical coin secret-key representation.
func (value SecretKey) AppendBinary(dst []byte) []byte {
	return append(dst, value[:]...)
}

// MarshalBinary returns the canonical coin secret-key representation.
func (value SecretKey) MarshalBinary() ([]byte, error) {
	return identifierBytes(value), nil
}

// String redacts the coin secret key.
func (value SecretKey) String() string {
	return "<coin secret key>"
}

// PublicKey derives the persistent public identifier for value.
func (value SecretKey) PublicKey() PublicKey {
	const domain = "midnight:zswap-pk[v1]"
	data := make([]byte, 0, len(domain)+IdentifierSize)
	data = append(data, domain...)
	data = append(data, value[:]...)
	return PublicKey(ledgercrypto.PersistentHash(data))
}

// PublicKey identifies a shielded coin owner.
type PublicKey [IdentifierSize]byte

// ParsePublicKey decodes a fixed-width shielded coin public key.
func ParsePublicKey(data []byte) (PublicKey, error) {
	return parseIdentifier[PublicKey](data, "coin public key")
}

// AppendBinary appends the canonical coin public-key representation.
func (value PublicKey) AppendBinary(dst []byte) []byte {
	return append(dst, value[:]...)
}

// MarshalBinary returns the canonical coin public-key representation.
func (value PublicKey) MarshalBinary() ([]byte, error) {
	return identifierBytes(value), nil
}
