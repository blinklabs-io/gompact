// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"errors"
	"fmt"
	"io"

	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

var (
	ErrInvalidEncryptionKey = errors.New("invalid ledger-8 encryption key")
	ErrInvalidCiphertext    = errors.New("invalid ledger-8 field ciphertext")
	ErrDecryptionFailed     = errors.New("ledger-8 field decryption failed")
)

// EncryptionSecretKey is a scalar used by Midnight's field encryption.
type EncryptionSecretKey struct {
	scalar JubjubScalar
}

// String redacts the key's scalar.
func (key EncryptionSecretKey) String() string {
	return "<encryption secret key>"
}

// GoString redacts the key's scalar in Go-syntax formatting.
func (key EncryptionSecretKey) GoString() string {
	return key.String()
}

// NewEncryptionSecretKey samples a non-zero secret scalar. random must provide
// cryptographically secure entropy.
func NewEncryptionSecretKey(random io.Reader) (EncryptionSecretKey, error) {
	scalar, err := randomJubjubScalar(random)
	if err != nil {
		return EncryptionSecretKey{}, fmt.Errorf(
			"%w: %w",
			ErrInvalidEncryptionKey,
			err,
		)
	}
	return EncryptionSecretKey{scalar: scalar}, nil
}

// EncryptionSecretKeyFromUniform reduces 64 little-endian bytes into the
// embedded scalar field.
func EncryptionSecretKeyFromUniform(value [64]byte) EncryptionSecretKey {
	return EncryptionSecretKey{scalar: JubjubScalarFromUniform(value)}
}

// ParseEncryptionSecretKey decodes a canonical little-endian scalar.
func ParseEncryptionSecretKey(data []byte) (EncryptionSecretKey, error) {
	scalar, err := ParseJubjubScalar(data)
	if err != nil {
		return EncryptionSecretKey{}, fmt.Errorf(
			"%w: %w",
			ErrInvalidEncryptionKey,
			err,
		)
	}
	return EncryptionSecretKey{scalar: scalar}, nil
}

// Bytes returns the canonical secret-key representation.
func (key EncryptionSecretKey) Bytes() [JubjubEncodingSize]byte {
	return key.scalar.Bytes()
}

// Clear overwrites key with zeroes.
func (key *EncryptionSecretKey) Clear() {
	if key != nil {
		clear(key.scalar[:])
	}
}

// PublicKey derives the corresponding encryption public key.
func (key EncryptionSecretKey) PublicKey() EncryptionPublicKey {
	return EncryptionPublicKey{
		point: JubjubGenerator().ScalarMul(key.scalar),
	}
}

// Decrypt authenticates and decrypts a field ciphertext.
func (key EncryptionSecretKey) Decrypt(
	ciphertext FieldCiphertext,
) ([]blsfr.Element, error) {
	if ciphertext.challenge.IsIdentity() || len(ciphertext.elements) == 0 {
		return nil, ErrDecryptionFailed
	}
	shared := ciphertext.challenge.ScalarMul(key.scalar)
	maskKey, err := encryptionMaskKey(shared)
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	plain := make([]blsfr.Element, len(ciphertext.elements))
	for index := range ciphertext.elements {
		mask := PoseidonHash2(maskKey, blsfr.NewElement(uint64(index)))
		plain[index].Sub(&ciphertext.elements[index], &mask)
	}
	if !plain[0].IsZero() {
		return nil, ErrDecryptionFailed
	}
	return plain[1:], nil
}

// EncryptionPublicKey is a Jubjub point used by Midnight's field encryption.
type EncryptionPublicKey struct {
	point JubjubPoint
}

// ParseEncryptionPublicKey decodes a compressed public key.
func ParseEncryptionPublicKey(data []byte) (EncryptionPublicKey, error) {
	point, err := ParseJubjubPoint(data)
	if err != nil {
		return EncryptionPublicKey{}, fmt.Errorf(
			"%w: %w",
			ErrInvalidEncryptionKey,
			err,
		)
	}
	return EncryptionPublicKey{point: point}, nil
}

// Bytes returns the compressed public-key representation.
func (key EncryptionPublicKey) Bytes() [JubjubEncodingSize]byte {
	return key.point.Bytes()
}

// Encrypt encrypts plaintext with a fresh non-zero ephemeral scalar. random
// must provide cryptographically secure entropy.
func (key EncryptionPublicKey) Encrypt(
	random io.Reader,
	plaintext []blsfr.Element,
) (FieldCiphertext, error) {
	if key.point.IsIdentity() {
		return FieldCiphertext{}, fmt.Errorf(
			"%w: identity public key",
			ErrInvalidEncryptionKey,
		)
	}
	ephemeral, err := randomJubjubScalar(random)
	if err != nil {
		return FieldCiphertext{}, fmt.Errorf(
			"%w: sample ephemeral scalar: %w",
			ErrInvalidCiphertext,
			err,
		)
	}
	challenge := JubjubGenerator().ScalarMul(ephemeral)
	shared := key.point.ScalarMul(ephemeral)
	maskKey, err := encryptionMaskKey(shared)
	if err != nil {
		return FieldCiphertext{}, err
	}
	elements := make([]blsfr.Element, len(plaintext)+1)
	elements[0] = PoseidonHash2(maskKey, blsfr.Element{})
	for index, value := range plaintext {
		mask := PoseidonHash2(maskKey, blsfr.NewElement(uint64(index+1)))
		elements[index+1].Add(&mask, &value)
	}
	return FieldCiphertext{
		challenge: challenge,
		elements:  elements,
	}, nil
}

func encryptionMaskKey(shared JubjubPoint) (blsfr.Element, error) {
	x, y, ok := shared.Coordinates()
	if !ok {
		return blsfr.Element{}, fmt.Errorf(
			"%w: identity shared point",
			ErrInvalidCiphertext,
		)
	}
	return PoseidonHash2(x, y), nil
}

// FieldCiphertext contains an ephemeral challenge and encrypted field
// elements. The first encrypted element authenticates successful decryption.
type FieldCiphertext struct {
	challenge JubjubPoint
	elements  []blsfr.Element
}

// NewFieldCiphertext validates and copies ciphertext components.
func NewFieldCiphertext(
	challenge JubjubPoint,
	elements []blsfr.Element,
) (FieldCiphertext, error) {
	if challenge.IsIdentity() {
		return FieldCiphertext{}, fmt.Errorf(
			"%w: identity challenge",
			ErrInvalidCiphertext,
		)
	}
	return FieldCiphertext{
		challenge: challenge,
		elements:  append([]blsfr.Element(nil), elements...),
	}, nil
}

// Challenge returns the ciphertext's ephemeral subgroup point.
func (ciphertext FieldCiphertext) Challenge() JubjubPoint {
	return ciphertext.challenge
}

// Elements returns a copy of the encrypted field elements.
func (ciphertext FieldCiphertext) Elements() []blsfr.Element {
	return append([]blsfr.Element(nil), ciphertext.elements...)
}
