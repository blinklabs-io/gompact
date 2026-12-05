// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
)

const (
	// SchnorrKeySize is the canonical signing-key and x-only verifying-key
	// encoding size.
	SchnorrKeySize = 32
	// SchnorrSignatureSize is the canonical BIP340 signature encoding size.
	SchnorrSignatureSize = 64
)

var (
	ErrInvalidSigningKey   = errors.New("invalid ledger-8 Schnorr signing key")
	ErrInvalidVerifyingKey = errors.New(
		"invalid ledger-8 Schnorr verifying key",
	)
	ErrInvalidSignature = errors.New("invalid ledger-8 Schnorr signature")
)

// SigningKey is a canonical BIP340 secp256k1 secret scalar whose public point
// has an even y-coordinate.
type SigningKey struct {
	encoded [SchnorrKeySize]byte
}

// VerifyingKey is a BIP340 x-only secp256k1 public key.
type VerifyingKey struct {
	encoded [SchnorrKeySize]byte
}

// Signature is a canonical BIP340 Schnorr signature.
type Signature struct {
	encoded [SchnorrSignatureSize]byte
}

// ParseSigningKey parses a big-endian secp256k1 secret scalar and normalizes
// it to the even-y form used by ledger 8.
func ParseSigningKey(data []byte) (SigningKey, error) {
	if len(data) != SchnorrKeySize {
		return SigningKey{}, fmt.Errorf(
			"%w: got %d bytes, want %d",
			ErrInvalidSigningKey,
			len(data),
			SchnorrKeySize,
		)
	}
	var scalar btcec.ModNScalar
	if overflow := scalar.SetByteSlice(data); overflow || scalar.IsZero() {
		return SigningKey{}, fmt.Errorf(
			"%w: scalar is outside 1..n-1",
			ErrInvalidSigningKey,
		)
	}
	privateKey := btcec.PrivKeyFromScalar(&scalar)
	oddY := privateKey.PubKey().SerializeCompressed()[0] == 0x03
	privateKey.Zero()
	if oddY {
		scalar.Negate()
	}
	encoded := scalar.Bytes()
	scalar.Zero()
	return SigningKey{encoded: encoded}, nil
}

// GenerateSigningKey samples and normalizes a ledger-8 signing key using
// random as its entropy source.
func GenerateSigningKey(random io.Reader) (SigningKey, error) {
	if random == nil {
		return SigningKey{}, fmt.Errorf(
			"%w: nil entropy source",
			ErrInvalidSigningKey,
		)
	}
	for {
		var encoded [SchnorrKeySize]byte
		if _, err := io.ReadFull(random, encoded[:]); err != nil {
			return SigningKey{}, fmt.Errorf(
				"%w: read entropy: %w",
				ErrInvalidSigningKey,
				err,
			)
		}
		key, err := ParseSigningKey(encoded[:])
		clear(encoded[:])
		if err == nil {
			return key, nil
		}
	}
}

// ParseVerifyingKey parses a ledger-8 x-only public key and selects its
// even-y secp256k1 point.
func ParseVerifyingKey(data []byte) (VerifyingKey, error) {
	key, err := schnorr.ParsePubKey(data)
	if err != nil {
		return VerifyingKey{}, fmt.Errorf("%w: %w", ErrInvalidVerifyingKey, err)
	}
	var encoded [SchnorrKeySize]byte
	copy(encoded[:], schnorr.SerializePubKey(key))
	return VerifyingKey{encoded: encoded}, nil
}

// ParseSignature parses a canonical 64-byte BIP340 signature.
func ParseSignature(data []byte) (Signature, error) {
	parsed, err := schnorr.ParseSignature(data)
	if err != nil {
		return Signature{}, fmt.Errorf("%w: %w", ErrInvalidSignature, err)
	}
	var encoded [SchnorrSignatureSize]byte
	copy(encoded[:], parsed.Serialize())
	return Signature{encoded: encoded}, nil
}

// Bytes returns the canonical big-endian secret-scalar encoding.
func (key SigningKey) Bytes() [SchnorrKeySize]byte {
	return key.encoded
}

// VerifyingKey derives the x-only public key for key.
func (key SigningKey) VerifyingKey() (VerifyingKey, error) {
	canonical, err := ParseSigningKey(key.encoded[:])
	if err != nil {
		return VerifyingKey{}, err
	}
	privateKey, _ := btcec.PrivKeyFromBytes(canonical.encoded[:])
	clear(canonical.encoded[:])
	defer privateKey.Zero()
	var encoded [SchnorrKeySize]byte
	copy(encoded[:], schnorr.SerializePubKey(privateKey.PubKey()))
	return VerifyingKey{encoded: encoded}, nil
}

// Sign hashes message with SHA-256 and creates a randomized BIP340 signature.
func (key SigningKey) Sign(
	random io.Reader,
	message []byte,
) (Signature, error) {
	canonical, err := ParseSigningKey(key.encoded[:])
	if err != nil {
		return Signature{}, err
	}
	if random == nil {
		return Signature{}, fmt.Errorf(
			"%w: nil entropy source",
			ErrInvalidSignature,
		)
	}
	var auxiliary [SchnorrKeySize]byte
	defer clear(auxiliary[:])
	if _, err := io.ReadFull(random, auxiliary[:]); err != nil {
		return Signature{}, fmt.Errorf(
			"%w: read auxiliary randomness: %w",
			ErrInvalidSignature,
			err,
		)
	}
	privateKey, _ := btcec.PrivKeyFromBytes(canonical.encoded[:])
	clear(canonical.encoded[:])
	defer privateKey.Zero()
	digest := sha256.Sum256(message)
	signature, err := schnorr.Sign(
		privateKey,
		digest[:],
		schnorr.CustomNonce(auxiliary),
	)
	if err != nil {
		return Signature{}, fmt.Errorf("%w: %w", ErrInvalidSignature, err)
	}
	var encoded [SchnorrSignatureSize]byte
	copy(encoded[:], signature.Serialize())
	return Signature{encoded: encoded}, nil
}

// Bytes returns the canonical x-only public-key encoding.
func (key VerifyingKey) Bytes() [SchnorrKeySize]byte {
	return key.encoded
}

// Verify reports whether signature authorizes message for key.
func (key VerifyingKey) Verify(message []byte, signature Signature) bool {
	publicKey, err := schnorr.ParsePubKey(key.encoded[:])
	if err != nil {
		return false
	}
	parsedSignature, err := schnorr.ParseSignature(signature.encoded[:])
	if err != nil {
		return false
	}
	digest := sha256.Sum256(message)
	return parsedSignature.Verify(digest[:], publicKey)
}

// Bytes returns the canonical signature encoding.
func (signature Signature) Bytes() [SchnorrSignatureSize]byte {
	return signature.encoded
}
