// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
)

const (
	TransactionHashSize       = sha256.Size
	TransactionIdentifierSize = 1 + coin.IdentifierSize
)

var (
	ErrInvalidTransactionHash = errors.New(
		"invalid ledger-8 transaction hash",
	)
	ErrInvalidTransactionIdentifier = errors.New(
		"invalid ledger-8 transaction identifier",
	)
)

// TransactionHash is the SHA-256 digest of a canonical tagged transaction.
type TransactionHash [TransactionHashSize]byte

// ParseTransactionHash decodes a fixed-width transaction hash.
func ParseTransactionHash(data []byte) (TransactionHash, error) {
	if len(data) != TransactionHashSize {
		return TransactionHash{}, fmt.Errorf(
			"%w: got %d bytes, want %d",
			ErrInvalidTransactionHash,
			len(data),
			TransactionHashSize,
		)
	}
	var result TransactionHash
	copy(result[:], data)
	return result, nil
}

// AppendBinary appends the canonical transaction-hash representation.
func (value TransactionHash) AppendBinary(dst []byte) []byte {
	return append(dst, value[:]...)
}

// MarshalBinary returns the canonical transaction-hash representation.
func (value TransactionHash) MarshalBinary() ([]byte, error) {
	return value.AppendBinary(make([]byte, 0, TransactionHashSize)), nil
}

// TransactionIdentifierKind selects the merged or unique ledger-8 identity.
type TransactionIdentifierKind uint8

const (
	MergedTransactionIdentifier TransactionIdentifierKind = iota
	UniqueTransactionIdentifier
)

// TransactionIdentifier identifies a merged standard-transaction effect or a
// unique transaction-created output.
type TransactionIdentifier struct {
	kind  TransactionIdentifierKind
	value [coin.IdentifierSize]byte
}

// ParseTransactionIdentifier decodes a canonical transaction identifier.
func ParseTransactionIdentifier(data []byte) (TransactionIdentifier, error) {
	if len(data) != TransactionIdentifierSize {
		return TransactionIdentifier{}, fmt.Errorf(
			"%w: got %d bytes, want %d",
			ErrInvalidTransactionIdentifier,
			len(data),
			TransactionIdentifierSize,
		)
	}
	kind := TransactionIdentifierKind(data[0])
	if kind != MergedTransactionIdentifier &&
		kind != UniqueTransactionIdentifier {
		return TransactionIdentifier{}, fmt.Errorf(
			"%w: variant %d",
			ErrInvalidTransactionIdentifier,
			kind,
		)
	}
	var value [coin.IdentifierSize]byte
	copy(value[:], data[1:])
	return TransactionIdentifier{kind: kind, value: value}, nil
}

// Kind returns the identifier's Rust enum variant.
func (value TransactionIdentifier) Kind() TransactionIdentifierKind {
	return value.kind
}

// Value returns the merged Pedersen commitment or unique persistent hash.
func (value TransactionIdentifier) Value() [coin.IdentifierSize]byte {
	return value.value
}

// AppendBinary appends the canonical transaction-identifier representation.
func (value TransactionIdentifier) AppendBinary(dst []byte) []byte {
	dst = append(dst, byte(value.kind))
	return append(dst, value.value[:]...)
}

// MarshalBinary returns the canonical transaction-identifier representation.
func (value TransactionIdentifier) MarshalBinary() ([]byte, error) {
	if value.kind != MergedTransactionIdentifier &&
		value.kind != UniqueTransactionIdentifier {
		return nil, fmt.Errorf(
			"%w: variant %d",
			ErrInvalidTransactionIdentifier,
			value.kind,
		)
	}
	return value.AppendBinary(
		make([]byte, 0, TransactionIdentifierSize),
	), nil
}

func newUniqueTransactionIdentifier(hash IntentHash) TransactionIdentifier {
	return TransactionIdentifier{
		kind:  UniqueTransactionIdentifier,
		value: hash,
	}
}

// TransactionHash returns the SHA-256 hash of the canonical deployed
// proven, signed, and bound transaction encoding.
func (transaction ClaimRewardsTransaction) TransactionHash() (
	TransactionHash,
	error,
) {
	encoded, err := EncodeTaggedClaimRewardsLedgerTransaction(transaction)
	if err != nil {
		return TransactionHash{}, err
	}
	return sha256.Sum256(encoded), nil
}

// Identifiers returns the claim's unique unshielded NIGHT output identifier.
func (transaction ClaimRewardsTransaction) Identifiers() []TransactionIdentifier {
	hash := OutputInstructionUnshielded{
		Amount:        transaction.Value,
		TargetAddress: coin.UserAddressFromVerifyingKey(transaction.Owner),
		Nonce:         transaction.Nonce,
	}.IntentHash(coin.NightTokenType())
	return []TransactionIdentifier{newUniqueTransactionIdentifier(hash)}
}

// SystemTransactionHash returns the SHA-256 hash of a canonical tagged
// system transaction.
func SystemTransactionHash(
	transaction SystemTransaction,
) (TransactionHash, error) {
	encoded, err := EncodeTaggedSystemTransaction(transaction)
	if err != nil {
		return TransactionHash{}, err
	}
	return sha256.Sum256(encoded), nil
}
