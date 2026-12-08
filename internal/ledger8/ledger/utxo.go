// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

// Package ledger implements ledger-8 transaction and state primitives.
package ledger

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
	ledgercrypto "github.com/blinklabs-io/gompact/internal/ledger8/crypto"
	"github.com/blinklabs-io/gompact/internal/ledger8/serialize"
)

const IntentHashSize = coin.IdentifierSize

var (
	ErrInvalidIntentHash = errors.New("invalid ledger-8 intent hash")
	ErrInvalidTimestamp  = errors.New("invalid ledger-8 timestamp")
	ErrInvalidUTXO       = errors.New("invalid ledger-8 unshielded UTXO")
)

// IntentHash identifies the intent that created an unshielded output.
type IntentHash [IntentHashSize]byte

// ParseIntentHash decodes a fixed-width intent hash.
func ParseIntentHash(data []byte) (IntentHash, error) {
	if len(data) != IntentHashSize {
		return IntentHash{}, fmt.Errorf(
			"%w: got %d bytes, want %d",
			ErrInvalidIntentHash,
			len(data),
			IntentHashSize,
		)
	}
	var result IntentHash
	copy(result[:], data)
	return result, nil
}

// AppendBinary appends the canonical intent-hash representation.
func (value IntentHash) AppendBinary(dst []byte) []byte {
	return append(dst, value[:]...)
}

// MarshalBinary returns the canonical intent-hash representation.
func (value IntentHash) MarshalBinary() ([]byte, error) {
	return value.AppendBinary(make([]byte, 0, IntentHashSize)), nil
}

// Timestamp is seconds since the Unix epoch.
type Timestamp uint64

// ParseTimestamp decodes a canonical SCALE-encoded timestamp.
func ParseTimestamp(data []byte) (Timestamp, error) {
	reader := serialize.NewReader(data)
	encoded, err := reader.ScaleBigInt(8)
	if err != nil {
		return 0, fmt.Errorf(
			"%w: %w",
			ErrInvalidTimestamp,
			err,
		)
	}
	if err := reader.Done(); err != nil {
		return 0, fmt.Errorf("%w: %w", ErrInvalidTimestamp, err)
	}
	return Timestamp(binary.LittleEndian.Uint64(encoded)), nil
}

// Seconds returns the timestamp as seconds since the Unix epoch.
func (value Timestamp) Seconds() uint64 {
	return uint64(value)
}

// AppendBinary appends the canonical SCALE-encoded timestamp representation.
func (value Timestamp) AppendBinary(dst []byte) []byte {
	encoded := make([]byte, 8)
	binary.LittleEndian.PutUint64(encoded, uint64(value))
	return appendScaleBigInt(dst, encoded)
}

// MarshalBinary returns the canonical timestamp representation.
func (value Timestamp) MarshalBinary() ([]byte, error) {
	return value.AppendBinary(nil), nil
}

// UTXO is an unspent unshielded transaction output.
type UTXO struct {
	Value      coin.Amount
	Owner      coin.UserAddress
	Type       coin.UnshieldedTokenType
	IntentHash IntentHash
	OutputNo   uint32
}

// ParseUTXO decodes a canonical unshielded UTXO.
func ParseUTXO(data []byte) (UTXO, error) {
	reader := serialize.NewReader(data)
	value, err := readScaleAmount(reader)
	if err != nil {
		return UTXO{}, fmt.Errorf("%w: value: %w", ErrInvalidUTXO, err)
	}
	ownerBytes, err := reader.Fixed(coin.IdentifierSize)
	if err != nil {
		return UTXO{}, fmt.Errorf("%w: owner: %w", ErrInvalidUTXO, err)
	}
	owner, err := coin.ParseUserAddress(ownerBytes)
	if err != nil {
		return UTXO{}, fmt.Errorf("%w: owner: %w", ErrInvalidUTXO, err)
	}
	tokenBytes, err := reader.Fixed(coin.IdentifierSize)
	if err != nil {
		return UTXO{}, fmt.Errorf("%w: token type: %w", ErrInvalidUTXO, err)
	}
	tokenType, err := coin.ParseUnshieldedTokenType(tokenBytes)
	if err != nil {
		return UTXO{}, fmt.Errorf("%w: token type: %w", ErrInvalidUTXO, err)
	}
	intentBytes, err := reader.Fixed(IntentHashSize)
	if err != nil {
		return UTXO{}, fmt.Errorf("%w: intent hash: %w", ErrInvalidUTXO, err)
	}
	intentHash, err := ParseIntentHash(intentBytes)
	if err != nil {
		return UTXO{}, fmt.Errorf("%w: intent hash: %w", ErrInvalidUTXO, err)
	}
	outputNo, err := readScaleUint32(reader)
	if err != nil {
		return UTXO{}, fmt.Errorf("%w: output number: %w", ErrInvalidUTXO, err)
	}
	if err := reader.Done(); err != nil {
		return UTXO{}, fmt.Errorf("%w: %w", ErrInvalidUTXO, err)
	}
	return UTXO{
		Value:      value,
		Owner:      owner,
		Type:       tokenType,
		IntentHash: intentHash,
		OutputNo:   outputNo,
	}, nil
}

// Output returns the output payload that created value.
func (value UTXO) Output() UTXOOutput {
	return UTXOOutput{
		Value: value.Value,
		Owner: value.Owner,
		Type:  value.Type,
	}
}

// AppendBinary appends the canonical unshielded UTXO representation.
func (value UTXO) AppendBinary(dst []byte) []byte {
	dst = appendScaleAmount(dst, value.Value)
	dst = value.Owner.AppendBinary(dst)
	dst = value.Type.AppendBinary(dst)
	dst = value.IntentHash.AppendBinary(dst)
	return appendScaleUint32(dst, value.OutputNo)
}

// MarshalBinary returns the canonical unshielded UTXO representation.
func (value UTXO) MarshalBinary() ([]byte, error) {
	return value.AppendBinary(nil), nil
}

// UTXOOutput describes a newly created unshielded output.
type UTXOOutput struct {
	Value coin.Amount
	Owner coin.UserAddress
	Type  coin.UnshieldedTokenType
}

// ParseUTXOOutput decodes a canonical unshielded output.
func ParseUTXOOutput(data []byte) (UTXOOutput, error) {
	reader := serialize.NewReader(data)
	value, err := readScaleAmount(reader)
	if err != nil {
		return UTXOOutput{}, fmt.Errorf("%w: value: %w", ErrInvalidUTXO, err)
	}
	ownerBytes, err := reader.Fixed(coin.IdentifierSize)
	if err != nil {
		return UTXOOutput{}, fmt.Errorf("%w: owner: %w", ErrInvalidUTXO, err)
	}
	owner, err := coin.ParseUserAddress(ownerBytes)
	if err != nil {
		return UTXOOutput{}, fmt.Errorf("%w: owner: %w", ErrInvalidUTXO, err)
	}
	tokenBytes, err := reader.Fixed(coin.IdentifierSize)
	if err != nil {
		return UTXOOutput{}, fmt.Errorf(
			"%w: token type: %w",
			ErrInvalidUTXO,
			err,
		)
	}
	tokenType, err := coin.ParseUnshieldedTokenType(tokenBytes)
	if err != nil {
		return UTXOOutput{}, fmt.Errorf(
			"%w: token type: %w",
			ErrInvalidUTXO,
			err,
		)
	}
	if err := reader.Done(); err != nil {
		return UTXOOutput{}, fmt.Errorf("%w: %w", ErrInvalidUTXO, err)
	}
	return UTXOOutput{
		Value: value,
		Owner: owner,
		Type:  tokenType,
	}, nil
}

// AppendBinary appends the canonical unshielded-output representation.
func (value UTXOOutput) AppendBinary(dst []byte) []byte {
	dst = appendScaleAmount(dst, value.Value)
	dst = value.Owner.AppendBinary(dst)
	return value.Type.AppendBinary(dst)
}

// MarshalBinary returns the canonical unshielded-output representation.
func (value UTXOOutput) MarshalBinary() ([]byte, error) {
	return value.AppendBinary(nil), nil
}

// UTXOSpend identifies an unshielded output and exposes its authorization key.
type UTXOSpend struct {
	Value      coin.Amount
	Owner      ledgercrypto.VerifyingKey
	Type       coin.UnshieldedTokenType
	IntentHash IntentHash
	OutputNo   uint32
}

// ParseUTXOSpend decodes a canonical unshielded spend.
func ParseUTXOSpend(data []byte) (UTXOSpend, error) {
	reader := serialize.NewReader(data)
	value, err := readScaleAmount(reader)
	if err != nil {
		return UTXOSpend{}, fmt.Errorf("%w: value: %w", ErrInvalidUTXO, err)
	}
	ownerBytes, err := reader.Fixed(ledgercrypto.SchnorrKeySize)
	if err != nil {
		return UTXOSpend{}, fmt.Errorf("%w: owner: %w", ErrInvalidUTXO, err)
	}
	owner, err := ledgercrypto.ParseVerifyingKey(ownerBytes)
	if err != nil {
		return UTXOSpend{}, fmt.Errorf("%w: owner: %w", ErrInvalidUTXO, err)
	}
	tokenBytes, err := reader.Fixed(coin.IdentifierSize)
	if err != nil {
		return UTXOSpend{}, fmt.Errorf(
			"%w: token type: %w",
			ErrInvalidUTXO,
			err,
		)
	}
	tokenType, err := coin.ParseUnshieldedTokenType(tokenBytes)
	if err != nil {
		return UTXOSpend{}, fmt.Errorf(
			"%w: token type: %w",
			ErrInvalidUTXO,
			err,
		)
	}
	intentBytes, err := reader.Fixed(IntentHashSize)
	if err != nil {
		return UTXOSpend{}, fmt.Errorf(
			"%w: intent hash: %w",
			ErrInvalidUTXO,
			err,
		)
	}
	intentHash, err := ParseIntentHash(intentBytes)
	if err != nil {
		return UTXOSpend{}, fmt.Errorf(
			"%w: intent hash: %w",
			ErrInvalidUTXO,
			err,
		)
	}
	outputNo, err := readScaleUint32(reader)
	if err != nil {
		return UTXOSpend{}, fmt.Errorf(
			"%w: output number: %w",
			ErrInvalidUTXO,
			err,
		)
	}
	if err := reader.Done(); err != nil {
		return UTXOSpend{}, fmt.Errorf("%w: %w", ErrInvalidUTXO, err)
	}
	return UTXOSpend{
		Value:      value,
		Owner:      owner,
		Type:       tokenType,
		IntentHash: intentHash,
		OutputNo:   outputNo,
	}, nil
}

// UTXO returns the state key spent by value.
func (value UTXOSpend) UTXO() UTXO {
	return UTXO{
		Value:      value.Value,
		Owner:      coin.UserAddressFromVerifyingKey(value.Owner),
		Type:       value.Type,
		IntentHash: value.IntentHash,
		OutputNo:   value.OutputNo,
	}
}

// AppendBinary appends the canonical unshielded-spend representation.
func (value UTXOSpend) AppendBinary(dst []byte) []byte {
	dst = appendScaleAmount(dst, value.Value)
	owner := value.Owner.Bytes()
	dst = append(dst, owner[:]...)
	dst = value.Type.AppendBinary(dst)
	dst = value.IntentHash.AppendBinary(dst)
	return appendScaleUint32(dst, value.OutputNo)
}

// MarshalBinary returns the canonical unshielded-spend representation.
func (value UTXOSpend) MarshalBinary() ([]byte, error) {
	return value.AppendBinary(nil), nil
}

// UTXOMetadata records when an unshielded output was created.
type UTXOMetadata struct {
	CreationTime Timestamp
}

// ParseUTXOMetadata decodes canonical unshielded-output metadata.
func ParseUTXOMetadata(data []byte) (UTXOMetadata, error) {
	creationTime, err := ParseTimestamp(data)
	if err != nil {
		return UTXOMetadata{}, fmt.Errorf(
			"%w: creation time: %w",
			ErrInvalidUTXO,
			err,
		)
	}
	return UTXOMetadata{CreationTime: creationTime}, nil
}

// AppendBinary appends the canonical unshielded-output metadata representation.
func (value UTXOMetadata) AppendBinary(dst []byte) []byte {
	return value.CreationTime.AppendBinary(dst)
}

// MarshalBinary returns the canonical unshielded-output metadata representation.
func (value UTXOMetadata) MarshalBinary() ([]byte, error) {
	return value.AppendBinary(nil), nil
}

func readScaleAmount(reader *serialize.Reader) (coin.Amount, error) {
	data, err := reader.ScaleBigInt(coin.AmountSize)
	if err != nil {
		return coin.Amount{}, err
	}
	return coin.ParseAmount(data)
}

func readScaleUint32(reader *serialize.Reader) (uint32, error) {
	data, err := reader.ScaleBigInt(4)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(data), nil
}

func appendScaleAmount(dst []byte, value coin.Amount) []byte {
	return appendScaleBigInt(dst, value.AppendBinary(nil))
}

func appendScaleUint32(dst []byte, value uint32) []byte {
	encoded := make([]byte, 4)
	binary.LittleEndian.PutUint32(encoded, value)
	return appendScaleBigInt(dst, encoded)
}

func appendScaleBigInt(dst []byte, data []byte) []byte {
	var writer serialize.Writer
	if err := writer.ScaleBigInt(data); err != nil {
		panic("ledger integer exceeds SCALE encoder capacity")
	}
	return append(dst, writer.BytesValue()...)
}
