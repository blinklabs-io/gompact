// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"errors"
	"fmt"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
	ledgercrypto "github.com/blinklabs-io/gompact/internal/ledger8/crypto"
	"github.com/blinklabs-io/gompact/internal/ledger8/serialize"
)

const unshieldedOutputHashDomain = "midnight:hash-output-instruction-unshielded:"

var ErrInvalidUnshieldedOutputInstruction = errors.New(
	"invalid ledger-8 unshielded output instruction",
)

// OutputInstructionUnshielded describes a public output created by a system
// transaction.
type OutputInstructionUnshielded struct {
	Amount        coin.Amount
	TargetAddress coin.UserAddress
	Nonce         coin.Nonce
}

// ParseOutputInstructionUnshielded decodes a canonical unshielded output
// instruction.
func ParseOutputInstructionUnshielded(
	data []byte,
) (OutputInstructionUnshielded, error) {
	reader := serialize.NewReader(data)
	value, err := readOutputInstructionUnshielded(reader)
	if err != nil {
		return OutputInstructionUnshielded{}, err
	}
	if err := reader.Done(); err != nil {
		return OutputInstructionUnshielded{}, fmt.Errorf(
			"%w: %w",
			ErrInvalidUnshieldedOutputInstruction,
			err,
		)
	}
	return value, nil
}

func readOutputInstructionUnshielded(
	reader *serialize.Reader,
) (OutputInstructionUnshielded, error) {
	amountBytes, err := reader.ScaleBigInt(coin.AmountSize)
	if err != nil {
		return OutputInstructionUnshielded{}, fmt.Errorf(
			"%w: amount: %w",
			ErrInvalidUnshieldedOutputInstruction,
			err,
		)
	}
	amount, err := coin.ParseAmount(amountBytes)
	if err != nil {
		return OutputInstructionUnshielded{}, fmt.Errorf(
			"%w: amount: %w",
			ErrInvalidUnshieldedOutputInstruction,
			err,
		)
	}
	targetBytes, err := reader.Fixed(coin.IdentifierSize)
	if err != nil {
		return OutputInstructionUnshielded{}, fmt.Errorf(
			"%w: target address: %w",
			ErrInvalidUnshieldedOutputInstruction,
			err,
		)
	}
	target, err := coin.ParseUserAddress(targetBytes)
	if err != nil {
		return OutputInstructionUnshielded{}, fmt.Errorf(
			"%w: target address: %w",
			ErrInvalidUnshieldedOutputInstruction,
			err,
		)
	}
	nonceBytes, err := reader.Fixed(coin.IdentifierSize)
	if err != nil {
		return OutputInstructionUnshielded{}, fmt.Errorf(
			"%w: nonce: %w",
			ErrInvalidUnshieldedOutputInstruction,
			err,
		)
	}
	nonce, err := coin.ParseNonce(nonceBytes)
	if err != nil {
		return OutputInstructionUnshielded{}, fmt.Errorf(
			"%w: nonce: %w",
			ErrInvalidUnshieldedOutputInstruction,
			err,
		)
	}
	return OutputInstructionUnshielded{
		Amount:        amount,
		TargetAddress: target,
		Nonce:         nonce,
	}, nil
}

// AppendBinary appends the canonical unshielded output instruction.
func (value OutputInstructionUnshielded) AppendBinary(dst []byte) []byte {
	var writer serialize.Writer
	if err := writer.ScaleBigInt(value.Amount.AppendBinary(nil)); err != nil {
		panic("ledger-8 u128 amount exceeds SCALE encoder capacity")
	}
	writer.Fixed(value.TargetAddress[:])
	writer.Fixed(value.Nonce[:])
	return append(dst, writer.BytesValue()...)
}

// MarshalBinary returns the canonical unshielded output instruction.
func (value OutputInstructionUnshielded) MarshalBinary() ([]byte, error) {
	return value.AppendBinary(nil), nil
}

// HashData returns the domain-separated data hashed for the output's intent.
func (value OutputInstructionUnshielded) HashData(
	tokenType coin.UnshieldedTokenType,
) []byte {
	data := make(
		[]byte,
		0,
		len(unshieldedOutputHashDomain)+coin.IdentifierSize+
			coin.AmountSize+1+coin.IdentifierSize*2,
	)
	data = append(data, unshieldedOutputHashDomain...)
	data = tokenType.AppendBinary(data)
	return value.AppendBinary(data)
}

// IntentHash returns the persistent identifier for the instructed output.
func (value OutputInstructionUnshielded) IntentHash(
	tokenType coin.UnshieldedTokenType,
) IntentHash {
	return IntentHash(ledgercrypto.PersistentHash(value.HashData(tokenType)))
}
