// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"errors"
	"fmt"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
	"github.com/blinklabs-io/gompact/internal/ledger8/serialize"
)

var ErrInvalidShieldedOutputInstruction = errors.New(
	"invalid ledger-8 shielded output instruction",
)

// OutputInstructionShielded describes a shielded output created by a system
// transaction.
type OutputInstructionShielded struct {
	Amount    coin.Amount
	TargetKey coin.PublicKey
}

// ParseOutputInstructionShielded decodes a canonical shielded output
// instruction.
func ParseOutputInstructionShielded(
	data []byte,
) (OutputInstructionShielded, error) {
	reader := serialize.NewReader(data)
	value, err := readOutputInstructionShielded(reader)
	if err != nil {
		return OutputInstructionShielded{}, err
	}
	if err := reader.Done(); err != nil {
		return OutputInstructionShielded{}, fmt.Errorf(
			"%w: %w",
			ErrInvalidShieldedOutputInstruction,
			err,
		)
	}
	return value, nil
}

func readOutputInstructionShielded(
	reader *serialize.Reader,
) (OutputInstructionShielded, error) {
	amountBytes, err := reader.ScaleBigInt(coin.AmountSize)
	if err != nil {
		return OutputInstructionShielded{}, fmt.Errorf(
			"%w: amount: %w",
			ErrInvalidShieldedOutputInstruction,
			err,
		)
	}
	amount, err := coin.ParseAmount(amountBytes)
	if err != nil {
		return OutputInstructionShielded{}, fmt.Errorf(
			"%w: amount: %w",
			ErrInvalidShieldedOutputInstruction,
			err,
		)
	}
	targetBytes, err := reader.Fixed(coin.IdentifierSize)
	if err != nil {
		return OutputInstructionShielded{}, fmt.Errorf(
			"%w: target key: %w",
			ErrInvalidShieldedOutputInstruction,
			err,
		)
	}
	target, err := coin.ParsePublicKey(targetBytes)
	if err != nil {
		return OutputInstructionShielded{}, fmt.Errorf(
			"%w: target key: %w",
			ErrInvalidShieldedOutputInstruction,
			err,
		)
	}
	return OutputInstructionShielded{Amount: amount, TargetKey: target}, nil
}

// AppendBinary appends the canonical shielded output instruction.
func (value OutputInstructionShielded) AppendBinary(dst []byte) []byte {
	var writer serialize.Writer
	if err := writer.ScaleBigInt(value.Amount.AppendBinary(nil)); err != nil {
		panic("ledger-8 u128 amount exceeds SCALE encoder capacity")
	}
	writer.Fixed(value.TargetKey[:])
	return append(dst, writer.BytesValue()...)
}

// MarshalBinary returns the canonical shielded output instruction.
func (value OutputInstructionShielded) MarshalBinary() ([]byte, error) {
	return value.AppendBinary(nil), nil
}
