// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"errors"
	"fmt"
	"math"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
	"github.com/blinklabs-io/gompact/internal/ledger8/zswap"
)

var (
	ErrInvalidBalanceAccumulator = errors.New(
		"invalid ledger-8 balance accumulator",
	)
	ErrBalanceConversion = errors.New(
		"ledger-8 balance amount exceeds signed 128 bits",
	)
	ErrBalanceOutOfBounds = errors.New(
		"ledger-8 balance operation exceeds signed 128 bits",
	)
)

// BalanceOperation identifies an addition or subtraction from a transaction
// balance.
type BalanceOperation uint8

const (
	BalanceAddition BalanceOperation = iota
	BalanceSubtraction
)

type balanceKey struct {
	tokenType coin.TokenType
	segment   uint16
}

// BalanceAccumulator tracks signed transaction balances by token and logical
// segment.
type BalanceAccumulator struct {
	initialized bool
	values      map[balanceKey]zswap.SignedAmount
}

// NewBalanceAccumulator returns an empty initialized balance accumulator.
func NewBalanceAccumulator() BalanceAccumulator {
	return BalanceAccumulator{
		initialized: true,
		values:      make(map[balanceKey]zswap.SignedAmount),
	}
}

// ApplyAmount applies one unsigned balance contribution.
func (balance *BalanceAccumulator) ApplyAmount(
	tokenType coin.TokenType,
	segment uint16,
	amount coin.Amount,
	operation BalanceOperation,
) error {
	if balance == nil {
		return ErrInvalidBalanceAccumulator
	}
	if err := balance.validate(); err != nil {
		return err
	}
	if amount.High > math.MaxInt64 {
		return fmt.Errorf(
			"%w: token %v, segment %d",
			ErrBalanceConversion,
			tokenType,
			segment,
		)
	}
	operand := zswap.SignedAmount{
		Low:  amount.Low,
		High: int64(amount.High), // #nosec G115 -- bounded above
	}
	key := balanceKey{tokenType: tokenType, segment: segment}
	current := balance.values[key]
	var (
		next zswap.SignedAmount
		ok   bool
	)
	switch operation {
	case BalanceAddition:
		next, ok = current.AddChecked(operand)
	case BalanceSubtraction:
		next, ok = current.SubChecked(operand)
	default:
		return fmt.Errorf(
			"%w: unknown operation %d",
			ErrInvalidBalanceAccumulator,
			operation,
		)
	}
	if !ok {
		return fmt.Errorf(
			"%w: token %v, segment %d",
			ErrBalanceOutOfBounds,
			tokenType,
			segment,
		)
	}
	balance.values[key] = next
	return nil
}

// ApplySigned applies one signed Zswap delta using the same unsigned conversion
// rules as the Rust transaction balance check.
func (balance *BalanceAccumulator) ApplySigned(
	tokenType coin.TokenType,
	segment uint16,
	amount zswap.SignedAmount,
) error {
	operation := BalanceAddition
	if amount.IsNegative() {
		operation = BalanceSubtraction
	}
	return balance.ApplyAmount(
		tokenType,
		segment,
		amount.UnsignedAbs(),
		operation,
	)
}

// Value returns the accumulated balance for a token and logical segment.
func (balance *BalanceAccumulator) Value(
	tokenType coin.TokenType,
	segment uint16,
) zswap.SignedAmount {
	if balance == nil {
		return zswap.SignedAmount{}
	}
	return balance.values[balanceKey{tokenType: tokenType, segment: segment}]
}

// IsBalanced reports whether every accumulated token and segment equals zero.
func (balance *BalanceAccumulator) IsBalanced() bool {
	if balance == nil {
		return false
	}
	if balance.validate() != nil {
		return false
	}
	for _, value := range balance.values {
		if !value.IsZero() {
			return false
		}
	}
	return true
}

func (balance *BalanceAccumulator) validate() error {
	if balance == nil || !balance.initialized || balance.values == nil {
		return ErrInvalidBalanceAccumulator
	}
	return nil
}

func (balance *BalanceAccumulator) applyBatch(
	apply func(*BalanceAccumulator) error,
) error {
	if balance == nil {
		return ErrInvalidBalanceAccumulator
	}
	if err := balance.validate(); err != nil {
		return err
	}
	next := NewBalanceAccumulator()
	for key, value := range balance.values {
		next.values[key] = value
	}
	if err := apply(&next); err != nil {
		return err
	}
	balance.values = next.values
	return nil
}
