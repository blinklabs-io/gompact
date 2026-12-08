// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"errors"
	"math"
	"testing"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
	"github.com/blinklabs-io/gompact/internal/ledger8/zswap"
)

func TestBalanceAccumulatorAppliesAmountsByTokenAndSegment(t *testing.T) {
	balance := NewBalanceAccumulator()
	tokenA := coin.NewUnshieldedToken(coin.UnshieldedTokenType{0: 1})
	tokenB := coin.NewShieldedToken(coin.ShieldedTokenType{0: 2})
	if !balance.IsBalanced() {
		t.Fatal("new accumulator is not balanced")
	}
	if err := balance.ApplyAmount(
		tokenA,
		1,
		coin.AmountFromUint64(7),
		BalanceAddition,
	); err != nil {
		t.Fatalf("add token A: %v", err)
	}
	if err := balance.ApplyAmount(
		tokenB,
		1,
		coin.AmountFromUint64(3),
		BalanceAddition,
	); err != nil {
		t.Fatalf("add token B: %v", err)
	}
	if err := balance.ApplyAmount(
		tokenA,
		2,
		coin.AmountFromUint64(5),
		BalanceSubtraction,
	); err != nil {
		t.Fatalf("subtract segment 2: %v", err)
	}
	if got := balance.Value(tokenA, 1); got != zswap.SignedAmountFromInt64(7) {
		t.Fatalf("token A segment 1 = %#v", got)
	}
	if got := balance.Value(tokenB, 1); got != zswap.SignedAmountFromInt64(3) {
		t.Fatalf("token B segment 1 = %#v", got)
	}
	if got := balance.Value(tokenA, 2); got != zswap.SignedAmountFromInt64(-5) {
		t.Fatalf("token A segment 2 = %#v", got)
	}
	if balance.IsBalanced() {
		t.Fatal("non-zero accumulator is balanced")
	}
	if err := balance.ApplyAmount(
		tokenA,
		1,
		coin.AmountFromUint64(7),
		BalanceSubtraction,
	); err != nil {
		t.Fatalf("clear token A: %v", err)
	}
	if err := balance.ApplySigned(
		tokenB,
		1,
		zswap.SignedAmountFromInt64(-3),
	); err != nil {
		t.Fatalf("clear token B: %v", err)
	}
	if err := balance.ApplySigned(
		tokenA,
		2,
		zswap.SignedAmountFromInt64(5),
	); err != nil {
		t.Fatalf("clear segment 2: %v", err)
	}
	if !balance.IsBalanced() {
		t.Fatal("zeroed accumulator is not balanced")
	}
}

func TestBalanceAccumulatorRejectsConversionAndOverflow(t *testing.T) {
	token := coin.NewUnshieldedToken(coin.NightTokenType())
	balance := NewBalanceAccumulator()
	tooLarge := coin.Amount{High: uint64(math.MaxInt64) + 1}
	if err := balance.ApplyAmount(
		token,
		0,
		tooLarge,
		BalanceAddition,
	); !errors.Is(err, ErrBalanceConversion) {
		t.Fatalf("conversion error = %v", err)
	}
	maximum := coin.Amount{Low: math.MaxUint64, High: math.MaxInt64}
	if err := balance.ApplyAmount(token, 0, maximum, BalanceAddition); err != nil {
		t.Fatalf("add maximum: %v", err)
	}
	if err := balance.ApplyAmount(
		token,
		0,
		coin.AmountFromUint64(1),
		BalanceAddition,
	); !errors.Is(err, ErrBalanceOutOfBounds) {
		t.Fatalf("overflow error = %v", err)
	}
	if got := balance.Value(token, 0); got != zswap.MaxSignedAmount() {
		t.Fatalf("overflow changed balance to %#v", got)
	}
}

func TestBalanceAccumulatorRejectsUnderflowAndMinimumDelta(t *testing.T) {
	token := coin.NewShieldedToken(coin.ShieldedTokenType{})
	balance := NewBalanceAccumulator()
	maximum := coin.Amount{Low: math.MaxUint64, High: math.MaxInt64}
	if err := balance.ApplyAmount(token, 0, maximum, BalanceSubtraction); err != nil {
		t.Fatalf("subtract maximum: %v", err)
	}
	if err := balance.ApplyAmount(
		token,
		0,
		coin.AmountFromUint64(1),
		BalanceSubtraction,
	); err != nil {
		t.Fatalf("reach minimum: %v", err)
	}
	if got := balance.Value(token, 0); got != zswap.MinSignedAmount() {
		t.Fatalf("minimum balance = %#v", got)
	}
	if err := balance.ApplyAmount(
		token,
		0,
		coin.AmountFromUint64(1),
		BalanceSubtraction,
	); !errors.Is(err, ErrBalanceOutOfBounds) {
		t.Fatalf("underflow error = %v", err)
	}
	minimumDeltaBalance := NewBalanceAccumulator()
	if err := minimumDeltaBalance.ApplySigned(
		token,
		0,
		zswap.MinSignedAmount(),
	); !errors.Is(err, ErrBalanceConversion) {
		t.Fatalf("minimum delta conversion error = %v", err)
	}
}

func TestBalanceAccumulatorRejectsInvalidStateAndOperation(t *testing.T) {
	var zero BalanceAccumulator
	if err := zero.ApplyAmount(
		coin.TokenType{},
		0,
		coin.Amount{},
		BalanceAddition,
	); !errors.Is(err, ErrInvalidBalanceAccumulator) {
		t.Fatalf("zero accumulator error = %v", err)
	}
	var balance *BalanceAccumulator
	if err := balance.ApplyAmount(
		coin.TokenType{},
		0,
		coin.Amount{},
		BalanceAddition,
	); !errors.Is(err, ErrInvalidBalanceAccumulator) {
		t.Fatalf("nil accumulator error = %v", err)
	}
	initialized := NewBalanceAccumulator()
	if err := initialized.ApplyAmount(
		coin.TokenType{},
		0,
		coin.Amount{},
		BalanceOperation(2),
	); !errors.Is(err, ErrInvalidBalanceAccumulator) {
		t.Fatalf("invalid operation error = %v", err)
	}
	if initialized.IsBalanced() != true {
		t.Fatal("invalid operation changed the accumulator")
	}
	if zero.IsBalanced() {
		t.Fatal("zero accumulator is balanced")
	}
	if balance.IsBalanced() {
		t.Fatal("nil accumulator is balanced")
	}
}
