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

func TestBalanceAccumulatorAppliesTransactionContributions(t *testing.T) {
	balance := NewBalanceAccumulator()
	unshieldedType := coin.UnshieldedTokenType{0: 1}
	shieldedType := coin.ShieldedTokenType{0: 2}
	if err := balance.ApplyFee(coin.AmountFromUint64(2)); err != nil {
		t.Fatalf("ApplyFee(): %v", err)
	}
	if err := balance.ApplyUnshieldedOffer(UnshieldedOffer{
		Inputs: []UTXOSpend{
			{Value: coin.AmountFromUint64(10), Type: unshieldedType},
			{Value: coin.AmountFromUint64(3), Type: unshieldedType},
		},
		Outputs: []UTXOOutput{{
			Value: coin.AmountFromUint64(6),
			Type:  unshieldedType,
		}},
	}, 4); err != nil {
		t.Fatalf("ApplyUnshieldedOffer(): %v", err)
	}
	if err := balance.ApplyZswapOffer(zswap.Offer{Deltas: []zswap.Delta{
		{
			TokenType: shieldedType,
			Value:     zswap.SignedAmountFromInt64(-5),
		},
	}}, 4); err != nil {
		t.Fatalf("ApplyZswapOffer(): %v", err)
	}
	if got := balance.Value(coin.NewDustToken(), GuaranteedSegment); got !=
		zswap.SignedAmountFromInt64(-2) {
		t.Fatalf("fee balance = %#v", got)
	}
	if got := balance.Value(coin.NewUnshieldedToken(unshieldedType), 4); got !=
		zswap.SignedAmountFromInt64(7) {
		t.Fatalf("unshielded balance = %#v", got)
	}
	if got := balance.Value(coin.NewShieldedToken(shieldedType), 4); got !=
		zswap.SignedAmountFromInt64(-5) {
		t.Fatalf("shielded balance = %#v", got)
	}
	if !balance.Value(
		coin.NewUnshieldedToken(unshieldedType),
		GuaranteedSegment,
	).IsZero() {
		t.Fatal("unshielded contribution leaked into guaranteed segment")
	}
}

func TestBalanceContributionBatchesAreAtomic(t *testing.T) {
	unshieldedType := coin.UnshieldedTokenType{0: 1}
	unshieldedToken := coin.NewUnshieldedToken(unshieldedType)
	balance := NewBalanceAccumulator()
	nearMaximum := coin.Amount{Low: math.MaxUint64 - 1, High: math.MaxInt64}
	if err := balance.ApplyAmount(
		unshieldedToken,
		1,
		nearMaximum,
		BalanceAddition,
	); err != nil {
		t.Fatalf("seed unshielded balance: %v", err)
	}
	want := balance.Value(unshieldedToken, 1)
	if err := balance.ApplyUnshieldedOffer(UnshieldedOffer{Inputs: []UTXOSpend{
		{Value: coin.AmountFromUint64(1), Type: unshieldedType},
		{Value: coin.AmountFromUint64(1), Type: unshieldedType, OutputNo: 1},
	}}, 1); !errors.Is(err, ErrBalanceOutOfBounds) {
		t.Fatalf("unshielded overflow error = %v", err)
	}
	if got := balance.Value(unshieldedToken, 1); got != want {
		t.Fatalf("failed unshielded batch changed balance to %#v", got)
	}

	shieldedType := coin.ShieldedTokenType{0: 2}
	shieldedToken := coin.NewShieldedToken(shieldedType)
	if err := balance.ApplyZswapOffer(zswap.Offer{Deltas: []zswap.Delta{
		{TokenType: shieldedType, Value: zswap.SignedAmountFromInt64(3)},
		{TokenType: shieldedType, Value: zswap.MinSignedAmount()},
	}}, 2); !errors.Is(err, ErrBalanceConversion) {
		t.Fatalf("Zswap conversion error = %v", err)
	}
	if got := balance.Value(shieldedToken, 2); !got.IsZero() {
		t.Fatalf("failed Zswap batch changed balance to %#v", got)
	}
}

func TestBalanceContributionsRejectInvalidAccumulator(t *testing.T) {
	var balance BalanceAccumulator
	if err := balance.ApplyFee(coin.Amount{}); !errors.Is(
		err,
		ErrInvalidBalanceAccumulator,
	) {
		t.Fatalf("ApplyFee() error = %v", err)
	}
	if err := balance.ApplyUnshieldedOffer(UnshieldedOffer{}, 0); !errors.Is(
		err,
		ErrInvalidBalanceAccumulator,
	) {
		t.Fatalf("ApplyUnshieldedOffer() error = %v", err)
	}
	if err := balance.ApplyZswapOffer(zswap.Offer{}, 0); !errors.Is(
		err,
		ErrInvalidBalanceAccumulator,
	) {
		t.Fatalf("ApplyZswapOffer() error = %v", err)
	}
}
