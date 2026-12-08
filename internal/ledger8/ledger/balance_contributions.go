// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
	"github.com/blinklabs-io/gompact/internal/ledger8/zswap"
)

const GuaranteedSegment uint16 = 0

// ApplyFee subtracts a transaction fee from DUST in the guaranteed segment.
func (balance *BalanceAccumulator) ApplyFee(fee coin.Amount) error {
	return balance.ApplyAmount(
		coin.NewDustToken(),
		GuaranteedSegment,
		fee,
		BalanceSubtraction,
	)
}

// ApplyUnshieldedOffer adds inputs and subtracts outputs for segment. The
// accumulator is unchanged if any contribution fails.
func (balance *BalanceAccumulator) ApplyUnshieldedOffer(
	offer UnshieldedOffer,
	segment uint16,
) error {
	return balance.applyBatch(func(next *BalanceAccumulator) error {
		for _, input := range offer.Inputs {
			if err := next.ApplyAmount(
				coin.NewUnshieldedToken(input.Type),
				segment,
				input.Value,
				BalanceAddition,
			); err != nil {
				return err
			}
		}
		for _, output := range offer.Outputs {
			if err := next.ApplyAmount(
				coin.NewUnshieldedToken(output.Type),
				segment,
				output.Value,
				BalanceSubtraction,
			); err != nil {
				return err
			}
		}
		return nil
	})
}

// ApplyZswapOffer applies each shielded token delta for segment. The
// accumulator is unchanged if any contribution fails.
func (balance *BalanceAccumulator) ApplyZswapOffer(
	offer zswap.Offer,
	segment uint16,
) error {
	return balance.applyBatch(func(next *BalanceAccumulator) error {
		for _, delta := range offer.Deltas {
			if err := next.ApplySigned(
				coin.NewShieldedToken(delta.TokenType),
				segment,
				delta.Value,
			); err != nil {
				return err
			}
		}
		return nil
	})
}
