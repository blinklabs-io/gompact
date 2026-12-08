// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"errors"
	"fmt"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
)

var (
	ErrInvalidScalarPoolApplication = errors.New(
		"invalid ledger-8 scalar pool application",
	)
	ErrInsufficientBlockRewardPool = errors.New(
		"insufficient ledger-8 block-reward pool",
	)
	ErrInsufficientReservePool = errors.New(
		"insufficient ledger-8 reserve pool",
	)
	ErrScalarNightPoolOverflow = errors.New(
		"ledger-8 scalar NIGHT pool overflow",
	)
)

// ScalarNightPoolState is the subset of ledger-8 NIGHT state changed by the
// scalar pool system transactions.
type ScalarNightPoolState struct {
	ReservePool     coin.Amount
	BlockRewardPool coin.Amount
	Treasury        coin.Amount
}

// ApplyScalarPoolSystemTransaction returns the atomic state transition for a
// supported scalar NIGHT pool transaction.
func ApplyScalarPoolSystemTransaction(
	state ScalarNightPoolState,
	transaction SystemTransaction,
) (ScalarNightPoolState, error) {
	switch value := transaction.(type) {
	case PayBlockRewardsToTreasurySystemTransaction:
		return applyBlockRewardsToTreasury(state, value.Amount)
	case *PayBlockRewardsToTreasurySystemTransaction:
		if value == nil {
			return ScalarNightPoolState{}, invalidScalarPoolTransaction(
				transaction,
			)
		}
		return applyBlockRewardsToTreasury(state, value.Amount)
	case DistributeReserveSystemTransaction:
		return applyReserveDistribution(state, value.Amount)
	case *DistributeReserveSystemTransaction:
		if value == nil {
			return ScalarNightPoolState{}, invalidScalarPoolTransaction(
				transaction,
			)
		}
		return applyReserveDistribution(state, value.Amount)
	default:
		return ScalarNightPoolState{}, invalidScalarPoolTransaction(transaction)
	}
}

func applyBlockRewardsToTreasury(
	state ScalarNightPoolState,
	amount coin.Amount,
) (ScalarNightPoolState, error) {
	blockRewardPool, ok := state.BlockRewardPool.Sub(amount)
	if !ok {
		return ScalarNightPoolState{}, fmt.Errorf(
			"%w: requested %#v, available %#v",
			ErrInsufficientBlockRewardPool,
			amount,
			state.BlockRewardPool,
		)
	}
	treasury, ok := state.Treasury.Add(amount)
	if !ok {
		treasury = maxAmount()
	}
	state.BlockRewardPool = blockRewardPool
	state.Treasury = treasury
	return state, nil
}

func applyReserveDistribution(
	state ScalarNightPoolState,
	amount coin.Amount,
) (ScalarNightPoolState, error) {
	reservePool, ok := state.ReservePool.Sub(amount)
	if !ok {
		return ScalarNightPoolState{}, fmt.Errorf(
			"%w: requested %#v, available %#v",
			ErrInsufficientReservePool,
			amount,
			state.ReservePool,
		)
	}
	blockRewardPool, ok := state.BlockRewardPool.Add(amount)
	if !ok {
		return ScalarNightPoolState{}, fmt.Errorf(
			"%w: block-reward pool %#v plus %#v",
			ErrScalarNightPoolOverflow,
			state.BlockRewardPool,
			amount,
		)
	}
	state.ReservePool = reservePool
	state.BlockRewardPool = blockRewardPool
	return state, nil
}

func invalidScalarPoolTransaction(transaction SystemTransaction) error {
	return fmt.Errorf(
		"%w: %w: %T",
		ErrInvalidScalarPoolApplication,
		ErrUnsupportedSystemTransaction,
		transaction,
	)
}
