// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"errors"
	"fmt"
	"math/bits"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
)

var (
	ErrInvalidNightDistributionState = errors.New(
		"invalid ledger-8 NIGHT distribution state",
	)
	ErrIllegalNightDistribution = errors.New(
		"illegal ledger-8 NIGHT distribution",
	)
	ErrInvalidBridgeFeeBasisPoints = errors.New(
		"invalid ledger-8 bridge fee basis points",
	)
	ErrNightDistributionArithmetic = errors.New(
		"ledger-8 NIGHT distribution arithmetic failure",
	)
)

// NightDistributionState is the subset of ledger-8 state changed by a NIGHT
// distribution system transaction.
type NightDistributionState struct {
	BlockRewardPool  coin.Amount
	LockedPool       coin.Amount
	Treasury         coin.Amount
	RewardBalances   NightAddressBalances
	BridgeBalances   NightAddressBalances
	ReplayProtection ReplayProtectionState
}

// NightDistributionParameters controls replay retention and Cardano bridge
// fees for a NIGHT distribution.
type NightDistributionParameters struct {
	BlockTime            Timestamp
	GlobalTTL            Duration
	BridgeFeeBasisPoints uint32
	BridgeMinimum        coin.Amount
}

// NewNightDistributionState returns initialized NIGHT distribution state.
func NewNightDistributionState(
	blockRewardPool coin.Amount,
	lockedPool coin.Amount,
	treasury coin.Amount,
) NightDistributionState {
	return NightDistributionState{
		BlockRewardPool:  blockRewardPool,
		LockedPool:       lockedPool,
		Treasury:         treasury,
		RewardBalances:   NewNightAddressBalances(),
		BridgeBalances:   NewNightAddressBalances(),
		ReplayProtection: NewReplayProtectionState(),
	}
}

// ApplyNightDistributionSystemTransaction returns the atomic state transition
// for a deployed ledger-8 NIGHT distribution.
func ApplyNightDistributionSystemTransaction(
	state NightDistributionState,
	transaction DistributeNightSystemTransaction,
	parameters NightDistributionParameters,
) (NightDistributionState, error) {
	if err := validateNightDistributionState(&state); err != nil {
		return NightDistributionState{}, err
	}
	var total coin.Amount
	for _, output := range transaction.Outputs {
		var ok bool
		total, ok = total.Add(output.Amount)
		if !ok {
			return NightDistributionState{}, fmt.Errorf(
				"%w: output total overflows u128",
				ErrIllegalNightDistribution,
			)
		}
	}
	next := cloneNightDistributionState(state)
	switch transaction.Kind {
	case RewardClaim:
		pool, ok := next.BlockRewardPool.Sub(total)
		if !ok {
			return NightDistributionState{}, fmt.Errorf(
				"%w: rewards %#v exceed pool %#v",
				ErrIllegalNightDistribution,
				total,
				next.BlockRewardPool,
			)
		}
		next.BlockRewardPool = pool
	case CardanoBridgeClaim:
		pool, ok := next.LockedPool.Sub(total)
		if !ok {
			return NightDistributionState{}, fmt.Errorf(
				"%w: bridge amount %#v exceeds pool %#v",
				ErrIllegalNightDistribution,
				total,
				next.LockedPool,
			)
		}
		next.LockedPool = pool
	default:
		return NightDistributionState{}, fmt.Errorf(
			"%w: %w",
			ErrIllegalNightDistribution,
			ErrInvalidClaimKind,
		)
	}
	for _, output := range transaction.Outputs {
		if err := applyNightDistributionOutput(
			&next,
			transaction.Kind,
			output,
			parameters,
		); err != nil {
			return NightDistributionState{}, err
		}
	}
	return next, nil
}

func applyNightDistributionOutput(
	state *NightDistributionState,
	kind ClaimKind,
	output OutputInstructionUnshielded,
	parameters NightDistributionParameters,
) error {
	hash := output.IntentHash(coin.NightTokenType())
	nextReplayProtection, err := state.ReplayProtection.ApplyIntent(
		hash,
		addDurationToTimestamp(parameters.BlockTime, parameters.GlobalTTL),
		parameters.BlockTime,
		parameters.GlobalTTL,
	)
	if err != nil {
		return err
	}
	state.ReplayProtection = nextReplayProtection
	switch kind {
	case RewardClaim:
		return state.RewardBalances.Credit(output.TargetAddress, output.Amount)
	case CardanoBridgeClaim:
		fee, received, err := bridgeDistributionAmounts(
			output.Amount,
			parameters.BridgeMinimum,
			parameters.BridgeFeeBasisPoints,
		)
		if err != nil {
			return err
		}
		if treasury, ok := state.Treasury.Add(fee); ok {
			state.Treasury = treasury
		} else {
			state.Treasury = maxAmount()
		}
		return state.BridgeBalances.Credit(output.TargetAddress, received)
	default:
		return ErrInvalidClaimKind
	}
}

func bridgeDistributionAmounts(
	amount coin.Amount,
	minimum coin.Amount,
	basisPoints uint32,
) (coin.Amount, coin.Amount, error) {
	if amount.Compare(minimum) < 0 {
		return amount, coin.Amount{}, nil
	}
	fee, err := bridgeBasisPointsOf(basisPoints, amount)
	if err != nil {
		return coin.Amount{}, coin.Amount{}, err
	}
	received, ok := amount.Sub(fee)
	if !ok {
		return coin.Amount{}, coin.Amount{}, fmt.Errorf(
			"%w: fee %#v exceeds amount %#v",
			ErrNightDistributionArithmetic,
			fee,
			amount,
		)
	}
	return fee, received, nil
}

func bridgeBasisPointsOf(
	basisPoints uint32,
	amount coin.Amount,
) (coin.Amount, error) {
	// This guard intentionally matches ledger-8 semantics.
	if basisPoints <= 10_000 {
		return coin.Amount{}, fmt.Errorf(
			"%w: %d",
			ErrInvalidBridgeFeeBasisPoints,
			basisPoints,
		)
	}
	quotient, remainder := divideAmountByUint64(amount, 10_000)
	weighted, ok := multiplyAmountByUint32(quotient, basisPoints)
	if !ok {
		return coin.Amount{}, ErrNightDistributionArithmetic
	}
	remainderFee := coin.AmountFromUint64(
		(remainder * uint64(basisPoints)) / 10_000,
	)
	fee, ok := weighted.Add(remainderFee)
	if !ok {
		return coin.Amount{}, ErrNightDistributionArithmetic
	}
	return fee, nil
}

func divideAmountByUint64(
	amount coin.Amount,
	divisor uint64,
) (coin.Amount, uint64) {
	high, remainder := bits.Div64(0, amount.High, divisor)
	low, remainder := bits.Div64(remainder, amount.Low, divisor)
	return coin.Amount{Low: low, High: high}, remainder
}

func multiplyAmountByUint32(
	amount coin.Amount,
	multiplier uint32,
) (coin.Amount, bool) {
	highCarry, low := bits.Mul64(amount.Low, uint64(multiplier))
	overflow, highProduct := bits.Mul64(amount.High, uint64(multiplier))
	high, carry := bits.Add64(highProduct, highCarry, 0)
	if overflow != 0 || carry != 0 {
		return coin.Amount{}, false
	}
	return coin.Amount{Low: low, High: high}, true
}

func validateNightDistributionState(state *NightDistributionState) error {
	if state == nil {
		return ErrInvalidNightDistributionState
	}
	if err := state.RewardBalances.validate(); err != nil {
		return fmt.Errorf(
			"%w: rewards: %w",
			ErrInvalidNightDistributionState,
			err,
		)
	}
	if err := state.BridgeBalances.validate(); err != nil {
		return fmt.Errorf(
			"%w: bridge: %w",
			ErrInvalidNightDistributionState,
			err,
		)
	}
	if err := state.ReplayProtection.validate(); err != nil {
		return fmt.Errorf(
			"%w: replay: %w",
			ErrInvalidNightDistributionState,
			err,
		)
	}
	return nil
}

func cloneNightDistributionState(
	state NightDistributionState,
) NightDistributionState {
	state.RewardBalances = cloneNightAddressBalances(&state.RewardBalances)
	state.BridgeBalances = cloneNightAddressBalances(&state.BridgeBalances)
	state.ReplayProtection = cloneReplayProtectionState(&state.ReplayProtection)
	return state
}
