// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
)

var (
	ErrInvalidSystemTransactionState = errors.New(
		"invalid ledger-8 system transaction state",
	)
	ErrInvalidSystemTransactionApplication = errors.New(
		"invalid ledger-8 system transaction application",
	)
	ErrTreasuryDisabled = errors.New("ledger-8 treasury payments are disabled")
)

// SystemTransactionState is the aggregate state changed by the supported
// deployed ledger-8 system transactions.
type SystemTransactionState struct {
	initialized      bool
	Parameters       LedgerParameters
	ReservePool      coin.Amount
	BlockRewardPool  coin.Amount
	LockedPool       coin.Amount
	Treasury         coin.Amount
	RewardBalances   NightAddressBalances
	BridgeBalances   NightAddressBalances
	ReplayProtection ReplayProtectionState
	Dust             DustState
}

// NewSystemTransactionState returns initialized aggregate system-transaction
// state.
func NewSystemTransactionState(
	parameters LedgerParameters,
	reservePool coin.Amount,
	blockRewardPool coin.Amount,
	lockedPool coin.Amount,
	treasury coin.Amount,
) SystemTransactionState {
	return SystemTransactionState{
		initialized:      true,
		Parameters:       parameters,
		ReservePool:      reservePool,
		BlockRewardPool:  blockRewardPool,
		LockedPool:       lockedPool,
		Treasury:         treasury,
		RewardBalances:   NewNightAddressBalances(),
		BridgeBalances:   NewNightAddressBalances(),
		ReplayProtection: NewReplayProtectionState(),
		Dust:             NewDustState(),
	}
}

// ApplySystemTransaction returns the atomic aggregate state transition for a
// supported deployed ledger-8 system transaction.
func ApplySystemTransaction(
	state SystemTransactionState,
	transaction SystemTransaction,
	blockTime Timestamp,
) (SystemTransactionState, error) {
	if err := validateSystemTransactionState(&state); err != nil {
		return SystemTransactionState{}, err
	}
	next := cloneSystemTransactionState(state)
	var err error
	switch value := transaction.(type) {
	case OverwriteParametersSystemTransaction:
		next.Parameters, err = ApplyOverwriteParametersSystemTransaction(value)
	case *OverwriteParametersSystemTransaction:
		if value == nil {
			return SystemTransactionState{},
				invalidSystemTransactionApplication(transaction)
		}
		next.Parameters, err = ApplyOverwriteParametersSystemTransaction(*value)
	case DistributeNightSystemTransaction:
		next, err = applyAggregateNightDistribution(next, value, blockTime)
	case *DistributeNightSystemTransaction:
		if value == nil {
			return SystemTransactionState{},
				invalidSystemTransactionApplication(transaction)
		}
		next, err = applyAggregateNightDistribution(next, *value, blockTime)
	case PayBlockRewardsToTreasurySystemTransaction:
		next, err = applyAggregateScalarPool(next, value)
	case *PayBlockRewardsToTreasurySystemTransaction:
		if value == nil {
			return SystemTransactionState{},
				invalidSystemTransactionApplication(transaction)
		}
		next, err = applyAggregateScalarPool(next, *value)
	case PayFromTreasuryShieldedSystemTransaction,
		*PayFromTreasuryShieldedSystemTransaction,
		PayFromTreasuryUnshieldedSystemTransaction,
		*PayFromTreasuryUnshieldedSystemTransaction:
		if isNilTreasurySystemTransaction(transaction) {
			return SystemTransactionState{},
				invalidSystemTransactionApplication(transaction)
		}
		err = ErrTreasuryDisabled
	case DistributeReserveSystemTransaction:
		next, err = applyAggregateScalarPool(next, value)
	case *DistributeReserveSystemTransaction:
		if value == nil {
			return SystemTransactionState{},
				invalidSystemTransactionApplication(transaction)
		}
		next, err = applyAggregateScalarPool(next, *value)
	case CNightGeneratesDustUpdateSystemTransaction:
		next.Dust, err = ApplyDustUpdateSystemTransaction(next.Dust, value)
	case *CNightGeneratesDustUpdateSystemTransaction:
		if value == nil {
			return SystemTransactionState{},
				invalidSystemTransactionApplication(transaction)
		}
		next.Dust, err = ApplyDustUpdateSystemTransaction(next.Dust, *value)
	default:
		return SystemTransactionState{},
			invalidSystemTransactionApplication(transaction)
	}
	if err != nil {
		return SystemTransactionState{}, fmt.Errorf(
			"%w: %w",
			ErrInvalidSystemTransactionApplication,
			err,
		)
	}
	return next, nil
}

func applyAggregateNightDistribution(
	state SystemTransactionState,
	transaction DistributeNightSystemTransaction,
	blockTime Timestamp,
) (SystemTransactionState, error) {
	globalTTL, err := nonNegativeDurationSeconds(state.Parameters.GlobalTTL)
	if err != nil {
		return SystemTransactionState{}, err
	}
	distribution, err := ApplyNightDistributionSystemTransaction(
		NightDistributionState{
			BlockRewardPool:  state.BlockRewardPool,
			LockedPool:       state.LockedPool,
			Treasury:         state.Treasury,
			RewardBalances:   state.RewardBalances,
			BridgeBalances:   state.BridgeBalances,
			ReplayProtection: state.ReplayProtection,
		},
		transaction,
		NightDistributionParameters{
			BlockTime:            blockTime,
			GlobalTTL:            globalTTL,
			BridgeFeeBasisPoints: state.Parameters.CardanoToMidnightBridgeFeeBasisPoints,
			BridgeMinimum: state.Parameters.
				CardanoToMidnightBridgeMinimumAmount,
		},
	)
	if err != nil {
		return SystemTransactionState{}, err
	}
	state.BlockRewardPool = distribution.BlockRewardPool
	state.LockedPool = distribution.LockedPool
	state.Treasury = distribution.Treasury
	state.RewardBalances = distribution.RewardBalances
	state.BridgeBalances = distribution.BridgeBalances
	state.ReplayProtection = distribution.ReplayProtection
	return state, nil
}

func applyAggregateScalarPool(
	state SystemTransactionState,
	transaction SystemTransaction,
) (SystemTransactionState, error) {
	pools, err := ApplyScalarPoolSystemTransaction(
		ScalarNightPoolState{
			ReservePool:     state.ReservePool,
			BlockRewardPool: state.BlockRewardPool,
			Treasury:        state.Treasury,
		},
		transaction,
	)
	if err != nil {
		return SystemTransactionState{}, err
	}
	state.ReservePool = pools.ReservePool
	state.BlockRewardPool = pools.BlockRewardPool
	state.Treasury = pools.Treasury
	return state, nil
}

func nonNegativeDurationSeconds(duration Duration) (uint64, error) {
	for _, value := range duration[8:] {
		if value != 0 {
			return 0, fmt.Errorf(
				"%w: global TTL is negative or exceeds uint64",
				ErrInvalidLedgerParameters,
			)
		}
	}
	return binary.LittleEndian.Uint64(duration[:8]), nil
}

func validateSystemTransactionState(state *SystemTransactionState) error {
	if state == nil || !state.initialized {
		return ErrInvalidSystemTransactionState
	}
	if err := state.RewardBalances.validate(); err != nil {
		return fmt.Errorf(
			"%w: rewards: %w",
			ErrInvalidSystemTransactionState,
			err,
		)
	}
	if err := state.BridgeBalances.validate(); err != nil {
		return fmt.Errorf(
			"%w: bridge: %w",
			ErrInvalidSystemTransactionState,
			err,
		)
	}
	if err := state.ReplayProtection.validate(); err != nil {
		return fmt.Errorf(
			"%w: replay: %w",
			ErrInvalidSystemTransactionState,
			err,
		)
	}
	if err := validateDustState(&state.Dust); err != nil {
		return fmt.Errorf(
			"%w: DUST: %w",
			ErrInvalidSystemTransactionState,
			err,
		)
	}
	return nil
}

func cloneSystemTransactionState(
	state SystemTransactionState,
) SystemTransactionState {
	state.RewardBalances = cloneNightAddressBalances(&state.RewardBalances)
	state.BridgeBalances = cloneNightAddressBalances(&state.BridgeBalances)
	state.ReplayProtection = cloneReplayProtectionState(&state.ReplayProtection)
	state.Dust = cloneDustState(state.Dust)
	return state
}

func isNilTreasurySystemTransaction(transaction SystemTransaction) bool {
	switch value := transaction.(type) {
	case *PayFromTreasuryShieldedSystemTransaction:
		return value == nil
	case *PayFromTreasuryUnshieldedSystemTransaction:
		return value == nil
	default:
		return false
	}
}

func invalidSystemTransactionApplication(transaction SystemTransaction) error {
	return fmt.Errorf(
		"%w: %w: %T",
		ErrInvalidSystemTransactionApplication,
		ErrUnsupportedSystemTransaction,
		transaction,
	)
}
