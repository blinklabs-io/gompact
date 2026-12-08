// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"errors"
	"fmt"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
)

var (
	ErrUnverifiedClaimRewardsTransaction = errors.New(
		"unverified ledger-8 claim rewards transaction",
	)
	ErrClaimRewardsTooSmall = errors.New(
		"ledger-8 reward claim is below the minimum",
	)
)

// ApplyClaimRewardsToSystemState atomically applies a verified claim to the
// aggregate ledger-8 system state and unshielded UTXO state.
func ApplyClaimRewardsToSystemState(
	verified VerifiedClaimRewardsTransaction,
	state *SystemTransactionState,
	utxos *UTXOState,
	blockTime Timestamp,
) (UTXO, error) {
	if state == nil {
		return UTXO{}, ErrInvalidSystemTransactionState
	}
	if err := validateSystemTransactionState(state); err != nil {
		return UTXO{}, err
	}
	globalTTL, err := nonNegativeDurationSeconds(state.Parameters.GlobalTTL)
	if err != nil {
		return UTXO{}, err
	}
	return ApplyClaimRewardsTransaction(
		verified,
		&state.RewardBalances,
		&state.BridgeBalances,
		utxos,
		&state.ReplayProtection,
		blockTime,
		globalTTL,
		state.Parameters.MinimumClaimableRewards(),
	)
}

// ApplyClaimRewardsTransaction atomically debits a claimable NIGHT balance,
// creates its public NIGHT output, and records replay protection.
func ApplyClaimRewardsTransaction(
	verified VerifiedClaimRewardsTransaction,
	rewardBalances *NightAddressBalances,
	bridgeBalances *NightAddressBalances,
	utxos *UTXOState,
	replayProtection *ReplayProtectionState,
	blockTime Timestamp,
	globalTTL uint64,
	minimumReward coin.Amount,
) (UTXO, error) {
	if !verified.verified {
		return UTXO{}, ErrUnverifiedClaimRewardsTransaction
	}
	if rewardBalances == nil || bridgeBalances == nil ||
		rewardBalances == bridgeBalances {
		return UTXO{}, ErrInvalidNightAddressBalances
	}
	if err := rewardBalances.validate(); err != nil {
		return UTXO{}, err
	}
	if err := bridgeBalances.validate(); err != nil {
		return UTXO{}, err
	}
	if utxos == nil {
		return UTXO{}, ErrInvalidUTXOState
	}
	if err := utxos.validate(); err != nil {
		return UTXO{}, err
	}
	if replayProtection == nil {
		return UTXO{}, ErrInvalidReplayProtectionState
	}
	if err := replayProtection.validate(); err != nil {
		return UTXO{}, err
	}

	transaction := verified.transaction
	nextRewards := cloneNightAddressBalances(rewardBalances)
	nextBridge := cloneNightAddressBalances(bridgeBalances)
	nextUTXOs := cloneUTXOState(utxos)
	nextReplayProtection := cloneReplayProtectionState(replayProtection)
	address := coin.UserAddressFromVerifyingKey(transaction.Owner)
	var balances *NightAddressBalances
	switch transaction.Kind {
	case RewardClaim:
		balances = &nextRewards
	case CardanoBridgeClaim:
		balances = &nextBridge
	default:
		return UTXO{}, fmt.Errorf(
			"%w: kind: %w",
			ErrInvalidClaimRewardsTransaction,
			ErrInvalidClaimKind,
		)
	}
	if err := balances.Debit(address, transaction.Value); err != nil {
		return UTXO{}, err
	}
	if transaction.Kind == RewardClaim &&
		transaction.Value.Compare(minimumReward) < 0 {
		return UTXO{}, fmt.Errorf(
			"%w: claimed %#v, minimum %#v",
			ErrClaimRewardsTooSmall,
			transaction.Value,
			minimumReward,
		)
	}
	output, err := ApplyClaimedOutput(
		&nextUTXOs,
		&nextReplayProtection,
		OutputInstructionUnshielded{
			Amount:        transaction.Value,
			TargetAddress: address,
			Nonce:         transaction.Nonce,
		},
		coin.NightTokenType(),
		blockTime,
		globalTTL,
	)
	if err != nil {
		return UTXO{}, err
	}

	*rewardBalances = nextRewards
	*bridgeBalances = nextBridge
	*utxos = nextUTXOs
	*replayProtection = nextReplayProtection
	return output, nil
}

func cloneNightAddressBalances(
	balances *NightAddressBalances,
) NightAddressBalances {
	result := NewNightAddressBalances()
	for address, amount := range balances.values {
		result.values[address] = amount
	}
	return result
}
