// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"errors"
	"reflect"
	"testing"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
)

func TestApplySystemTransaction(t *testing.T) {
	initialParameters := InitialLedgerParameters()
	initial := NewSystemTransactionState(
		initialParameters,
		coin.AmountFromUint64(10),
		coin.AmountFromUint64(20),
		coin.AmountFromUint64(30),
		coin.AmountFromUint64(40),
	)
	parameters := initialParameters
	parameters.GlobalTTL = DurationFromSeconds(20)
	parameters.CardanoToMidnightBridgeFeeBasisPoints =
		maximumBridgeFeeBasisPoints
	afterParameters, err := ApplySystemTransaction(
		initial,
		&OverwriteParametersSystemTransaction{Parameters: parameters},
		100,
	)
	if err != nil {
		t.Fatalf("overwrite parameters: %v", err)
	}
	afterReserve, err := ApplySystemTransaction(
		afterParameters,
		DistributeReserveSystemTransaction{
			Amount: coin.AmountFromUint64(4),
		},
		100,
	)
	if err != nil {
		t.Fatalf("distribute reserve: %v", err)
	}
	afterTreasury, err := ApplySystemTransaction(
		afterReserve,
		&PayBlockRewardsToTreasurySystemTransaction{
			Amount: coin.AmountFromUint64(7),
		},
		100,
	)
	if err != nil {
		t.Fatalf("pay rewards to treasury: %v", err)
	}
	address := filledUserAddress(0x7a)
	afterDistribution, err := ApplySystemTransaction(
		afterTreasury,
		DistributeNightSystemTransaction{
			Kind: RewardClaim,
			Outputs: []OutputInstructionUnshielded{{
				Amount:        coin.AmountFromUint64(3),
				TargetAddress: address,
			}},
		},
		100,
	)
	if err != nil {
		t.Fatalf("distribute NIGHT: %v", err)
	}
	if afterDistribution.Parameters != parameters ||
		afterDistribution.ReservePool != coin.AmountFromUint64(6) ||
		afterDistribution.BlockRewardPool != coin.AmountFromUint64(14) ||
		afterDistribution.LockedPool != coin.AmountFromUint64(30) ||
		afterDistribution.Treasury != coin.AmountFromUint64(47) {
		t.Fatalf("aggregate state = %#v", afterDistribution)
	}
	balance, ok := afterDistribution.RewardBalances.Balance(address)
	if !ok || balance != coin.AmountFromUint64(3) {
		t.Fatalf("reward balance = %#v, %v", balance, ok)
	}
	if afterDistribution.ReplayProtection.Len() != 1 {
		t.Fatalf(
			"replay entries = %d",
			afterDistribution.ReplayProtection.Len(),
		)
	}
	dustNonce := repeatedDustInitialNonce(0x11)
	afterDust, err := ApplySystemTransaction(
		afterDistribution,
		&CNightGeneratesDustUpdateSystemTransaction{
			Events: []DustUpdateEvent{{
				Value:  coin.AmountFromUint64(5),
				Owner:  DustPublicKey{3},
				Time:   7,
				Action: CreateDustUpdate,
				Nonce:  dustNonce,
			}},
		},
		100,
	)
	if err != nil {
		t.Fatalf("create DUST: %v", err)
	}
	if afterDust.Dust.CommitmentFirstFree() != 1 ||
		afterDust.Dust.GenerationFirstFree() != 1 {
		t.Fatalf("aggregate DUST state = %#v", afterDust.Dust)
	}
	if initial.Parameters != initialParameters ||
		initial.ReservePool != coin.AmountFromUint64(10) ||
		initial.BlockRewardPool != coin.AmountFromUint64(20) ||
		initial.Treasury != coin.AmountFromUint64(40) ||
		initial.RewardBalances.Len() != 0 ||
		initial.ReplayProtection.Len() != 0 {
		t.Fatalf("initial state mutated: %#v", initial)
	}
}

func TestApplySystemTransactionRejectsTreasuryPayments(t *testing.T) {
	state := NewSystemTransactionState(
		InitialLedgerParameters(),
		coin.Amount{},
		coin.Amount{},
		coin.Amount{},
		coin.AmountFromUint64(10),
	)
	tests := []SystemTransaction{
		PayFromTreasuryShieldedSystemTransaction{},
		&PayFromTreasuryUnshieldedSystemTransaction{},
	}
	for _, transaction := range tests {
		got, err := ApplySystemTransaction(state, transaction, 0)
		if !errors.Is(err, ErrTreasuryDisabled) ||
			!errors.Is(err, ErrInvalidSystemTransactionApplication) {
			t.Fatalf("%T error = %v", transaction, err)
		}
		if !reflect.DeepEqual(got, SystemTransactionState{}) {
			t.Fatalf("%T returned nonzero state", transaction)
		}
	}
}

func TestApplySystemTransactionRejectsInvalidAtomically(t *testing.T) {
	state := NewSystemTransactionState(
		InitialLedgerParameters(),
		coin.AmountFromUint64(1),
		coin.AmountFromUint64(1),
		coin.Amount{},
		coin.Amount{},
	)
	_, err := ApplySystemTransaction(
		state,
		DistributeReserveSystemTransaction{
			Amount: coin.AmountFromUint64(2),
		},
		0,
	)
	if !errors.Is(err, ErrInsufficientReservePool) {
		t.Fatalf("reserve error = %v", err)
	}
	if state.ReservePool != coin.AmountFromUint64(1) ||
		state.BlockRewardPool != coin.AmountFromUint64(1) {
		t.Fatalf("state mutated: %#v", state)
	}

	invalidTTL := InitialLedgerParameters()
	invalidTTL.GlobalTTL = DurationFromSeconds(-1)
	invalidState := NewSystemTransactionState(
		invalidTTL,
		coin.Amount{},
		coin.AmountFromUint64(1),
		coin.Amount{},
		coin.Amount{},
	)
	_, err = ApplySystemTransaction(
		invalidState,
		DistributeNightSystemTransaction{
			Kind: RewardClaim,
			Outputs: []OutputInstructionUnshielded{{
				Amount: coin.AmountFromUint64(1),
			}},
		},
		10,
	)
	if !errors.Is(err, ErrIntentTTLExpired) {
		t.Fatalf("global TTL error = %v", err)
	}
	if invalidState.BlockRewardPool != coin.AmountFromUint64(1) ||
		invalidState.RewardBalances.Len() != 0 ||
		invalidState.ReplayProtection.Len() != 0 {
		t.Fatalf("negative-TTL rejection mutated state: %#v", invalidState)
	}

	_, err = ApplySystemTransaction(
		SystemTransactionState{},
		DistributeReserveSystemTransaction{},
		0,
	)
	if !errors.Is(err, ErrInvalidSystemTransactionState) {
		t.Fatalf("invalid state error = %v", err)
	}
	var nilTransaction *DistributeReserveSystemTransaction
	_, err = ApplySystemTransaction(state, nilTransaction, 0)
	if !errors.Is(err, ErrInvalidSystemTransactionApplication) ||
		!errors.Is(err, ErrUnsupportedSystemTransaction) {
		t.Fatalf("nil transaction error = %v", err)
	}
	var nilDustTransaction *CNightGeneratesDustUpdateSystemTransaction
	_, err = ApplySystemTransaction(state, nilDustTransaction, 0)
	if !errors.Is(err, ErrInvalidSystemTransactionApplication) ||
		!errors.Is(err, ErrUnsupportedSystemTransaction) {
		t.Fatalf("nil DUST transaction error = %v", err)
	}
}
