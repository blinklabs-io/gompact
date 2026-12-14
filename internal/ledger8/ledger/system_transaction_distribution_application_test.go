// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"errors"
	"testing"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
)

func TestApplyNightDistributionRewards(t *testing.T) {
	state := NewNightDistributionState(
		coin.AmountFromUint64(20),
		coin.AmountFromUint64(30),
		coin.AmountFromUint64(40),
	)
	address := filledUserAddress(0x11)
	output := OutputInstructionUnshielded{
		Amount:        coin.AmountFromUint64(7),
		TargetAddress: address,
		Nonce:         filledNonce(0x22),
	}
	next, err := ApplyNightDistributionSystemTransaction(
		state,
		DistributeNightSystemTransaction{
			Kind:    RewardClaim,
			Outputs: []OutputInstructionUnshielded{output},
		},
		NightDistributionParameters{
			BlockTime: 100,
			GlobalTTL: DurationFromSeconds(20),
		},
	)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if next.BlockRewardPool != coin.AmountFromUint64(13) ||
		next.LockedPool != coin.AmountFromUint64(30) ||
		next.Treasury != coin.AmountFromUint64(40) {
		t.Fatalf("pools = %#v", next)
	}
	balance, ok := next.RewardBalances.Balance(address)
	if !ok || balance != coin.AmountFromUint64(7) {
		t.Fatalf("reward balance = %#v, %v", balance, ok)
	}
	if next.BridgeBalances.Len() != 0 {
		t.Fatalf("bridge balances = %d", next.BridgeBalances.Len())
	}
	hash := output.IntentHash(coin.NightTokenType())
	if expiration, ok := next.ReplayProtection.Expiration(hash); !ok ||
		expiration != 120 {
		t.Fatalf("expiration = %d, %v", expiration, ok)
	}
	if state.BlockRewardPool != coin.AmountFromUint64(20) ||
		state.RewardBalances.Len() != 0 || state.ReplayProtection.Len() != 0 {
		t.Fatalf("input state mutated: %#v", state)
	}
}

func TestApplyNightDistributionBridgeBelowMinimum(t *testing.T) {
	state := NewNightDistributionState(
		coin.Amount{},
		coin.AmountFromUint64(20),
		coin.AmountFromUint64(3),
	)
	address := filledUserAddress(0x33)
	next, err := ApplyNightDistributionSystemTransaction(
		state,
		DistributeNightSystemTransaction{
			Kind: CardanoBridgeClaim,
			Outputs: []OutputInstructionUnshielded{{
				Amount:        coin.AmountFromUint64(7),
				TargetAddress: address,
			}},
		},
		NightDistributionParameters{
			BridgeMinimum:        coin.AmountFromUint64(10),
			BridgeFeeBasisPoints: 500,
		},
	)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if next.LockedPool != coin.AmountFromUint64(13) ||
		next.Treasury != coin.AmountFromUint64(10) {
		t.Fatalf("pools = %#v", next)
	}
	balance, ok := next.BridgeBalances.Balance(address)
	if !ok || !balance.IsZero() {
		t.Fatalf("bridge balance = %#v, %v", balance, ok)
	}
}

func TestApplyNightDistributionMatchesLedger8BasisPointGuard(t *testing.T) {
	state := NewNightDistributionState(
		coin.Amount{},
		coin.AmountFromUint64(20),
		coin.Amount{},
	)
	_, err := ApplyNightDistributionSystemTransaction(
		state,
		DistributeNightSystemTransaction{
			Kind: CardanoBridgeClaim,
			Outputs: []OutputInstructionUnshielded{{
				Amount: coin.AmountFromUint64(10),
			}},
		},
		NightDistributionParameters{
			BridgeMinimum:        coin.AmountFromUint64(10),
			BridgeFeeBasisPoints: 500,
		},
	)
	if !errors.Is(err, ErrInvalidBridgeFeeBasisPoints) {
		t.Fatalf("error = %v", err)
	}
	if state.LockedPool != coin.AmountFromUint64(20) ||
		state.BridgeBalances.Len() != 0 || state.ReplayProtection.Len() != 0 {
		t.Fatalf("state mutated: %#v", state)
	}
}

func TestApplyNightDistributionRejectsInvalidAtomically(t *testing.T) {
	state := NewNightDistributionState(
		coin.AmountFromUint64(5),
		coin.AmountFromUint64(5),
		coin.Amount{},
	)
	duplicate := OutputInstructionUnshielded{Amount: coin.AmountFromUint64(2)}
	testCases := []struct {
		name        string
		transaction DistributeNightSystemTransaction
		wantError   error
	}{
		{
			name: "reward pool",
			transaction: DistributeNightSystemTransaction{
				Kind: RewardClaim,
				Outputs: []OutputInstructionUnshielded{{
					Amount: coin.AmountFromUint64(6),
				}},
			},
			wantError: ErrIllegalNightDistribution,
		},
		{
			name: "locked pool",
			transaction: DistributeNightSystemTransaction{
				Kind: CardanoBridgeClaim,
				Outputs: []OutputInstructionUnshielded{{
					Amount: coin.AmountFromUint64(6),
				}},
			},
			wantError: ErrIllegalNightDistribution,
		},
		{
			name: "duplicate intent",
			transaction: DistributeNightSystemTransaction{
				Kind:    RewardClaim,
				Outputs: []OutputInstructionUnshielded{duplicate, duplicate},
			},
			wantError: ErrIntentAlreadyExists,
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			_, err := ApplyNightDistributionSystemTransaction(
				state,
				testCase.transaction,
				NightDistributionParameters{
					GlobalTTL: DurationFromSeconds(10),
				},
			)
			if !errors.Is(err, testCase.wantError) {
				t.Fatalf("error = %v, want %v", err, testCase.wantError)
			}
			if state.BlockRewardPool != coin.AmountFromUint64(5) ||
				state.LockedPool != coin.AmountFromUint64(5) ||
				state.RewardBalances.Len() != 0 ||
				state.BridgeBalances.Len() != 0 ||
				state.ReplayProtection.Len() != 0 {
				t.Fatalf("state mutated: %#v", state)
			}
		})
	}
}

func TestApplyNightDistributionRejectsInvalidStateAndTotalOverflow(
	t *testing.T,
) {
	_, err := ApplyNightDistributionSystemTransaction(
		NightDistributionState{},
		DistributeNightSystemTransaction{Kind: RewardClaim},
		NightDistributionParameters{},
	)
	if !errors.Is(err, ErrInvalidNightDistributionState) {
		t.Fatalf("invalid state error = %v", err)
	}
	state := NewNightDistributionState(
		maxAmount(),
		coin.Amount{},
		coin.Amount{},
	)
	_, err = ApplyNightDistributionSystemTransaction(
		state,
		DistributeNightSystemTransaction{
			Kind: RewardClaim,
			Outputs: []OutputInstructionUnshielded{
				{Amount: maxAmount()},
				{Amount: coin.AmountFromUint64(1)},
			},
		},
		NightDistributionParameters{},
	)
	if !errors.Is(err, ErrIllegalNightDistribution) {
		t.Fatalf("overflow error = %v", err)
	}
}
