// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"errors"
	"testing"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
)

func TestApplyScalarPoolSystemTransaction(t *testing.T) {
	initial := ScalarNightPoolState{
		ReservePool:     coin.AmountFromUint64(10),
		BlockRewardPool: coin.AmountFromUint64(20),
		Treasury:        coin.AmountFromUint64(30),
	}
	afterTreasury, err := ApplyScalarPoolSystemTransaction(
		initial,
		PayBlockRewardsToTreasurySystemTransaction{
			Amount: coin.AmountFromUint64(7),
		},
	)
	if err != nil {
		t.Fatalf("pay rewards: %v", err)
	}
	wantTreasury := ScalarNightPoolState{
		ReservePool:     coin.AmountFromUint64(10),
		BlockRewardPool: coin.AmountFromUint64(13),
		Treasury:        coin.AmountFromUint64(37),
	}
	if afterTreasury != wantTreasury {
		t.Fatalf("after treasury = %#v, want %#v", afterTreasury, wantTreasury)
	}
	afterReserve, err := ApplyScalarPoolSystemTransaction(
		afterTreasury,
		&DistributeReserveSystemTransaction{
			Amount: coin.AmountFromUint64(4),
		},
	)
	if err != nil {
		t.Fatalf("distribute reserve: %v", err)
	}
	wantReserve := ScalarNightPoolState{
		ReservePool:     coin.AmountFromUint64(6),
		BlockRewardPool: coin.AmountFromUint64(17),
		Treasury:        coin.AmountFromUint64(37),
	}
	if afterReserve != wantReserve {
		t.Fatalf("after reserve = %#v, want %#v", afterReserve, wantReserve)
	}
	if initial != (ScalarNightPoolState{
		ReservePool:     coin.AmountFromUint64(10),
		BlockRewardPool: coin.AmountFromUint64(20),
		Treasury:        coin.AmountFromUint64(30),
	}) {
		t.Fatalf("initial state mutated: %#v", initial)
	}
}

func TestApplyScalarPoolSystemTransactionRejectsInsufficientFunds(
	t *testing.T,
) {
	initial := ScalarNightPoolState{
		ReservePool:     coin.AmountFromUint64(1),
		BlockRewardPool: coin.AmountFromUint64(1),
	}
	testCases := []struct {
		name        string
		transaction SystemTransaction
		wantError   error
	}{
		{
			name: "block rewards",
			transaction: PayBlockRewardsToTreasurySystemTransaction{
				Amount: coin.AmountFromUint64(2),
			},
			wantError: ErrInsufficientBlockRewardPool,
		},
		{
			name: "reserve",
			transaction: DistributeReserveSystemTransaction{
				Amount: coin.AmountFromUint64(2),
			},
			wantError: ErrInsufficientReservePool,
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			result, err := ApplyScalarPoolSystemTransaction(
				initial,
				testCase.transaction,
			)
			if !errors.Is(err, testCase.wantError) {
				t.Fatalf("error = %v, want %v", err, testCase.wantError)
			}
			if result != (ScalarNightPoolState{}) {
				t.Fatalf("result = %#v, want zero", result)
			}
		})
	}
}

func TestApplyScalarPoolSystemTransactionRejectsOverflow(t *testing.T) {
	maximum := coin.Amount{Low: ^uint64(0), High: ^uint64(0)}
	state := ScalarNightPoolState{
		ReservePool:     coin.AmountFromUint64(1),
		BlockRewardPool: maximum,
	}
	_, err := ApplyScalarPoolSystemTransaction(
		state,
		DistributeReserveSystemTransaction{
			Amount: coin.AmountFromUint64(1),
		},
	)
	if !errors.Is(err, ErrScalarNightPoolOverflow) {
		t.Fatalf("error = %v", err)
	}
}

func TestApplyScalarPoolSystemTransactionSaturatesTreasury(t *testing.T) {
	maximum := coin.Amount{Low: ^uint64(0), High: ^uint64(0)}
	state := ScalarNightPoolState{
		BlockRewardPool: coin.AmountFromUint64(1),
		Treasury:        maximum,
	}
	result, err := ApplyScalarPoolSystemTransaction(
		state,
		PayBlockRewardsToTreasurySystemTransaction{
			Amount: coin.AmountFromUint64(1),
		},
	)
	if err != nil {
		t.Fatalf("apply: %v", err)
	}
	if !result.BlockRewardPool.IsZero() || result.Treasury != maximum {
		t.Fatalf("result = %#v", result)
	}
}

func TestApplyScalarPoolSystemTransactionRejectsUnsupported(t *testing.T) {
	_, err := ApplyScalarPoolSystemTransaction(
		ScalarNightPoolState{},
		DistributeNightSystemTransaction{Kind: RewardClaim},
	)
	if !errors.Is(err, ErrInvalidScalarPoolApplication) ||
		!errors.Is(err, ErrUnsupportedSystemTransaction) {
		t.Fatalf("error = %v", err)
	}
	var nilTransaction *DistributeReserveSystemTransaction
	_, err = ApplyScalarPoolSystemTransaction(
		ScalarNightPoolState{},
		nilTransaction,
	)
	if !errors.Is(err, ErrInvalidScalarPoolApplication) ||
		!errors.Is(err, ErrUnsupportedSystemTransaction) {
		t.Fatalf("nil error = %v", err)
	}
}
