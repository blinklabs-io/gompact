// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"errors"
	"testing"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
)

func TestMinimumClaimableRewardsRustVectors(t *testing.T) {
	initial := InitialLedgerParameters()
	tests := []struct {
		name       string
		parameters LedgerParameters
		want       coin.Amount
	}{
		{
			name:       "initial",
			parameters: initial,
			want:       coin.AmountFromUint64(14_077),
		},
		{
			name: "overall price one",
			parameters: func() LedgerParameters {
				result := initial
				result.FeePrices.OverallPrice = mustFixedPoint(1, 1)
				return result
			}(),
			want: coin.AmountFromUint64(1_408),
		},
		{
			name: "double NIGHT DUST ratio",
			parameters: func() LedgerParameters {
				result := initial
				result.Dust.NightDustRatio *= 2
				return result
			}(),
			want: coin.AmountFromUint64(7_039),
		},
		{
			name: "withdrawal multiple one",
			parameters: func() LedgerParameters {
				result := initial
				result.Limits.BlockWithdrawalMinimumMultiple = mustFixedPoint(1, 1)
				return result
			}(),
			want: coin.AmountFromUint64(28_154),
		},
		{
			name: "zero compute limit",
			parameters: func() LedgerParameters {
				result := initial
				result.Limits.BlockLimits.ComputeTime = 0
				return result
			}(),
			want: coin.Amount{Low: 1, High: 50_000},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := test.parameters.MinimumClaimableRewards(); got != test.want {
				t.Fatalf("minimum = %#v, want %#v", got, test.want)
			}
		})
	}
}

func TestClaimRewardsCostRustVector(t *testing.T) {
	parameters := InitialLedgerParameters()
	transaction := ClaimRewardsTransaction{}
	cost, err := transaction.Cost(parameters, true)
	if err != nil {
		t.Fatalf("cost: %v", err)
	}
	want := SyntheticCost{
		ReadTime:     1_105_000_000,
		ComputeTime:  1_244_858_286,
		BytesWritten: 128,
		BytesChurned: 10_272,
	}
	if cost != want {
		t.Fatalf("cost = %#v, want %#v", cost, want)
	}
	fees, err := transaction.Fees(parameters, true)
	if err != nil {
		t.Fatalf("fees: %v", err)
	}
	if want := coin.AmountFromUint64(140_768_582_860_001); fees != want {
		t.Fatalf("fees = %#v, want %#v", fees, want)
	}

	parameters.Limits.TimeToDismissPerByte = 0
	parameters.Limits.MinimumTimeToDismiss = 0
	_, err = transaction.Cost(parameters, true)
	if !errors.Is(err, ErrOutsideTimeToDismiss) {
		t.Fatalf("cost error = %v, want %v", err, ErrOutsideTimeToDismiss)
	}
	var dismissError OutsideTimeToDismissError
	if !errors.As(err, &dismissError) {
		t.Fatalf("cost error type = %T", err)
	}
	if dismissError.TimeToDismiss != 1_244_858_286 ||
		dismissError.AllowedTimeToDismiss != 0 ||
		dismissError.Size != claimRewardsEstimatedSize {
		t.Fatalf("time-to-dismiss error = %#v", dismissError)
	}
	if _, err = transaction.Fees(parameters, true); !errors.Is(
		err,
		ErrOutsideTimeToDismiss,
	) {
		t.Fatalf("fee error = %v, want %v", err, ErrOutsideTimeToDismiss)
	}
	if cost, err = transaction.Cost(parameters, false); err != nil ||
		cost != want {
		t.Fatalf("unenforced cost = %#v, %v", cost, err)
	}
	if fees, err = transaction.Fees(parameters, false); err != nil ||
		fees != coin.AmountFromUint64(140_768_582_860_001) {
		t.Fatalf("unenforced fees = %#v, %v", fees, err)
	}

	parameters = InitialLedgerParameters()
	parameters.Limits.BlockLimits.ComputeTime = 0
	if _, err = transaction.Fees(parameters, false); !errors.Is(
		err,
		ErrTransactionBlockLimitExceeded,
	) {
		t.Fatalf(
			"block-limit fee error = %v, want %v",
			err,
			ErrTransactionBlockLimitExceeded,
		)
	}
}
