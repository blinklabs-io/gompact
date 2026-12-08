// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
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
	cost, valid := claimRewardsCost(parameters)
	if !valid {
		t.Fatal("initial claim exceeds time to dismiss")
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
	parameters.Limits.TimeToDismissPerByte = 0
	parameters.Limits.MinimumTimeToDismiss = 0
	if _, valid := claimRewardsCost(parameters); valid {
		t.Fatal("claim unexpectedly fits zero time to dismiss")
	}
}
