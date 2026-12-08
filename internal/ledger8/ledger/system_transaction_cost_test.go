// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"errors"
	"testing"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
)

func TestSystemTransactionCostVectors(t *testing.T) {
	parameters := InitialLedgerParameters()
	tests := []struct {
		name        string
		transaction SystemTransaction
		want        SyntheticCost
	}{
		{
			name: "overwrite parameters",
			transaction: OverwriteParametersSystemTransaction{
				Parameters: parameters,
			},
			want: SyntheticCost{BytesChurned: 676},
		},
		{
			name: "distribute one NIGHT output",
			transaction: DistributeNightSystemTransaction{
				Kind: RewardClaim,
				Outputs: []OutputInstructionUnshielded{{
					Amount: coin.AmountFromUint64(65),
				}},
			},
			want: SyntheticCost{
				ReadTime:     510_000_000,
				ComputeTime:  1_143_696_228,
				BytesWritten: 208,
				BytesChurned: 9_288,
			},
		},
		{
			name: "distribute two NIGHT outputs",
			transaction: DistributeNightSystemTransaction{
				Kind: RewardClaim,
				Outputs: []OutputInstructionUnshielded{
					{Amount: coin.AmountFromUint64(1)},
					{Amount: coin.AmountFromUint64(2)},
				},
			},
			want: SyntheticCost{
				ReadTime:     1_020_000_000,
				ComputeTime:  2_287_392_456,
				BytesWritten: 416,
				BytesChurned: 18_576,
			},
		},
		{
			name: "block rewards to treasury",
			transaction: PayBlockRewardsToTreasurySystemTransaction{
				Amount: coin.AmountFromUint64(1),
			},
			want: SyntheticCost{
				ReadTime:     255_000_000,
				ComputeTime:  255_000_000,
				BytesChurned: 1_072,
			},
		},
		{
			name: "two shielded treasury outputs",
			transaction: PayFromTreasuryShieldedSystemTransaction{
				Outputs: []OutputInstructionShielded{
					{Amount: coin.AmountFromUint64(1)},
					{Amount: coin.AmountFromUint64(2)},
				},
			},
			want: SyntheticCost{
				ReadTime:     255_000_000,
				ComputeTime:  994_312_266,
				BytesWritten: 192,
				BytesChurned: 15_536,
			},
		},
		{
			name: "two unshielded treasury outputs",
			transaction: PayFromTreasuryUnshieldedSystemTransaction{
				Outputs: []OutputInstructionUnshielded{
					{Amount: coin.AmountFromUint64(1)},
					{Amount: coin.AmountFromUint64(2)},
				},
			},
			want: SyntheticCost{
				ReadTime:     1_190_000_000,
				ComputeTime:  1_823_696_228,
				BytesWritten: 552,
				BytesChurned: 16_504,
			},
		},
		{
			name: "distribute reserve",
			transaction: DistributeReserveSystemTransaction{
				Amount: coin.AmountFromUint64(1),
			},
			want: SyntheticCost{
				ReadTime:     170_000_000,
				ComputeTime:  170_000_000,
				BytesChurned: 32,
			},
		},
		{
			name: "create and destroy DUST",
			transaction: CNightGeneratesDustUpdateSystemTransaction{
				Events: []DustUpdateEvent{
					{Action: CreateDustUpdate},
					{Action: DestroyDustUpdate},
				},
			},
			want: SyntheticCost{
				ReadTime:     4_335_000_000,
				ComputeTime:  6_975_400_950,
				BytesWritten: 224,
				BytesChurned: 13_552,
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cost, err := SystemTransactionCost(test.transaction, parameters)
			if err != nil {
				t.Fatalf("cost: %v", err)
			}
			if cost != test.want {
				t.Fatalf("cost = %#v, want %#v", cost, test.want)
			}
			pointerCost, err := systemTransactionPointerCost(
				test.transaction,
				parameters,
			)
			if err != nil || pointerCost != test.want {
				t.Fatalf("pointer cost = %#v, %v", pointerCost, err)
			}
		})
	}
}

func TestSystemTransactionCostRejectsInvalid(t *testing.T) {
	parameters := InitialLedgerParameters()
	invalid := CNightGeneratesDustUpdateSystemTransaction{
		Events: []DustUpdateEvent{{Action: DustUpdateAction(2)}},
	}
	if _, err := SystemTransactionCost(invalid, parameters); !errors.Is(
		err,
		ErrInvalidSystemTransaction,
	) {
		t.Fatalf("invalid action error = %v", err)
	}
	var nilTransaction *DistributeReserveSystemTransaction
	if _, err := SystemTransactionCost(nilTransaction, parameters); !errors.Is(
		err,
		ErrInvalidSystemTransaction,
	) {
		t.Fatalf("nil transaction error = %v", err)
	}
}

func systemTransactionPointerCost(
	transaction SystemTransaction,
	parameters LedgerParameters,
) (SyntheticCost, error) {
	switch value := transaction.(type) {
	case OverwriteParametersSystemTransaction:
		return SystemTransactionCost(&value, parameters)
	case DistributeNightSystemTransaction:
		return SystemTransactionCost(&value, parameters)
	case PayBlockRewardsToTreasurySystemTransaction:
		return SystemTransactionCost(&value, parameters)
	case PayFromTreasuryShieldedSystemTransaction:
		return SystemTransactionCost(&value, parameters)
	case PayFromTreasuryUnshieldedSystemTransaction:
		return SystemTransactionCost(&value, parameters)
	case DistributeReserveSystemTransaction:
		return SystemTransactionCost(&value, parameters)
	case CNightGeneratesDustUpdateSystemTransaction:
		return SystemTransactionCost(&value, parameters)
	default:
		return SyntheticCost{}, ErrUnsupportedSystemTransaction
	}
}
