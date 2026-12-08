// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"fmt"

	"github.com/blinklabs-io/gompact/internal/ledger8/impact"
)

const (
	systemExpectedUTXODepth       = 32
	systemExpectedGenerationDepth = 32
	systemExpectedTokenTypeDepth  = 8
	systemZswapTreeHeight         = 32
	systemFieldElementSize        = 32
	systemUTXOSize                = 16 + persistentHashSize*3 + 4
	systemDustGenerationInfoSize  = 16 + systemFieldElementSize +
		persistentHashSize + 8
	systemFreshDustHashes      = 6
	systemAmortizedTreeHashes  = 6
	systemMerkleNodeStoredSize = systemFieldElementSize*3 + 2
)

// SystemTransactionCost returns the ledger-8 synthetic resource cost for a
// supported system transaction under parameters.
func SystemTransactionCost(
	transaction SystemTransaction,
	parameters LedgerParameters,
) (SyntheticCost, error) {
	if _, err := EncodeTaggedSystemTransaction(transaction); err != nil {
		return SyntheticCost{}, err
	}
	model := parameters.CostModel
	var cost RunningCost
	switch value := transaction.(type) {
	case OverwriteParametersSystemTransaction:
		cost = systemOverwriteParametersCost(value)
	case *OverwriteParametersSystemTransaction:
		if value == nil {
			return SyntheticCost{}, invalidSystemTransactionType(transaction)
		}
		cost = systemOverwriteParametersCost(*value)
	case DistributeNightSystemTransaction:
		cost = systemDistributeNightCost(model, len(value.Outputs))
	case *DistributeNightSystemTransaction:
		if value == nil {
			return SyntheticCost{}, invalidSystemTransactionType(transaction)
		}
		cost = systemDistributeNightCost(model, len(value.Outputs))
	case PayBlockRewardsToTreasurySystemTransaction:
		cost = systemPoolToTreasuryCost(model)
	case *PayBlockRewardsToTreasurySystemTransaction:
		if value == nil {
			return SyntheticCost{}, invalidSystemTransactionType(transaction)
		}
		cost = systemPoolToTreasuryCost(model)
	case PayFromTreasuryShieldedSystemTransaction:
		cost = systemTreasuryShieldedCost(model, len(value.Outputs))
	case *PayFromTreasuryShieldedSystemTransaction:
		if value == nil {
			return SyntheticCost{}, invalidSystemTransactionType(transaction)
		}
		cost = systemTreasuryShieldedCost(model, len(value.Outputs))
	case PayFromTreasuryUnshieldedSystemTransaction:
		cost = systemTreasuryUnshieldedCost(model, len(value.Outputs))
	case *PayFromTreasuryUnshieldedSystemTransaction:
		if value == nil {
			return SyntheticCost{}, invalidSystemTransactionType(transaction)
		}
		cost = systemTreasuryUnshieldedCost(model, len(value.Outputs))
	case DistributeReserveSystemTransaction:
		cost = systemDistributeReserveCost(model)
	case *DistributeReserveSystemTransaction:
		if value == nil {
			return SyntheticCost{}, invalidSystemTransactionType(transaction)
		}
		cost = systemDistributeReserveCost(model)
	case CNightGeneratesDustUpdateSystemTransaction:
		cost = systemDustUpdateCost(model, value.Events)
	case *CNightGeneratesDustUpdateSystemTransaction:
		if value == nil {
			return SyntheticCost{}, invalidSystemTransactionType(transaction)
		}
		cost = systemDustUpdateCost(model, value.Events)
	default:
		return SyntheticCost{}, fmt.Errorf(
			"%w: %T",
			ErrUnsupportedSystemTransaction,
			transaction,
		)
	}
	return claimRunningToSynthetic(cost), nil
}

func systemOverwriteParametersCost(
	transaction OverwriteParametersSystemTransaction,
) RunningCost {
	return claimCellWrite(
		uint64(len(AppendLedgerParameters(nil, transaction.Parameters))),
		true,
	)
}

func systemDistributeNightCost(
	model TransactionCostModel,
	outputCount int,
) RunningCost {
	cost := systemReplayProtectionUpdateCost(model)
	cost = claimRunningAdd(
		cost,
		claimMapInsert(systemExpectedGenerationDepth, false),
	)
	cost = claimRunningAdd(cost, claimCellWrite(16, false))
	cost = claimRunningAdd(cost, systemCommitmentTreeInsertCost(model))
	cost = claimRunningAdd(
		cost,
		RunningCost{ComputeTime: impact.CostDuration(
			claimSaturatingMultiply(
				uint64(model.RuntimeCostModel.TransientHash),
				systemFreshDustHashes,
			),
		)},
	)
	return claimRunningMultiply(
		cost,
		uint64(outputCount), // #nosec G115 -- caller supplies a slice length
	)
}

func systemPoolToTreasuryCost(model TransactionCostModel) RunningCost {
	cost := claimRunningAdd(
		claimCellRead(model.RuntimeCostModel, 16),
		claimCellWrite(16, true),
	)
	cost = claimRunningAdd(
		cost,
		claimMapIndex(model.RuntimeCostModel, systemExpectedTokenTypeDepth),
	)
	return claimRunningAdd(
		cost,
		claimMapInsert(systemExpectedTokenTypeDepth, true),
	)
}

func systemTreasuryShieldedCost(
	model TransactionCostModel,
	outputCount int,
) RunningCost {
	perOutput := RunningCost{
		ComputeTime: model.RuntimeCostModel.TransientHash,
	}
	perOutput = claimRunningAdd(
		perOutput,
		systemMerkleTreeInsertAmortized(model, systemZswapTreeHeight, false),
	)
	perOutput = claimRunningAdd(
		perOutput,
		claimMapInsert(systemExpectedUTXODepth, false),
	)
	perOutput = claimRunningAdd(
		perOutput,
		claimCellWrite(persistentHashSize, false),
	)
	return claimRunningAdd(
		claimRunningMultiply(
			perOutput,
			uint64(outputCount), // #nosec G115 -- caller supplies a slice length
		),
		systemPoolToTreasuryCost(model),
	)
}

func systemTreasuryUnshieldedCost(
	model TransactionCostModel,
	outputCount int,
) RunningCost {
	perOutput := systemReplayProtectionUpdateCost(model)
	perOutput = claimRunningAdd(
		perOutput,
		claimMapInsert(systemExpectedUTXODepth, false),
	)
	perOutput = claimRunningAdd(
		perOutput,
		claimCellWrite(systemUTXOSize, false),
	)
	cost := claimRunningMultiply(
		perOutput,
		uint64(outputCount), // #nosec G115 -- caller supplies a slice length
	)
	cost = claimRunningAdd(cost, systemPoolToTreasuryCost(model))
	cost = claimRunningAdd(cost, systemCommitmentTreeInsertCost(model))
	return claimRunningAdd(
		cost,
		RunningCost{ComputeTime: impact.CostDuration(
			claimSaturatingMultiply(
				uint64(model.RuntimeCostModel.TransientHash),
				systemFreshDustHashes,
			),
		)},
	)
}

func systemDistributeReserveCost(model TransactionCostModel) RunningCost {
	pool := claimRunningAdd(
		claimCellRead(model.RuntimeCostModel, 16),
		claimCellWrite(16, true),
	)
	return claimRunningMultiply(pool, 2)
}

func systemDustUpdateCost(
	model TransactionCostModel,
	events []DustUpdateEvent,
) RunningCost {
	creates := 0
	for _, event := range events {
		if event.Action == CreateDustUpdate {
			creates++
		}
	}
	destroys := len(events) - creates

	createCost := claimRunningAdd(
		claimMapIndex(model.RuntimeCostModel, systemExpectedUTXODepth),
		claimCellRead(model.RuntimeCostModel, systemFieldElementSize),
	)
	createCost = claimRunningAdd(
		createCost,
		claimRunningAdd(
			claimCellRead(model.RuntimeCostModel, 8),
			claimCellWrite(8, true),
		),
	)
	createCost = claimRunningAdd(
		createCost,
		systemMerkleTreeInsertAmortized(model, 32, false),
	)
	createCost = claimRunningAdd(
		createCost,
		claimCellWrite(systemDustGenerationInfoSize, false),
	)
	createCost = claimRunningAdd(
		createCost,
		claimMapInsert(systemExpectedUTXODepth, false),
	)
	createCost = claimRunningAdd(createCost, claimCellWrite(8, false))
	createCost = claimRunningAdd(
		createCost,
		systemCommitmentTreeInsertCost(model),
	)
	createCost = claimRunningAdd(
		createCost,
		RunningCost{ComputeTime: impact.CostDuration(
			claimSaturatingMultiply(
				uint64(model.RuntimeCostModel.TransientHash),
				systemFreshDustHashes,
			),
		)},
	)

	destroyCost := claimRunningAdd(
		claimMapIndex(model.RuntimeCostModel, systemExpectedGenerationDepth),
		systemMerkleTreeIndex(model, systemExpectedGenerationDepth),
	)
	destroyCost = claimRunningAdd(
		destroyCost,
		systemMerkleTreeInsertUnamortized(model, 32, true),
	)
	return claimRunningAdd(
		claimRunningMultiply(createCost, uint64(creates)),
		claimRunningMultiply(destroyCost, uint64(destroys)),
	)
}

func systemReplayProtectionUpdateCost(model TransactionCostModel) RunningCost {
	cost := claimRunningMultiply(
		claimMapIndex(model.RuntimeCostModel, claimTimeFilterMapDepth),
		2,
	)
	cost = claimRunningAdd(
		cost,
		claimCellRead(model.RuntimeCostModel, persistentHashSize),
	)
	cost = claimRunningAdd(
		cost,
		claimRunningMultiply(
			claimMapInsert(claimTimeFilterMapDepth, false),
			2,
		),
	)
	return claimRunningAdd(
		cost,
		claimCellWrite(persistentHashSize, false),
	)
}

func systemCommitmentTreeInsertCost(model TransactionCostModel) RunningCost {
	cost := claimRunningAdd(
		claimCellRead(model.RuntimeCostModel, 8),
		claimCellWrite(8, true),
	)
	cost = claimRunningAdd(
		cost,
		systemMerkleTreeInsertAmortized(
			model,
			systemExpectedUTXODepth,
			false,
		),
	)
	return claimRunningAdd(
		cost,
		claimCellWrite(systemFieldElementSize, false),
	)
}

func systemMerkleTreeIndex(
	model TransactionCostModel,
	depth uint64,
) RunningCost {
	return claimRunningMultiply(
		claimCellRead(model.RuntimeCostModel, systemMerkleNodeStoredSize),
		depth,
	)
}

func systemMerkleTreeInsertNoRehash(
	depth uint64,
	overwrite bool,
) RunningCost {
	cost := claimCellWrite(systemFieldElementSize, overwrite)
	return claimRunningAdd(
		cost,
		claimRunningMultiply(
			claimCellWrite(systemMerkleNodeStoredSize, true),
			depth,
		),
	)
}

func systemMerkleTreeInsertUnamortized(
	model TransactionCostModel,
	depth uint64,
	overwrite bool,
) RunningCost {
	hashes := RunningCost{ComputeTime: impact.CostDuration(
		claimSaturatingMultiply(
			uint64(model.RuntimeCostModel.TransientHash),
			depth,
		),
	)}
	return claimRunningAdd(
		hashes,
		systemMerkleTreeInsertNoRehash(depth, overwrite),
	)
}

func systemMerkleTreeInsertAmortized(
	model TransactionCostModel,
	depth uint64,
	overwrite bool,
) RunningCost {
	hashes := RunningCost{ComputeTime: impact.CostDuration(
		claimSaturatingMultiply(
			uint64(model.RuntimeCostModel.TransientHash),
			systemAmortizedTreeHashes,
		),
	)}
	return claimRunningAdd(
		hashes,
		systemMerkleTreeInsertNoRehash(depth, overwrite),
	)
}
