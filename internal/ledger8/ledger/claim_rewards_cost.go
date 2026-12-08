// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"errors"
	"fmt"
	"math/big"
	"math/bits"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
	"github.com/blinklabs-io/gompact/internal/ledger8/impact"
)

var (
	ErrOutsideTimeToDismiss = errors.New(
		"ledger-8 transaction exceeds its time to dismiss",
	)
	ErrTransactionBlockLimitExceeded = errors.New(
		"ledger-8 transaction exceeds a block resource limit",
	)
	ErrInvalidTransactionCostModel = errors.New(
		"invalid ledger-8 transaction cost model",
	)
)

const (
	claimRewardsEstimatedSize = 165
	starsPerNight             = 1_000_000
	specksPerDust             = 1_000_000_000_000_000
	claimExpectedMapDepth     = 32
	claimTimeFilterMapDepth   = 8
	persistentHashSize        = 32
)

var (
	fixedPointScale = new(big.Int).Lsh(big.NewInt(1), 64)
	fixedPointMax   = new(big.Int).Sub(
		new(big.Int).Lsh(big.NewInt(1), 127),
		big.NewInt(1),
	)
	fixedPointMin = new(big.Int).Neg(
		new(big.Int).Lsh(big.NewInt(1), 127),
	)
	fixedPointModulus = new(big.Int).Lsh(big.NewInt(1), 128)
	maximumUint128    = new(big.Int).Sub(
		new(big.Int).Set(fixedPointModulus),
		big.NewInt(1),
	)
)

// OutsideTimeToDismissError reports the resource time and size limit that
// rejected a ledger-8 transaction cost calculation.
type OutsideTimeToDismissError struct {
	TimeToDismiss        impact.CostDuration
	AllowedTimeToDismiss impact.CostDuration
	Size                 uint64
}

func (err OutsideTimeToDismissError) Error() string {
	return fmt.Sprintf(
		"%v: transaction takes %d ps, size %d permits %d ps",
		ErrOutsideTimeToDismiss,
		err.TimeToDismiss,
		err.Size,
		err.AllowedTimeToDismiss,
	)
}

// Unwrap returns the shared time-to-dismiss sentinel.
func (err OutsideTimeToDismissError) Unwrap() error {
	return ErrOutsideTimeToDismiss
}

// Cost returns this transaction variant's ledger-8 synthetic resource cost.
func (transaction ClaimRewardsTransaction) Cost(
	parameters LedgerParameters,
	enforceTimeToDismiss bool,
) (SyntheticCost, error) {
	return claimRewardsCost(parameters, enforceTimeToDismiss)
}

// Fees returns this transaction variant's ledger-8 DUST fee in SPECKs.
func (transaction ClaimRewardsTransaction) Fees(
	parameters LedgerParameters,
	enforceTimeToDismiss bool,
) (coin.Amount, error) {
	cost, err := transaction.Cost(parameters, enforceTimeToDismiss)
	if err != nil {
		return coin.Amount{}, err
	}
	normalized, ok := normalizeClaimCost(cost, parameters.Limits.BlockLimits)
	if !ok {
		return coin.Amount{}, ErrTransactionBlockLimitExceeded
	}
	return fixedPointAtomicUnits(
		claimOverallCost(parameters.FeePrices, normalized),
		specksPerDust,
	), nil
}

// MinimumClaimableRewards returns the active ledger-8 minimum block-reward
// claim in atomic NIGHT units (STARs).
func (parameters LedgerParameters) MinimumClaimableRewards() coin.Amount {
	cost, err := claimRewardsCost(parameters, true)
	var realDustFee *big.Int
	if err == nil {
		normalized, ok := normalizeClaimCost(
			cost,
			parameters.Limits.BlockLimits,
		)
		if ok {
			realDustFee = claimOverallCost(
				parameters.FeePrices,
				normalized,
			)
		} else {
			realDustFee = new(big.Int).Set(fixedPointMax)
		}
	} else {
		realDustFee = new(big.Int).Set(fixedPointMax)
	}
	nightDustRatio := fixedPointFromUint64Ratio(
		parameters.Dust.NightDustRatio,
		specksPerDust/starsPerNight,
	)
	nightToPayAtCap := fixedPointDivide(realDustFee, nightDustRatio)
	minimumNight := fixedPointMultiply(
		nightToPayAtCap,
		fixedPointFromBytes(parameters.Limits.BlockWithdrawalMinimumMultiple),
	)
	return fixedPointAtomicUnits(minimumNight, starsPerNight)
}

type claimNormalizedCost struct {
	readTime     *big.Int
	computeTime  *big.Int
	blockUsage   *big.Int
	bytesWritten *big.Int
	bytesChurned *big.Int
}

func claimRewardsCost(
	parameters LedgerParameters,
	enforceTimeToDismiss bool,
) (SyntheticCost, error) {
	model := parameters.CostModel
	validation := model.BaselineCost
	validation.ComputeTime = claimDurationAdd(
		validation.ComputeTime,
		model.RuntimeCostModel.SignatureVerifyConstant,
	)
	if model.ParallelismFactor == 0 {
		return SyntheticCost{}, fmt.Errorf(
			"%w: parallelism factor is zero",
			ErrInvalidTransactionCostModel,
		)
	}
	validation.ComputeTime = impact.CostDuration(
		claimCeilDivide(
			uint64(validation.ComputeTime),
			model.ParallelismFactor,
		),
	)
	application := claimRewardsApplicationCost(model)
	cost := claimSyntheticAdd(
		claimRunningToSynthetic(validation),
		claimRunningToSynthetic(application),
	)
	costToDismiss := claimSyntheticAdd(
		claimRunningToSynthetic(validation),
		claimRunningToSynthetic(application),
	)
	perByte := claimSaturatingMultiply(
		uint64(parameters.Limits.TimeToDismissPerByte),
		claimRewardsEstimatedSize,
	)
	allowed := max(
		perByte,
		uint64(parameters.Limits.MinimumTimeToDismiss),
	)
	actual := max(
		uint64(costToDismiss.ReadTime),
		uint64(costToDismiss.ComputeTime),
	)
	if enforceTimeToDismiss && actual > allowed {
		return SyntheticCost{}, OutsideTimeToDismissError{
			TimeToDismiss:        impact.CostDuration(actual),
			AllowedTimeToDismiss: impact.CostDuration(allowed),
			Size:                 claimRewardsEstimatedSize,
		}
	}
	return cost, nil
}

func claimRewardsApplicationCost(model TransactionCostModel) RunningCost {
	cost := model.BaselineCost
	cost = claimRunningAdd(
		cost,
		claimMapIndex(model.RuntimeCostModel, claimExpectedMapDepth),
	)
	cost = claimRunningAdd(cost, claimMapInsert(claimExpectedMapDepth, true))
	lookup := claimRunningMultiply(
		claimMapIndex(model.RuntimeCostModel, claimTimeFilterMapDepth),
		2,
	)
	lookup = claimRunningAdd(
		lookup,
		claimCellRead(model.RuntimeCostModel, persistentHashSize),
	)
	cost = claimRunningAdd(cost, lookup)
	insert := claimRunningMultiply(
		claimMapInsert(claimTimeFilterMapDepth, false),
		2,
	)
	insert = claimRunningAdd(insert, claimCellWrite(persistentHashSize, false))
	cost = claimRunningAdd(cost, insert)
	return claimRunningAdd(
		cost,
		claimMapInsert(claimExpectedMapDepth, false),
	)
}

func claimCellRead(model impact.CostModel, size uint64) RunningCost {
	blocks := max(uint64(1), (size+4095)/4096)
	time := claimDurationAdd(
		model.ReadTimeSynchronous4K,
		impact.CostDuration(claimSaturatingMultiply(
			uint64(model.ReadTimeBatched4K),
			blocks-1,
		)),
	)
	return RunningCost{ReadTime: time, ComputeTime: time}
}

func claimMapIndex(model impact.CostModel, depth uint64) RunningCost {
	return claimRunningMultiply(
		claimCellRead(model, persistentHashSize*16),
		(depth+3)/4,
	)
}

func claimCellWrite(size uint64, overwrite bool) RunningCost {
	result := RunningCost{BytesWritten: size}
	if overwrite {
		result.BytesDeleted = size
	}
	return result
}

func claimMapInsert(depth uint64, overwrite bool) RunningCost {
	layers := (depth + 3) / 4
	return claimRunningAdd(
		claimRunningMultiply(
			claimCellWrite(persistentHashSize*16, true),
			layers,
		),
		claimCellWrite(persistentHashSize, overwrite),
	)
}

func claimRunningAdd(left, right RunningCost) RunningCost {
	return RunningCost{
		ReadTime: claimDurationAdd(left.ReadTime, right.ReadTime),
		ComputeTime: claimDurationAdd(
			left.ComputeTime,
			right.ComputeTime,
		),
		BytesWritten: claimSaturatingAdd(
			left.BytesWritten,
			right.BytesWritten,
		),
		BytesDeleted: claimSaturatingAdd(
			left.BytesDeleted,
			right.BytesDeleted,
		),
	}
}

func claimRunningMultiply(cost RunningCost, multiplier uint64) RunningCost {
	return RunningCost{
		ReadTime: impact.CostDuration(claimSaturatingMultiply(
			uint64(cost.ReadTime),
			multiplier,
		)),
		ComputeTime: impact.CostDuration(claimSaturatingMultiply(
			uint64(cost.ComputeTime),
			multiplier,
		)),
		BytesWritten: claimSaturatingMultiply(cost.BytesWritten, multiplier),
		BytesDeleted: claimSaturatingMultiply(cost.BytesDeleted, multiplier),
	}
}

func claimRunningToSynthetic(cost RunningCost) SyntheticCost {
	written := cost.BytesWritten
	if cost.BytesDeleted < written {
		written -= cost.BytesDeleted
	} else {
		written = 0
	}
	return SyntheticCost{
		ReadTime:     cost.ReadTime,
		ComputeTime:  cost.ComputeTime,
		BytesWritten: written,
		BytesChurned: cost.BytesWritten - written,
	}
}

func claimSyntheticAdd(left, right SyntheticCost) SyntheticCost {
	return SyntheticCost{
		ReadTime: claimDurationAdd(left.ReadTime, right.ReadTime),
		ComputeTime: claimDurationAdd(
			left.ComputeTime,
			right.ComputeTime,
		),
		BlockUsage: claimSaturatingAdd(left.BlockUsage, right.BlockUsage),
		BytesWritten: claimSaturatingAdd(
			left.BytesWritten,
			right.BytesWritten,
		),
		BytesChurned: claimSaturatingAdd(
			left.BytesChurned,
			right.BytesChurned,
		),
	}
}

func normalizeClaimCost(
	cost SyntheticCost,
	limits SyntheticCost,
) (claimNormalizedCost, bool) {
	result := claimNormalizedCost{
		readTime: fixedPointFromUint64Ratio(
			uint64(cost.ReadTime),
			uint64(limits.ReadTime),
		),
		computeTime: fixedPointFromUint64Ratio(
			uint64(cost.ComputeTime),
			uint64(limits.ComputeTime),
		),
		blockUsage: fixedPointFromUint64Ratio(
			cost.BlockUsage,
			limits.BlockUsage,
		),
		bytesWritten: fixedPointFromUint64Ratio(
			cost.BytesWritten,
			limits.BytesWritten,
		),
		bytesChurned: fixedPointFromUint64Ratio(
			cost.BytesChurned,
			limits.BytesChurned,
		),
	}
	values := []*big.Int{
		result.readTime,
		result.computeTime,
		result.blockUsage,
		result.bytesWritten,
		result.bytesChurned,
	}
	for _, value := range values {
		if value.Cmp(fixedPointScale) > 0 {
			return claimNormalizedCost{}, false
		}
	}
	return result, true
}

func claimOverallCost(
	prices FeePrices,
	cost claimNormalizedCost,
) *big.Int {
	read := fixedPointMultiply(
		fixedPointFromBytes(prices.ReadFactor),
		cost.readTime,
	)
	compute := fixedPointMultiply(
		fixedPointFromBytes(prices.ComputeFactor),
		cost.computeTime,
	)
	block := fixedPointMultiply(
		fixedPointFromBytes(prices.BlockUsageFactor),
		cost.blockUsage,
	)
	write := fixedPointMultiply(
		fixedPointFromBytes(prices.WriteFactor),
		cost.bytesWritten,
	)
	churn := fixedPointMultiply(
		fixedPointFromBytes(prices.WriteFactor),
		cost.bytesChurned,
	)
	utilization := read
	if compute.Cmp(utilization) > 0 {
		utilization = compute
	}
	if block.Cmp(utilization) > 0 {
		utilization = block
	}
	total := fixedPointAdd(utilization, write)
	total = fixedPointAdd(total, churn)
	return fixedPointMultiply(
		fixedPointFromBytes(prices.OverallPrice),
		total,
	)
}

func fixedPointFromBytes(value FixedPoint) *big.Int {
	var encoded [16]byte
	for index := range value {
		encoded[len(encoded)-1-index] = value[index]
	}
	result := new(big.Int).SetBytes(encoded[:])
	if value[len(value)-1]&0x80 != 0 {
		result.Sub(result, fixedPointModulus)
	}
	return result
}

func fixedPointFromUint64Ratio(numerator, denominator uint64) *big.Int {
	if denominator == 0 {
		return new(big.Int).Set(fixedPointMax)
	}
	shifted := new(big.Int).Lsh(new(big.Int).SetUint64(numerator), 64)
	return positiveCeilQuotient(shifted, new(big.Int).SetUint64(denominator))
}

func fixedPointAdd(left, right *big.Int) *big.Int {
	return clampFixedPoint(new(big.Int).Add(left, right))
}

func fixedPointMultiply(left, right *big.Int) *big.Int {
	result := new(big.Int).Mul(left, right)
	result.Rsh(result, 64)
	if result.Cmp(fixedPointMax) > 0 {
		return new(big.Int).Set(fixedPointMax)
	}
	return wrapSigned128(result)
}

func fixedPointDivide(left, right *big.Int) *big.Int {
	if right.Sign() == 0 {
		return new(big.Int).Set(fixedPointMax)
	}
	numerator := new(big.Int).Lsh(new(big.Int).Abs(left), 64)
	denominator := new(big.Int).Abs(right)
	result := positiveCeilQuotient(numerator, denominator)
	if result.Cmp(maximumUint128) > 0 {
		result.Set(fixedPointMax)
	} else {
		result = wrapSigned128(result)
	}
	if left.Sign()*right.Sign() < 0 {
		result.Neg(result)
		result = wrapSigned128(result)
	}
	return result
}

func fixedPointAtomicUnits(value *big.Int, base uint64) coin.Amount {
	product := new(big.Int).Mul(value, new(big.Int).SetUint64(base))
	quotient := new(big.Int)
	remainder := new(big.Int)
	quotient.QuoRem(product, fixedPointScale, remainder)
	if remainder.Sign() > 0 {
		quotient.Add(quotient, big.NewInt(1))
	}
	if quotient.Sign() < 0 {
		return coin.Amount{}
	}
	if quotient.Cmp(maximumUint128) > 0 {
		return maxAmount()
	}
	low := quotient.Uint64()
	high := new(big.Int).Rsh(new(big.Int).Set(quotient), 64).Uint64()
	return coin.Amount{Low: low, High: high}
}

func positiveCeilQuotient(numerator, denominator *big.Int) *big.Int {
	quotient := new(big.Int)
	remainder := new(big.Int)
	quotient.QuoRem(numerator, denominator, remainder)
	if remainder.Sign() != 0 {
		quotient.Add(quotient, big.NewInt(1))
	}
	return quotient
}

func clampFixedPoint(value *big.Int) *big.Int {
	if value.Cmp(fixedPointMax) > 0 {
		return new(big.Int).Set(fixedPointMax)
	}
	if value.Cmp(fixedPointMin) < 0 {
		return new(big.Int).Set(fixedPointMin)
	}
	return value
}

func wrapSigned128(value *big.Int) *big.Int {
	result := new(big.Int).Mod(value, fixedPointModulus)
	if result.Bit(127) != 0 {
		result.Sub(result, fixedPointModulus)
	}
	return result
}

func claimDurationAdd(
	left impact.CostDuration,
	right impact.CostDuration,
) impact.CostDuration {
	return impact.CostDuration(claimSaturatingAdd(uint64(left), uint64(right)))
}

func claimSaturatingAdd(left, right uint64) uint64 {
	result, carry := bits.Add64(left, right, 0)
	if carry != 0 {
		return ^uint64(0)
	}
	return result
}

func claimSaturatingMultiply(left, right uint64) uint64 {
	high, low := bits.Mul64(left, right)
	if high != 0 {
		return ^uint64(0)
	}
	return low
}

func claimCeilDivide(value, denominator uint64) uint64 {
	return value/denominator + boolUint64(value%denominator != 0)
}

func boolUint64(value bool) uint64 {
	if value {
		return 1
	}
	return 0
}
