// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
	"github.com/blinklabs-io/gompact/internal/ledger8/impact"
	"github.com/blinklabs-io/gompact/internal/ledger8/serialize"
)

const ledgerParametersTag = "ledger-parameters[v5]"

var ErrInvalidLedgerParameters = errors.New(
	"invalid ledger-8 parameters",
)

// FixedPoint is a signed 64.64 fixed-point value in its deployed i128
// representation.
type FixedPoint [16]byte

// NewFixedPoint constructs a non-negative 64.64 fixed-point ratio.
func NewFixedPoint(numerator, denominator uint64) (FixedPoint, error) {
	if denominator == 0 {
		return FixedPoint{}, fmt.Errorf(
			"%w: zero fixed-point denominator",
			ErrInvalidLedgerParameters,
		)
	}
	integer, remainder := bits.Div64(0, numerator, denominator)
	fraction, _ := bits.Div64(remainder, 0, denominator)
	var result FixedPoint
	binary.LittleEndian.PutUint64(result[:8], fraction)
	binary.LittleEndian.PutUint64(result[8:], integer)
	return result, nil
}

// Duration is a signed number of seconds in its deployed i128 representation.
type Duration [16]byte

// DurationFromSeconds constructs a duration from a signed 64-bit second count.
func DurationFromSeconds(seconds int64) Duration {
	var result Duration
	binary.LittleEndian.PutUint64(
		result[:8],
		uint64(seconds), // #nosec G115 -- preserves two's-complement bits
	)
	if seconds < 0 {
		binary.LittleEndian.PutUint64(result[8:], ^uint64(0))
	}
	return result
}

// RunningCost tracks modeled execution costs before normalization.
type RunningCost struct {
	ReadTime     impact.CostDuration
	ComputeTime  impact.CostDuration
	BytesWritten uint64
	BytesDeleted uint64
}

// SyntheticCost tracks normalized block-resource dimensions.
type SyntheticCost struct {
	ReadTime     impact.CostDuration
	ComputeTime  impact.CostDuration
	BlockUsage   uint64
	BytesWritten uint64
	BytesChurned uint64
}

// TransactionCostModel combines the Impact model with ledger-level costs.
type TransactionCostModel struct {
	RuntimeCostModel  impact.CostModel
	ParallelismFactor uint64
	BaselineCost      RunningCost
}

// TransactionLimits bounds transaction and block resource consumption.
type TransactionLimits struct {
	TransactionByteLimit           uint64
	TimeToDismissPerByte           impact.CostDuration
	MinimumTimeToDismiss           impact.CostDuration
	BlockLimits                    SyntheticCost
	BlockWithdrawalMinimumMultiple FixedPoint
}

// DustParameters controls DUST generation and expiration.
type DustParameters struct {
	NightDustRatio      uint64
	GenerationDecayRate uint32
	DustGracePeriod     Duration
}

// FeePrices prices each normalized block-resource dimension.
type FeePrices struct {
	OverallPrice     FixedPoint
	ReadFactor       FixedPoint
	ComputeFactor    FixedPoint
	BlockUsageFactor FixedPoint
	WriteFactor      FixedPoint
}

// LedgerParameters is the deployed ledger-parameters[v5] value.
type LedgerParameters struct {
	CostModel                             TransactionCostModel
	Limits                                TransactionLimits
	Dust                                  DustParameters
	FeePrices                             FeePrices
	GlobalTTL                             Duration
	CostDimensionMinimumRatio             FixedPoint
	PriceAdjustmentAParameter             FixedPoint
	CardanoToMidnightBridgeFeeBasisPoints uint32
	CardanoToMidnightBridgeMinimumAmount  coin.Amount
}

// InitialLedgerParameters returns the deployed ledger-8 initial parameters.
func InitialLedgerParameters() LedgerParameters {
	one := mustFixedPoint(1, 1)
	return LedgerParameters{
		CostModel: TransactionCostModel{
			RuntimeCostModel:  impact.InitialCostModel(),
			ParallelismFactor: 4,
			BaselineCost: RunningCost{
				ComputeTime: 100_000_000,
			},
		},
		Limits: TransactionLimits{
			TransactionByteLimit: 1 << 20,
			TimeToDismissPerByte: 2_000_000,
			MinimumTimeToDismiss: 15_000_000_000,
			BlockLimits: SyntheticCost{
				ReadTime:     1_000_000_000_000,
				ComputeTime:  1_000_000_000_000,
				BlockUsage:   200_000,
				BytesWritten: 50_000,
				BytesChurned: 1_000_000,
			},
			BlockWithdrawalMinimumMultiple: mustFixedPoint(1, 2),
		},
		Dust: DustParameters{
			NightDustRatio:      5_000_000_000,
			GenerationDecayRate: 8_267,
			DustGracePeriod:     DurationFromSeconds(3 * 60 * 60),
		},
		FeePrices: FeePrices{
			OverallPrice:     mustFixedPoint(10, 1),
			ReadFactor:       one,
			ComputeFactor:    one,
			BlockUsageFactor: one,
			WriteFactor:      one,
		},
		GlobalTTL:                             DurationFromSeconds(60 * 60),
		CostDimensionMinimumRatio:             mustFixedPoint(1, 4),
		PriceAdjustmentAParameter:             mustFixedPoint(100, 1),
		CardanoToMidnightBridgeFeeBasisPoints: 500,
		CardanoToMidnightBridgeMinimumAmount:  coin.AmountFromUint64(1_000),
	}
}

// EncodeTaggedLedgerParameters returns the deployed tagged parameter encoding.
func EncodeTaggedLedgerParameters(parameters LedgerParameters) []byte {
	return serialize.Tagged(
		ledgerParametersTag,
		AppendLedgerParameters(nil, parameters),
	)
}

// DecodeTaggedLedgerParameters decodes canonical deployed ledger parameters.
func DecodeTaggedLedgerParameters(data []byte) (LedgerParameters, error) {
	payload, err := serialize.Untagged(data, ledgerParametersTag)
	if err != nil {
		return LedgerParameters{}, ledgerParametersError(err)
	}
	reader := serialize.NewReader(payload)
	parameters, err := ReadLedgerParameters(reader)
	if err != nil {
		return LedgerParameters{}, err
	}
	if err := reader.Done(); err != nil {
		return LedgerParameters{}, ledgerParametersError(err)
	}
	if !bytes.Equal(EncodeTaggedLedgerParameters(parameters), data) {
		return LedgerParameters{}, ledgerParametersError(errors.New(
			"encoding is not in normal form",
		))
	}
	return parameters, nil
}

// AppendLedgerParameters appends the canonical untagged parameter payload.
func AppendLedgerParameters(dst []byte, parameters LedgerParameters) []byte {
	var writer serialize.Writer
	writer.Fixed(
		impact.AppendCostModel(nil, parameters.CostModel.RuntimeCostModel),
	)
	writer.ScaleUint64(parameters.CostModel.ParallelismFactor)
	appendRunningCost(&writer, parameters.CostModel.BaselineCost)
	writer.ScaleUint64(parameters.Limits.TransactionByteLimit)
	writer.ScaleUint64(uint64(parameters.Limits.TimeToDismissPerByte))
	writer.ScaleUint64(uint64(parameters.Limits.MinimumTimeToDismiss))
	appendSyntheticCost(&writer, parameters.Limits.BlockLimits)
	writer.Fixed(parameters.Limits.BlockWithdrawalMinimumMultiple[:])
	writer.ScaleUint64(parameters.Dust.NightDustRatio)
	writer.ScaleUint32(parameters.Dust.GenerationDecayRate)
	writer.Fixed(parameters.Dust.DustGracePeriod[:])
	appendFeePrices(&writer, parameters.FeePrices)
	writer.Fixed(parameters.GlobalTTL[:])
	writer.Fixed(parameters.CostDimensionMinimumRatio[:])
	writer.Fixed(parameters.PriceAdjustmentAParameter[:])
	writer.ScaleUint32(parameters.CardanoToMidnightBridgeFeeBasisPoints)
	if err := writer.ScaleBigInt(
		parameters.CardanoToMidnightBridgeMinimumAmount.AppendBinary(nil),
	); err != nil {
		panic("ledger-8 bridge minimum exceeds SCALE encoder capacity")
	}
	return append(dst, writer.BytesValue()...)
}

// ReadLedgerParameters reads an untagged ledger-parameter payload.
func ReadLedgerParameters(
	reader *serialize.Reader,
) (LedgerParameters, error) {
	if reader == nil {
		return LedgerParameters{}, ledgerParametersError(errors.New(
			"nil reader",
		))
	}
	runtimeModel, err := impact.ReadCostModel(reader)
	if err != nil {
		return LedgerParameters{}, ledgerParametersError(err)
	}
	parallelism, err := reader.ScaleUint64()
	if err != nil {
		return LedgerParameters{}, ledgerParameterFieldError(
			"parallelism factor",
			err,
		)
	}
	baseline, err := readRunningCost(reader)
	if err != nil {
		return LedgerParameters{}, ledgerParameterFieldError(
			"baseline cost",
			err,
		)
	}
	byteLimit, err := reader.ScaleUint64()
	if err != nil {
		return LedgerParameters{}, ledgerParameterFieldError(
			"transaction byte limit",
			err,
		)
	}
	timePerByte, err := readCostDuration(reader)
	if err != nil {
		return LedgerParameters{}, ledgerParameterFieldError(
			"dismissal time per byte",
			err,
		)
	}
	minimumDismissal, err := readCostDuration(reader)
	if err != nil {
		return LedgerParameters{}, ledgerParameterFieldError(
			"minimum dismissal time",
			err,
		)
	}
	blockLimits, err := readSyntheticCost(reader)
	if err != nil {
		return LedgerParameters{}, ledgerParameterFieldError(
			"block limits",
			err,
		)
	}
	withdrawalMinimum, err := readFixedPoint(reader)
	if err != nil {
		return LedgerParameters{}, ledgerParameterFieldError(
			"withdrawal minimum",
			err,
		)
	}
	nightDustRatio, err := reader.ScaleUint64()
	if err != nil {
		return LedgerParameters{}, ledgerParameterFieldError(
			"NIGHT DUST ratio",
			err,
		)
	}
	decayRate, err := reader.ScaleUint32()
	if err != nil {
		return LedgerParameters{}, ledgerParameterFieldError(
			"DUST decay rate",
			err,
		)
	}
	gracePeriod, err := readDuration(reader)
	if err != nil {
		return LedgerParameters{}, ledgerParameterFieldError(
			"DUST grace period",
			err,
		)
	}
	feePrices, err := readFeePrices(reader)
	if err != nil {
		return LedgerParameters{}, ledgerParameterFieldError("fee prices", err)
	}
	globalTTL, err := readDuration(reader)
	if err != nil {
		return LedgerParameters{}, ledgerParameterFieldError("global TTL", err)
	}
	minimumRatio, err := readFixedPoint(reader)
	if err != nil {
		return LedgerParameters{}, ledgerParameterFieldError(
			"minimum cost ratio",
			err,
		)
	}
	adjustment, err := readFixedPoint(reader)
	if err != nil {
		return LedgerParameters{}, ledgerParameterFieldError(
			"price adjustment",
			err,
		)
	}
	basisPoints, err := reader.ScaleUint32()
	if err != nil {
		return LedgerParameters{}, ledgerParameterFieldError("bridge fee", err)
	}
	minimumAmountBytes, err := reader.ScaleBigInt(coin.AmountSize)
	if err != nil {
		return LedgerParameters{}, ledgerParameterFieldError(
			"bridge minimum",
			err,
		)
	}
	minimumAmount, err := coin.ParseAmount(minimumAmountBytes)
	if err != nil {
		return LedgerParameters{}, ledgerParameterFieldError(
			"bridge minimum",
			err,
		)
	}
	return LedgerParameters{
		CostModel: TransactionCostModel{
			RuntimeCostModel:  runtimeModel,
			ParallelismFactor: parallelism,
			BaselineCost:      baseline,
		},
		Limits: TransactionLimits{
			TransactionByteLimit:           byteLimit,
			TimeToDismissPerByte:           timePerByte,
			MinimumTimeToDismiss:           minimumDismissal,
			BlockLimits:                    blockLimits,
			BlockWithdrawalMinimumMultiple: withdrawalMinimum,
		},
		Dust: DustParameters{
			NightDustRatio:      nightDustRatio,
			GenerationDecayRate: decayRate,
			DustGracePeriod:     gracePeriod,
		},
		FeePrices:                             feePrices,
		GlobalTTL:                             globalTTL,
		CostDimensionMinimumRatio:             minimumRatio,
		PriceAdjustmentAParameter:             adjustment,
		CardanoToMidnightBridgeFeeBasisPoints: basisPoints,
		CardanoToMidnightBridgeMinimumAmount:  minimumAmount,
	}, nil
}

func appendRunningCost(writer *serialize.Writer, cost RunningCost) {
	writer.ScaleUint64(uint64(cost.ReadTime))
	writer.ScaleUint64(uint64(cost.ComputeTime))
	writer.ScaleUint64(cost.BytesWritten)
	writer.ScaleUint64(cost.BytesDeleted)
}

func readRunningCost(reader *serialize.Reader) (RunningCost, error) {
	readTime, err := readCostDuration(reader)
	if err != nil {
		return RunningCost{}, err
	}
	computeTime, err := readCostDuration(reader)
	if err != nil {
		return RunningCost{}, err
	}
	bytesWritten, err := reader.ScaleUint64()
	if err != nil {
		return RunningCost{}, err
	}
	bytesDeleted, err := reader.ScaleUint64()
	if err != nil {
		return RunningCost{}, err
	}
	return RunningCost{
		ReadTime:     readTime,
		ComputeTime:  computeTime,
		BytesWritten: bytesWritten,
		BytesDeleted: bytesDeleted,
	}, nil
}

func appendSyntheticCost(writer *serialize.Writer, cost SyntheticCost) {
	writer.ScaleUint64(uint64(cost.ReadTime))
	writer.ScaleUint64(uint64(cost.ComputeTime))
	writer.ScaleUint64(cost.BlockUsage)
	writer.ScaleUint64(cost.BytesWritten)
	writer.ScaleUint64(cost.BytesChurned)
}

func readSyntheticCost(reader *serialize.Reader) (SyntheticCost, error) {
	readTime, err := readCostDuration(reader)
	if err != nil {
		return SyntheticCost{}, err
	}
	computeTime, err := readCostDuration(reader)
	if err != nil {
		return SyntheticCost{}, err
	}
	blockUsage, err := reader.ScaleUint64()
	if err != nil {
		return SyntheticCost{}, err
	}
	bytesWritten, err := reader.ScaleUint64()
	if err != nil {
		return SyntheticCost{}, err
	}
	bytesChurned, err := reader.ScaleUint64()
	if err != nil {
		return SyntheticCost{}, err
	}
	return SyntheticCost{
		ReadTime:     readTime,
		ComputeTime:  computeTime,
		BlockUsage:   blockUsage,
		BytesWritten: bytesWritten,
		BytesChurned: bytesChurned,
	}, nil
}

func appendFeePrices(writer *serialize.Writer, prices FeePrices) {
	writer.Fixed(prices.OverallPrice[:])
	writer.Fixed(prices.ReadFactor[:])
	writer.Fixed(prices.ComputeFactor[:])
	writer.Fixed(prices.BlockUsageFactor[:])
	writer.Fixed(prices.WriteFactor[:])
}

func readFeePrices(reader *serialize.Reader) (FeePrices, error) {
	values := [5]FixedPoint{}
	for index := range values {
		value, err := readFixedPoint(reader)
		if err != nil {
			return FeePrices{}, err
		}
		values[index] = value
	}
	return FeePrices{
		OverallPrice:     values[0],
		ReadFactor:       values[1],
		ComputeFactor:    values[2],
		BlockUsageFactor: values[3],
		WriteFactor:      values[4],
	}, nil
}

func readCostDuration(reader *serialize.Reader) (impact.CostDuration, error) {
	value, err := reader.ScaleUint64()
	return impact.CostDuration(value), err
}

func readFixedPoint(reader *serialize.Reader) (FixedPoint, error) {
	data, err := reader.Fixed(16)
	if err != nil {
		return FixedPoint{}, err
	}
	var result FixedPoint
	copy(result[:], data)
	return result, nil
}

func readDuration(reader *serialize.Reader) (Duration, error) {
	data, err := reader.Fixed(16)
	if err != nil {
		return Duration{}, err
	}
	var result Duration
	copy(result[:], data)
	return result, nil
}

func mustFixedPoint(numerator, denominator uint64) FixedPoint {
	value, err := NewFixedPoint(numerator, denominator)
	if err != nil {
		panic(err)
	}
	return value
}

func ledgerParameterFieldError(field string, err error) error {
	return ledgerParametersError(fmt.Errorf("%s: %w", field, err))
}

func ledgerParametersError(err error) error {
	return fmt.Errorf("%w: %w", ErrInvalidLedgerParameters, err)
}
