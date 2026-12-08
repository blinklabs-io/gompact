// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package impact

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/blinklabs-io/gompact/internal/ledger8/serialize"
)

const costModelTag = "impact-cost-model[v4]"

var ErrInvalidCostModel = errors.New("invalid ledger-8 Impact cost model")

// EncodeTaggedCostModel returns the deployed tagged Impact cost-model encoding.
func EncodeTaggedCostModel(model CostModel) []byte {
	return serialize.Tagged(costModelTag, AppendCostModel(nil, model))
}

// DecodeTaggedCostModel decodes a canonical deployed Impact cost model.
func DecodeTaggedCostModel(data []byte) (CostModel, error) {
	payload, err := serialize.Untagged(data, costModelTag)
	if err != nil {
		return CostModel{}, fmt.Errorf("%w: %w", ErrInvalidCostModel, err)
	}
	reader := serialize.NewReader(payload)
	model, err := ReadCostModel(reader)
	if err != nil {
		return CostModel{}, err
	}
	if err := reader.Done(); err != nil {
		return CostModel{}, fmt.Errorf("%w: %w", ErrInvalidCostModel, err)
	}
	if !bytes.Equal(EncodeTaggedCostModel(model), data) {
		return CostModel{}, fmt.Errorf(
			"%w: encoding is not in normal form",
			ErrInvalidCostModel,
		)
	}
	return model, nil
}

// AppendCostModel appends the canonical untagged Impact cost-model payload.
func AppendCostModel(dst []byte, model CostModel) []byte {
	var writer serialize.Writer
	for _, value := range costModelValues(model) {
		writer.ScaleUint64(uint64(value))
	}
	return append(dst, writer.BytesValue()...)
}

// ReadCostModel reads an untagged Impact cost-model payload.
func ReadCostModel(reader *serialize.Reader) (CostModel, error) {
	if reader == nil {
		return CostModel{}, fmt.Errorf("%w: nil reader", ErrInvalidCostModel)
	}
	model := CostModel{}
	for index, field := range costModelPointers(&model) {
		value, err := reader.ScaleUint64()
		if err != nil {
			return CostModel{}, fmt.Errorf(
				"%w: field %d: %w",
				ErrInvalidCostModel,
				index,
				err,
			)
		}
		*field = CostDuration(value)
	}
	return model, nil
}

func costModelValues(model CostModel) []CostDuration {
	return []CostDuration{
		model.NoopConstant,
		model.NoopCoeffArg,
		model.Lt,
		model.Eq,
		model.TypeNull,
		model.TypeCell,
		model.TypeMap,
		model.TypeBMT,
		model.TypeArray,
		model.SizeMap,
		model.SizeBMT,
		model.SizeArray,
		model.NewNull,
		model.NewCell,
		model.NewMap,
		model.NewBMT,
		model.NewArray,
		model.And,
		model.Or,
		model.Neg,
		model.LogNullConstant,
		model.LogNullCoeffValueSize,
		model.LogCellConstant,
		model.LogCellCoeffValueSize,
		model.LogMapConstant,
		model.LogMapCoeffValueSize,
		model.LogBMTConstant,
		model.LogBMTCoeffValueSize,
		model.LogArrayConstant,
		model.LogArrayCoeffValueSize,
		model.Root,
		model.Pop,
		model.PopeqConstant,
		model.PopeqCoeffValueSize,
		model.PopeqCachedConstant,
		model.PopeqCachedCoeffValueSize,
		model.Addi,
		model.Subi,
		model.PushNull,
		model.PushCell,
		model.PushMap,
		model.PushBMT,
		model.PushArray,
		model.PushStorageNull,
		model.PushStorageCell,
		model.PushStorageMap,
		model.PushStorageBMT,
		model.PushStorageArray,
		model.BranchConstant,
		model.BranchCoeffArg,
		model.JmpConstant,
		model.JmpCoeffArg,
		model.Add,
		model.Sub,
		model.ConcatConstant,
		model.ConcatCoeffTotalSize,
		model.ConcatCachedConstant,
		model.ConcatCachedCoeffTotalSize,
		model.MemberConstant,
		model.MemberCoeffKeySize,
		model.MemberCoeffContainerLogSize,
		model.RemMapConstant,
		model.RemMapCoeffKeySize,
		model.RemMapCoeffContainerLogSize,
		model.RemBMTConstant,
		model.RemBMTCoeffKeySize,
		model.RemBMTCoeffContainerLogSize,
		model.RemCachedMapConstant,
		model.RemCachedMapCoeffKeySize,
		model.RemCachedMapCoeffContainerLogSize,
		model.RemCachedBMTConstant,
		model.RemCachedBMTCoeffKeySize,
		model.RemCachedBMTCoeffContainerLogSize,
		model.DupConstant,
		model.DupCoeffArg,
		model.SwapConstant,
		model.SwapCoeffArg,
		model.IdxMapConstant,
		model.IdxMapCoeffKeySize,
		model.IdxMapCoeffContainerLogSize,
		model.IdxBMTConstant,
		model.IdxBMTCoeffKeySize,
		model.IdxBMTCoeffContainerLogSize,
		model.IdxArray,
		model.IdxPushMapConstant,
		model.IdxPushMapCoeffKeySize,
		model.IdxPushMapCoeffContainerLogSize,
		model.IdxPushBMTConstant,
		model.IdxPushBMTCoeffKeySize,
		model.IdxPushBMTCoeffContainerLogSize,
		model.IdxPushArray,
		model.IdxCachedMapConstant,
		model.IdxCachedMapCoeffKeySize,
		model.IdxCachedMapCoeffContainerLogSize,
		model.IdxCachedBMTConstant,
		model.IdxCachedBMTCoeffKeySize,
		model.IdxCachedBMTCoeffContainerLogSize,
		model.IdxCachedArray,
		model.IdxPushCachedMapConstant,
		model.IdxPushCachedMapCoeffKeySize,
		model.IdxPushCachedMapCoeffContainerLogSize,
		model.IdxPushCachedBMTConstant,
		model.IdxPushCachedBMTCoeffKeySize,
		model.IdxPushCachedBMTCoeffContainerLogSize,
		model.IdxPushCachedArray,
		model.InsMapConstant,
		model.InsMapCoeffKeySize,
		model.InsMapCoeffContainerLogSize,
		model.InsBMTConstant,
		model.InsBMTCoeffKeySize,
		model.InsBMTCoeffContainerLogSize,
		model.InsArray,
		model.InsCachedMapConstant,
		model.InsCachedMapCoeffKeySize,
		model.InsCachedMapCoeffContainerLogSize,
		model.InsCachedBMTConstant,
		model.InsCachedBMTCoeffKeySize,
		model.InsCachedBMTCoeffContainerLogSize,
		model.InsCachedArray,
		model.Ckpt,
		model.SignatureVerifyConstant,
		model.SignatureVerifyCoeffSize,
		model.PedersenValid,
		model.VerifierKeyLoad,
		model.ProofVerifyConstant,
		model.ProofVerifyCoeffSize,
		model.HashToCurve,
		model.ECAdd,
		model.ECMul,
		model.TransientHash,
		model.GetWritesConstant,
		model.GetWritesCoeffKeysAddedSize,
		model.UpdateRCMapConstant,
		model.UpdateRCMapCoeffKeysAddedSize,
		model.GcRCMapConstant,
		model.GcRCMapCoeffKeysRemovedSize,
		model.ReadTimeBatched4K,
		model.ReadTimeSynchronous4K,
	}
}

func costModelPointers(model *CostModel) []*CostDuration {
	return []*CostDuration{
		&model.NoopConstant,
		&model.NoopCoeffArg,
		&model.Lt,
		&model.Eq,
		&model.TypeNull,
		&model.TypeCell,
		&model.TypeMap,
		&model.TypeBMT,
		&model.TypeArray,
		&model.SizeMap,
		&model.SizeBMT,
		&model.SizeArray,
		&model.NewNull,
		&model.NewCell,
		&model.NewMap,
		&model.NewBMT,
		&model.NewArray,
		&model.And,
		&model.Or,
		&model.Neg,
		&model.LogNullConstant,
		&model.LogNullCoeffValueSize,
		&model.LogCellConstant,
		&model.LogCellCoeffValueSize,
		&model.LogMapConstant,
		&model.LogMapCoeffValueSize,
		&model.LogBMTConstant,
		&model.LogBMTCoeffValueSize,
		&model.LogArrayConstant,
		&model.LogArrayCoeffValueSize,
		&model.Root,
		&model.Pop,
		&model.PopeqConstant,
		&model.PopeqCoeffValueSize,
		&model.PopeqCachedConstant,
		&model.PopeqCachedCoeffValueSize,
		&model.Addi,
		&model.Subi,
		&model.PushNull,
		&model.PushCell,
		&model.PushMap,
		&model.PushBMT,
		&model.PushArray,
		&model.PushStorageNull,
		&model.PushStorageCell,
		&model.PushStorageMap,
		&model.PushStorageBMT,
		&model.PushStorageArray,
		&model.BranchConstant,
		&model.BranchCoeffArg,
		&model.JmpConstant,
		&model.JmpCoeffArg,
		&model.Add,
		&model.Sub,
		&model.ConcatConstant,
		&model.ConcatCoeffTotalSize,
		&model.ConcatCachedConstant,
		&model.ConcatCachedCoeffTotalSize,
		&model.MemberConstant,
		&model.MemberCoeffKeySize,
		&model.MemberCoeffContainerLogSize,
		&model.RemMapConstant,
		&model.RemMapCoeffKeySize,
		&model.RemMapCoeffContainerLogSize,
		&model.RemBMTConstant,
		&model.RemBMTCoeffKeySize,
		&model.RemBMTCoeffContainerLogSize,
		&model.RemCachedMapConstant,
		&model.RemCachedMapCoeffKeySize,
		&model.RemCachedMapCoeffContainerLogSize,
		&model.RemCachedBMTConstant,
		&model.RemCachedBMTCoeffKeySize,
		&model.RemCachedBMTCoeffContainerLogSize,
		&model.DupConstant,
		&model.DupCoeffArg,
		&model.SwapConstant,
		&model.SwapCoeffArg,
		&model.IdxMapConstant,
		&model.IdxMapCoeffKeySize,
		&model.IdxMapCoeffContainerLogSize,
		&model.IdxBMTConstant,
		&model.IdxBMTCoeffKeySize,
		&model.IdxBMTCoeffContainerLogSize,
		&model.IdxArray,
		&model.IdxPushMapConstant,
		&model.IdxPushMapCoeffKeySize,
		&model.IdxPushMapCoeffContainerLogSize,
		&model.IdxPushBMTConstant,
		&model.IdxPushBMTCoeffKeySize,
		&model.IdxPushBMTCoeffContainerLogSize,
		&model.IdxPushArray,
		&model.IdxCachedMapConstant,
		&model.IdxCachedMapCoeffKeySize,
		&model.IdxCachedMapCoeffContainerLogSize,
		&model.IdxCachedBMTConstant,
		&model.IdxCachedBMTCoeffKeySize,
		&model.IdxCachedBMTCoeffContainerLogSize,
		&model.IdxCachedArray,
		&model.IdxPushCachedMapConstant,
		&model.IdxPushCachedMapCoeffKeySize,
		&model.IdxPushCachedMapCoeffContainerLogSize,
		&model.IdxPushCachedBMTConstant,
		&model.IdxPushCachedBMTCoeffKeySize,
		&model.IdxPushCachedBMTCoeffContainerLogSize,
		&model.IdxPushCachedArray,
		&model.InsMapConstant,
		&model.InsMapCoeffKeySize,
		&model.InsMapCoeffContainerLogSize,
		&model.InsBMTConstant,
		&model.InsBMTCoeffKeySize,
		&model.InsBMTCoeffContainerLogSize,
		&model.InsArray,
		&model.InsCachedMapConstant,
		&model.InsCachedMapCoeffKeySize,
		&model.InsCachedMapCoeffContainerLogSize,
		&model.InsCachedBMTConstant,
		&model.InsCachedBMTCoeffKeySize,
		&model.InsCachedBMTCoeffContainerLogSize,
		&model.InsCachedArray,
		&model.Ckpt,
		&model.SignatureVerifyConstant,
		&model.SignatureVerifyCoeffSize,
		&model.PedersenValid,
		&model.VerifierKeyLoad,
		&model.ProofVerifyConstant,
		&model.ProofVerifyCoeffSize,
		&model.HashToCurve,
		&model.ECAdd,
		&model.ECMul,
		&model.TransientHash,
		&model.GetWritesConstant,
		&model.GetWritesCoeffKeysAddedSize,
		&model.UpdateRCMapConstant,
		&model.UpdateRCMapCoeffKeysAddedSize,
		&model.GcRCMapConstant,
		&model.GcRCMapCoeffKeysRemovedSize,
		&model.ReadTimeBatched4K,
		&model.ReadTimeSynchronous4K,
	}
}
