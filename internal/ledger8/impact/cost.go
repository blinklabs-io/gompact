// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package impact

import (
	"math"

	"github.com/blinklabs-io/gompact/internal/ledger8/fab"
	"github.com/blinklabs-io/gompact/internal/ledger8/storage"
)

const (
	batched4KReadTime     CostDuration = 2_000_000
	synchronous4KReadTime CostDuration = 85_000_000
)

// CostDuration is a ledger-8 modeled duration in picoseconds.
type CostDuration uint64

// Picoseconds returns the raw modeled duration.
func (d CostDuration) Picoseconds() uint64 {
	return uint64(d)
}

func (d CostDuration) add(other CostDuration) CostDuration {
	return CostDuration(saturatingAdd(uint64(d), uint64(other)))
}

func (d CostDuration) mul(multiplier uint64) CostDuration {
	return CostDuration(saturatingMul(uint64(d), multiplier))
}

// RunningCost tracks Impact compute, storage-read, and storage-churn costs.
type RunningCost struct {
	ReadTime     CostDuration
	ComputeTime  CostDuration
	BytesWritten uint64
	BytesDeleted uint64
}

func (c RunningCost) add(other RunningCost) RunningCost {
	return RunningCost{
		ReadTime:     c.ReadTime.add(other.ReadTime),
		ComputeTime:  c.ComputeTime.add(other.ComputeTime),
		BytesWritten: saturatingAdd(c.BytesWritten, other.BytesWritten),
		BytesDeleted: saturatingAdd(c.BytesDeleted, other.BytesDeleted),
	}
}

func (c RunningCost) mul(multiplier uint64) RunningCost {
	return RunningCost{
		ReadTime:     c.ReadTime.mul(multiplier),
		ComputeTime:  c.ComputeTime.mul(multiplier),
		BytesWritten: saturatingMul(c.BytesWritten, multiplier),
		BytesDeleted: saturatingMul(c.BytesDeleted, multiplier),
	}
}

// CostModel defines the ledger-8 affine cost functions used by Impact.
type CostModel struct {
	NoopConstant                          CostDuration
	NoopCoeffArg                          CostDuration
	Lt                                    CostDuration
	Eq                                    CostDuration
	TypeNull                              CostDuration
	TypeCell                              CostDuration
	TypeMap                               CostDuration
	TypeBMT                               CostDuration
	TypeArray                             CostDuration
	SizeMap                               CostDuration
	SizeBMT                               CostDuration
	SizeArray                             CostDuration
	NewNull                               CostDuration
	NewCell                               CostDuration
	NewMap                                CostDuration
	NewBMT                                CostDuration
	NewArray                              CostDuration
	And                                   CostDuration
	Or                                    CostDuration
	Neg                                   CostDuration
	LogNullConstant                       CostDuration
	LogNullCoeffValueSize                 CostDuration
	LogCellConstant                       CostDuration
	LogCellCoeffValueSize                 CostDuration
	LogMapConstant                        CostDuration
	LogMapCoeffValueSize                  CostDuration
	LogBMTConstant                        CostDuration
	LogBMTCoeffValueSize                  CostDuration
	LogArrayConstant                      CostDuration
	LogArrayCoeffValueSize                CostDuration
	Root                                  CostDuration
	Pop                                   CostDuration
	PopeqConstant                         CostDuration
	PopeqCoeffValueSize                   CostDuration
	PopeqCachedConstant                   CostDuration
	PopeqCachedCoeffValueSize             CostDuration
	Addi                                  CostDuration
	Subi                                  CostDuration
	PushNull                              CostDuration
	PushCell                              CostDuration
	PushMap                               CostDuration
	PushBMT                               CostDuration
	PushArray                             CostDuration
	PushStorageNull                       CostDuration
	PushStorageCell                       CostDuration
	PushStorageMap                        CostDuration
	PushStorageBMT                        CostDuration
	PushStorageArray                      CostDuration
	BranchConstant                        CostDuration
	BranchCoeffArg                        CostDuration
	JmpConstant                           CostDuration
	JmpCoeffArg                           CostDuration
	Add                                   CostDuration
	Sub                                   CostDuration
	ConcatConstant                        CostDuration
	ConcatCoeffTotalSize                  CostDuration
	ConcatCachedConstant                  CostDuration
	ConcatCachedCoeffTotalSize            CostDuration
	MemberConstant                        CostDuration
	MemberCoeffKeySize                    CostDuration
	MemberCoeffContainerLogSize           CostDuration
	RemMapConstant                        CostDuration
	RemMapCoeffKeySize                    CostDuration
	RemMapCoeffContainerLogSize           CostDuration
	RemBMTConstant                        CostDuration
	RemBMTCoeffKeySize                    CostDuration
	RemBMTCoeffContainerLogSize           CostDuration
	RemCachedMapConstant                  CostDuration
	RemCachedMapCoeffKeySize              CostDuration
	RemCachedMapCoeffContainerLogSize     CostDuration
	RemCachedBMTConstant                  CostDuration
	RemCachedBMTCoeffKeySize              CostDuration
	RemCachedBMTCoeffContainerLogSize     CostDuration
	DupConstant                           CostDuration
	DupCoeffArg                           CostDuration
	SwapConstant                          CostDuration
	SwapCoeffArg                          CostDuration
	IdxMapConstant                        CostDuration
	IdxMapCoeffKeySize                    CostDuration
	IdxMapCoeffContainerLogSize           CostDuration
	IdxBMTConstant                        CostDuration
	IdxBMTCoeffKeySize                    CostDuration
	IdxBMTCoeffContainerLogSize           CostDuration
	IdxArray                              CostDuration
	IdxPushMapConstant                    CostDuration
	IdxPushMapCoeffKeySize                CostDuration
	IdxPushMapCoeffContainerLogSize       CostDuration
	IdxPushBMTConstant                    CostDuration
	IdxPushBMTCoeffKeySize                CostDuration
	IdxPushBMTCoeffContainerLogSize       CostDuration
	IdxPushArray                          CostDuration
	IdxCachedMapConstant                  CostDuration
	IdxCachedMapCoeffKeySize              CostDuration
	IdxCachedMapCoeffContainerLogSize     CostDuration
	IdxCachedBMTConstant                  CostDuration
	IdxCachedBMTCoeffKeySize              CostDuration
	IdxCachedBMTCoeffContainerLogSize     CostDuration
	IdxCachedArray                        CostDuration
	IdxPushCachedMapConstant              CostDuration
	IdxPushCachedMapCoeffKeySize          CostDuration
	IdxPushCachedMapCoeffContainerLogSize CostDuration
	IdxPushCachedBMTConstant              CostDuration
	IdxPushCachedBMTCoeffKeySize          CostDuration
	IdxPushCachedBMTCoeffContainerLogSize CostDuration
	IdxPushCachedArray                    CostDuration
	InsMapConstant                        CostDuration
	InsMapCoeffKeySize                    CostDuration
	InsMapCoeffContainerLogSize           CostDuration
	InsBMTConstant                        CostDuration
	InsBMTCoeffKeySize                    CostDuration
	InsBMTCoeffContainerLogSize           CostDuration
	InsArray                              CostDuration
	InsCachedMapConstant                  CostDuration
	InsCachedMapCoeffKeySize              CostDuration
	InsCachedMapCoeffContainerLogSize     CostDuration
	InsCachedBMTConstant                  CostDuration
	InsCachedBMTCoeffKeySize              CostDuration
	InsCachedBMTCoeffContainerLogSize     CostDuration
	InsCachedArray                        CostDuration
	Ckpt                                  CostDuration
	SignatureVerifyConstant               CostDuration
	SignatureVerifyCoeffSize              CostDuration
	PedersenValid                         CostDuration
	VerifierKeyLoad                       CostDuration
	ProofVerifyConstant                   CostDuration
	ProofVerifyCoeffSize                  CostDuration
	HashToCurve                           CostDuration
	ECAdd                                 CostDuration
	ECMul                                 CostDuration
	TransientHash                         CostDuration
	GetWritesConstant                     CostDuration
	GetWritesCoeffKeysAddedSize           CostDuration
	UpdateRCMapConstant                   CostDuration
	UpdateRCMapCoeffKeysAddedSize         CostDuration
	GcRCMapConstant                       CostDuration
	GcRCMapCoeffKeysRemovedSize           CostDuration
	ReadTimeBatched4K                     CostDuration
	ReadTimeSynchronous4K                 CostDuration
}

// InitialCostModel returns the ledger-8 impact-cost-model[v4] initial model.
func InitialCostModel() CostModel {
	return CostModel{
		ReadTimeBatched4K: batched4KReadTime, ReadTimeSynchronous4K: synchronous4KReadTime,
		PedersenValid: 178190334,
		Pop:           574527, Root: 777264,
		ConcatConstant: 1283125, ConcatCoeffTotalSize: 446,
		ConcatCachedConstant: 1293753, ConcatCachedCoeffTotalSize: 447,
		RemCachedMapConstant: 2530191, RemCachedMapCoeffContainerLogSize: 927358, RemCachedMapCoeffKeySize: 2176,
		RemCachedBMTConstant: 1771176, RemCachedBMTCoeffContainerLogSize: 51448725, RemCachedBMTCoeffKeySize: 0,
		TypeBMT: 749668, TypeNull: 647378, TypeArray: 583371, TypeMap: 627432, TypeCell: 757159,
		TransientHash:     52808019,
		GetWritesConstant: 19261586, GetWritesCoeffKeysAddedSize: 789174,
		JmpConstant: 54347, JmpCoeffArg: 3,
		Sub:            1057552,
		MemberConstant: 2186970, MemberCoeffKeySize: 1196, MemberCoeffContainerLogSize: 1451,
		PushArray: 737159, PushMap: 5763641, PushCell: 235744, PushBMT: 238126, PushNull: 624886,
		ProofVerifyConstant: 5825105409, ProofVerifyCoeffSize: 3309321,
		Lt: 1004706, Subi: 817066,
		HashToCurve:          236027131,
		InsCachedArray:       8277527,
		InsCachedMapConstant: 12219353, InsCachedMapCoeffKeySize: 2177, InsCachedMapCoeffContainerLogSize: 1112945,
		InsCachedBMTConstant: 2866434, InsCachedBMTCoeffKeySize: 0, InsCachedBMTCoeffContainerLogSize: 51322518,
		GcRCMapConstant: 0, GcRCMapCoeffKeysRemovedSize: 40271665,
		LogArrayConstant: 610437, LogArrayCoeffValueSize: 18027,
		LogBMTConstant: 303821, LogBMTCoeffValueSize: 1,
		LogCellConstant: 314563, LogCellCoeffValueSize: 0,
		LogNullConstant: 155124, LogNullCoeffValueSize: 0,
		LogMapConstant: 1819826, LogMapCoeffValueSize: 0,
		Ckpt: 69432, Eq: 1006414, Addi: 816807,
		PopeqCachedConstant: 383608, PopeqCachedCoeffValueSize: 14,
		InsArray:       8290200,
		InsBMTConstant: 2961202, InsBMTCoeffKeySize: 0, InsBMTCoeffContainerLogSize: 51303653,
		InsMapConstant: 12018964, InsMapCoeffKeySize: 1268, InsMapCoeffContainerLogSize: 1191323,
		NewNull: 374871, NewArray: 842371, NewBMT: 845753, NewMap: 978652, NewCell: 814951,
		And:            784624,
		IdxBMTConstant: 3370862, IdxBMTCoeffContainerLogSize: 4721, IdxBMTCoeffKeySize: 0,
		IdxMapConstant: 3950157, IdxMapCoeffKeySize: 2710, IdxMapCoeffContainerLogSize: 771,
		IdxArray:     3499242,
		ECAdd:        232259,
		SwapConstant: 1076337, SwapCoeffArg: 452216,
		RemBMTConstant: 1232736, RemBMTCoeffContainerLogSize: 51494566, RemBMTCoeffKeySize: 0,
		RemMapConstant: 2636844, RemMapCoeffKeySize: 2244, RemMapCoeffContainerLogSize: 927384,
		NoopConstant: 58049, NoopCoeffArg: 0,
		Or: 781084, Neg: 836890,
		IdxPushArray:       4206480,
		IdxPushBMTConstant: 3582794, IdxPushBMTCoeffContainerLogSize: 5227, IdxPushBMTCoeffKeySize: 0,
		IdxPushMapConstant: 4790418, IdxPushMapCoeffKeySize: 2942, IdxPushMapCoeffContainerLogSize: 0,
		SignatureVerifyConstant: 59433142, SignatureVerifyCoeffSize: 391,
		PopeqConstant: 385050, PopeqCoeffValueSize: 15,
		IdxCachedBMTConstant: 3042703, IdxCachedBMTCoeffKeySize: 0, IdxCachedBMTCoeffContainerLogSize: 6069,
		IdxCachedArray:       3403868,
		IdxCachedMapConstant: 3788871, IdxCachedMapCoeffKeySize: 2676, IdxCachedMapCoeffContainerLogSize: 1408,
		UpdateRCMapConstant: 1055224883, UpdateRCMapCoeffKeysAddedSize: 24633794,
		BranchConstant: 314875, BranchCoeffArg: 8,
		PushStorageArray: 742982, PushStorageBMT: 245902, PushStorageCell: 235886, PushStorageMap: 1005698, PushStorageNull: 146496,
		IdxPushCachedMapConstant: 4634201, IdxPushCachedMapCoeffKeySize: 2953, IdxPushCachedMapCoeffContainerLogSize: 1779,
		IdxPushCachedBMTConstant: 3275175, IdxPushCachedBMTCoeffKeySize: 0, IdxPushCachedBMTCoeffContainerLogSize: 6234,
		IdxPushCachedArray: 4172169,
		Add:                1061118,
		DupConstant:        1544062, DupCoeffArg: 455427,
		ECMul:           85079549,
		VerifierKeyLoad: 3407439241,
		SizeMap:         1600393, SizeArray: 1350226, SizeBMT: 725665,
	}
}

func (m CostModel) readCell(size uint64, synchronous bool) RunningCost {
	blocks := size / 4096
	if size%4096 != 0 {
		blocks++
	}
	blocks = max(uint64(1), blocks)
	if synchronous {
		time := m.ReadTimeSynchronous4K.add(m.ReadTimeBatched4K.mul(blocks - 1))
		return RunningCost{ReadTime: time, ComputeTime: time}
	}
	return RunningCost{ReadTime: m.ReadTimeBatched4K.mul(blocks)}
}

func (m CostModel) readMap(logSize uint64, synchronous bool) RunningCost {
	return m.readCell(32*16, synchronous).mul((logSize + 3) / 4)
}

func (m CostModel) readArray(synchronous bool) RunningCost {
	return m.readCell(32*16, synchronous)
}

func (m CostModel) readBMT(logSize uint64, synchronous bool) RunningCost {
	return m.readCell(32*3+2, synchronous).mul(logSize)
}

type gasMeter struct {
	cost  RunningCost
	limit *RunningCost
	model CostModel
}

func (m *gasMeter) chargeCompute(cost CostDuration) error {
	return m.charge(RunningCost{ComputeTime: cost})
}

func (m *gasMeter) charge(cost RunningCost) error {
	m.cost = m.cost.add(cost)
	if m.limit != nil &&
		(m.cost.ComputeTime > m.limit.ComputeTime || m.cost.ReadTime > m.limit.ReadTime) {
		return ErrOutOfGas
	}
	return nil
}

func typeCost(model CostModel, kind StateKind) CostDuration {
	switch kind {
	case StateNull:
		return model.TypeNull
	case StateCell:
		return model.TypeCell
	case StateMap:
		return model.TypeMap
	case StateArray:
		return model.TypeArray
	case StateBoundedMerkleTree:
		return model.TypeBMT
	default:
		return 0
	}
}

func sizeCost(model CostModel, kind StateKind) CostDuration {
	switch kind {
	case StateMap:
		return model.SizeMap
	case StateArray:
		return model.SizeArray
	case StateBoundedMerkleTree:
		return model.SizeBMT
	default:
		return 0
	}
}

func newCost(model CostModel, descriptor uint8) CostDuration {
	switch descriptor & 0b111 {
	case 0:
		return model.NewCell
	case 1:
		return model.NewNull
	case 2:
		return model.NewMap
	case 3:
		return model.NewArray
	case 4:
		return model.NewBMT
	default:
		return 0
	}
}

func pushCost(model CostModel, storage bool, kind StateKind) CostDuration {
	if storage {
		switch kind {
		case StateNull:
			return model.PushStorageNull
		case StateCell:
			return model.PushStorageCell
		case StateMap:
			return model.PushStorageMap
		case StateArray:
			return model.PushStorageArray
		case StateBoundedMerkleTree:
			return model.PushStorageBMT
		default:
			return 0
		}
	}
	switch kind {
	case StateNull:
		return model.PushNull
	case StateCell:
		return model.PushCell
	case StateMap:
		return model.PushMap
	case StateArray:
		return model.PushArray
	case StateBoundedMerkleTree:
		return model.PushBMT
	default:
		return 0
	}
}

func logCost(model CostModel, kind StateKind, size uint64) CostDuration {
	switch kind {
	case StateNull:
		return model.LogNullConstant.add(model.LogNullCoeffValueSize.mul(size))
	case StateCell:
		return model.LogCellConstant.add(model.LogCellCoeffValueSize.mul(size))
	case StateMap:
		return model.LogMapConstant.add(model.LogMapCoeffValueSize.mul(size))
	case StateArray:
		return model.LogArrayConstant.add(
			model.LogArrayCoeffValueSize.mul(size),
		)
	case StateBoundedMerkleTree:
		return model.LogBMTConstant.add(model.LogBMTCoeffValueSize.mul(size))
	default:
		return 0
	}
}

func alignedValueSize(value fab.AlignedValue) (uint64, error) {
	encoded, err := fab.EncodeAlignedValue(value)
	return uint64(len(encoded)), err
}

func storedAlignedValueSize(value fab.AlignedValue) (uint64, error) {
	encoded, err := fab.EncodeAlignedValue(value)
	if err != nil {
		return 0, err
	}
	graph, err := storage.BuildGraph(storage.NewObject(encoded))
	if err != nil {
		return 0, err
	}
	return serializedGraphSize(graph), nil
}

func stateSerializedSize(value StateValue) (uint64, error) {
	data, children, err := encodeState(value)
	if err != nil {
		return 0, err
	}
	graph, err := storage.BuildGraph(storage.NewObject(data, children...))
	if err != nil {
		return 0, err
	}
	return serializedGraphSize(graph), nil
}

func serializedGraphSize(graph storage.Graph) uint64 {
	result := compactUintSize(
		uint64(graph.Len()),
	) // #nosec G115 -- graph length is non-negative
	for index := 0; index < graph.Len(); index++ {
		node, _ := graph.Node(
			uint64(index),
		) // #nosec G115 -- index is non-negative
		result = saturatingAdd(
			result,
			compactUintSize(uint64(len(node.Children))),
		)
		for _, child := range node.Children {
			result = saturatingAdd(result, compactUintSize(child))
		}
		result = saturatingAdd(result, compactUintSize(uint64(len(node.Data))))
		result = saturatingAdd(result, uint64(len(node.Data)))
	}
	return result
}

func compactUintSize(value uint64) uint64 {
	switch {
	case value < 1<<6:
		return 1
	case value < 1<<14:
		return 2
	case value < 1<<30:
		return 4
	default:
		occupied := uint64(1)
		for remaining := value >> 8; remaining != 0; remaining >>= 8 {
			occupied++
		}
		return occupied + 1
	}
}

func idxCost(
	model CostModel,
	kind StateKind,
	cached bool,
	pushPath bool,
) (CostDuration, CostDuration, CostDuration) {
	switch {
	case kind == StateMap && cached && pushPath:
		return model.IdxPushCachedMapConstant,
			model.IdxPushCachedMapCoeffKeySize,
			model.IdxPushCachedMapCoeffContainerLogSize
	case kind == StateMap && cached:
		return model.IdxCachedMapConstant,
			model.IdxCachedMapCoeffKeySize,
			model.IdxCachedMapCoeffContainerLogSize
	case kind == StateBoundedMerkleTree && cached && pushPath:
		return model.IdxPushCachedBMTConstant,
			model.IdxPushCachedBMTCoeffKeySize,
			model.IdxPushCachedBMTCoeffContainerLogSize
	case kind == StateBoundedMerkleTree && cached:
		return model.IdxCachedBMTConstant,
			model.IdxCachedBMTCoeffKeySize,
			model.IdxCachedBMTCoeffContainerLogSize
	case kind == StateArray && cached && pushPath:
		return model.IdxPushCachedArray, 0, 0
	case kind == StateArray && cached:
		return model.IdxCachedArray, 0, 0
	case kind == StateMap && pushPath:
		return model.IdxPushMapConstant,
			model.IdxPushMapCoeffKeySize,
			model.IdxPushMapCoeffContainerLogSize
	case kind == StateMap:
		return model.IdxMapConstant,
			model.IdxMapCoeffKeySize,
			model.IdxMapCoeffContainerLogSize
	case kind == StateBoundedMerkleTree && pushPath:
		return model.IdxPushBMTConstant,
			model.IdxPushBMTCoeffKeySize,
			model.IdxPushBMTCoeffContainerLogSize
	case kind == StateBoundedMerkleTree:
		return model.IdxBMTConstant,
			model.IdxBMTCoeffKeySize,
			model.IdxBMTCoeffContainerLogSize
	case kind == StateArray && pushPath:
		return model.IdxPushArray, 0, 0
	case kind == StateArray:
		return model.IdxArray, 0, 0
	default:
		return 0, 0, 0
	}
}

func insCost(
	model CostModel,
	kind StateKind,
	cached bool,
) (CostDuration, CostDuration, CostDuration) {
	switch {
	case kind == StateMap && cached:
		return model.InsCachedMapConstant,
			model.InsCachedMapCoeffKeySize,
			model.InsCachedMapCoeffContainerLogSize
	case kind == StateBoundedMerkleTree && cached:
		return model.InsCachedBMTConstant,
			model.InsCachedBMTCoeffKeySize,
			model.InsCachedBMTCoeffContainerLogSize
	case kind == StateArray && cached:
		return model.InsCachedArray, 0, 0
	case kind == StateMap:
		return model.InsMapConstant,
			model.InsMapCoeffKeySize,
			model.InsMapCoeffContainerLogSize
	case kind == StateBoundedMerkleTree:
		return model.InsBMTConstant,
			model.InsBMTCoeffKeySize,
			model.InsBMTCoeffContainerLogSize
	case kind == StateArray:
		return model.InsArray, 0, 0
	default:
		return 0, 0, 0
	}
}

func containerReadCost(model CostModel, value StateValue) RunningCost {
	switch value.kind {
	case StateMap:
		return model.readMap(value.logSize(), true)
	case StateArray:
		return model.readArray(true)
	case StateBoundedMerkleTree:
		return model.readBMT(value.logSize(), true)
	default:
		return RunningCost{}
	}
}

func saturatingAdd(a, b uint64) uint64 {
	if math.MaxUint64-a < b {
		return math.MaxUint64
	}
	return a + b
}

func saturatingMul(a, b uint64) uint64 {
	if a != 0 && b > math.MaxUint64/a {
		return math.MaxUint64
	}
	return a * b
}
