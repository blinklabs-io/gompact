// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"errors"
	"fmt"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
	ledgercrypto "github.com/blinklabs-io/gompact/internal/ledger8/crypto"
	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

const dustTreeHeight uint8 = 32

var (
	ErrInvalidDustState = errors.New(
		"invalid ledger-8 DUST state",
	)
	ErrDustGenerationInfoAlreadyPresent = errors.New(
		"ledger-8 DUST generation information is already present",
	)
)

// DustGenerationInfo records the NIGHT value backing one DUST generator.
type DustGenerationInfo struct {
	Value           coin.Amount
	Owner           DustPublicKey
	Nonce           DustInitialNonce
	DestructionTime Timestamp
}

type dustGenerationUniquenessInfo struct {
	Value coin.Amount
	Owner DustPublicKey
	Nonce DustInitialNonce
}

// DustState tracks the DUST commitment and NIGHT generation trees changed by
// DUST update system transactions.
type DustState struct {
	initialized         bool
	commitmentTree      ledgercrypto.MerkleTree
	commitmentFirstFree uint64
	generationTree      ledgercrypto.MerkleTree
	generationFirstFree uint64
	generationSet       map[dustGenerationUniquenessInfo]struct{}
	nightIndices        map[DustInitialNonce]uint64
	generationInfo      map[uint64]DustGenerationInfo
}

// NewDustState returns empty initialized ledger-8 DUST state.
func NewDustState() DustState {
	commitmentTree, err := ledgercrypto.NewMerkleTree(dustTreeHeight)
	if err != nil {
		panic("static DUST commitment-tree height must be valid")
	}
	generationTree, err := ledgercrypto.NewMerkleTree(dustTreeHeight)
	if err != nil {
		panic("static DUST generation-tree height must be valid")
	}
	return DustState{
		initialized:    true,
		commitmentTree: commitmentTree,
		generationTree: generationTree,
		generationSet:  make(map[dustGenerationUniquenessInfo]struct{}),
		nightIndices:   make(map[DustInitialNonce]uint64),
		generationInfo: make(map[uint64]DustGenerationInfo),
	}
}

// CommitmentRoot returns the current DUST commitment-tree root.
func (state *DustState) CommitmentRoot() ledgercrypto.MerkleTreeDigest {
	if state == nil {
		return ledgercrypto.MerkleTreeDigest{}
	}
	return state.commitmentTree.Root()
}

// GenerationRoot returns the current DUST generation-tree root.
func (state *DustState) GenerationRoot() ledgercrypto.MerkleTreeDigest {
	if state == nil {
		return ledgercrypto.MerkleTreeDigest{}
	}
	return state.generationTree.Root()
}

// CommitmentFirstFree returns the next DUST commitment-tree index.
func (state *DustState) CommitmentFirstFree() uint64 {
	if state == nil {
		return 0
	}
	return state.commitmentFirstFree
}

// GenerationFirstFree returns the next DUST generation-tree index.
func (state *DustState) GenerationFirstFree() uint64 {
	if state == nil {
		return 0
	}
	return state.generationFirstFree
}

// GenerationInfo returns the generation information for initialNonce.
func (state *DustState) GenerationInfo(
	initialNonce DustInitialNonce,
) (DustGenerationInfo, bool) {
	if state == nil {
		return DustGenerationInfo{}, false
	}
	index, ok := state.nightIndices[initialNonce]
	if !ok {
		return DustGenerationInfo{}, false
	}
	info, ok := state.generationInfo[index]
	return info, ok
}

// ApplyDustUpdateSystemTransaction returns the atomic state transition for a
// deployed ledger-8 DUST update system transaction.
func ApplyDustUpdateSystemTransaction(
	state DustState,
	transaction CNightGeneratesDustUpdateSystemTransaction,
) (DustState, error) {
	if err := validateDustState(&state); err != nil {
		return DustState{}, err
	}
	next := cloneDustState(state)
	for _, event := range transaction.Events {
		var err error
		switch event.Action {
		case CreateDustUpdate:
			next, err = applyDustCreate(next, event)
		case DestroyDustUpdate:
			next, err = applyDustDestroy(next, event)
		default:
			err = fmt.Errorf("%w: %d", ErrInvalidDustUpdateAction, event.Action)
		}
		if err != nil {
			return DustState{}, err
		}
	}
	return next, nil
}

func applyDustCreate(
	state DustState,
	event DustUpdateEvent,
) (DustState, error) {
	if state.commitmentFirstFree >= uint64(1)<<dustTreeHeight ||
		state.generationFirstFree >= uint64(1)<<dustTreeHeight {
		return DustState{}, fmt.Errorf("%w: tree is full", ErrInvalidDustState)
	}
	owner, err := dustPublicKeyField(event.Owner)
	if err != nil {
		return DustState{}, err
	}
	uniqueness := dustGenerationUniquenessInfo{
		Value: event.Value,
		Owner: event.Owner,
		Nonce: event.Nonce,
	}
	if _, exists := state.generationSet[uniqueness]; exists {
		return DustState{}, ErrDustGenerationInfoAlreadyPresent
	}
	firstNonce, err := dustFirstNonce(event.Nonce, owner)
	if err != nil {
		return DustState{}, err
	}
	commitment := dustPreProjectionCommitment(
		coin.Amount{},
		owner,
		firstNonce,
		event.Time,
	)
	commitmentTree, err := state.commitmentTree.UpdateHash(
		state.commitmentFirstFree,
		ledgercrypto.UpgradeTransientHash(commitment),
	)
	if err != nil {
		return DustState{}, fmt.Errorf("%w: %w", ErrInvalidDustState, err)
	}
	info := DustGenerationInfo{
		Value:           event.Value,
		Owner:           event.Owner,
		Nonce:           event.Nonce,
		DestructionTime: Timestamp(^uint64(0)),
	}
	generationHash, err := dustGenerationInfoHash(info)
	if err != nil {
		return DustState{}, err
	}
	generationTree, err := state.generationTree.UpdateHash(
		state.generationFirstFree,
		generationHash,
	)
	if err != nil {
		return DustState{}, fmt.Errorf("%w: %w", ErrInvalidDustState, err)
	}
	state.commitmentTree = commitmentTree
	state.commitmentFirstFree++
	state.generationTree = generationTree
	state.generationSet[uniqueness] = struct{}{}
	state.nightIndices[event.Nonce] = state.generationFirstFree
	state.generationInfo[state.generationFirstFree] = info
	state.generationFirstFree++
	return state, nil
}

func applyDustDestroy(
	state DustState,
	event DustUpdateEvent,
) (DustState, error) {
	index, ok := state.nightIndices[event.Nonce]
	if !ok {
		return state, nil
	}
	info, ok := state.generationInfo[index]
	if !ok {
		return state, nil
	}
	info.DestructionTime = event.Time
	hash, err := dustGenerationInfoHash(info)
	if err != nil {
		return DustState{}, err
	}
	tree, err := state.generationTree.UpdateHash(index, hash)
	if err != nil {
		return DustState{}, fmt.Errorf("%w: %w", ErrInvalidDustState, err)
	}
	state.generationTree = tree
	state.generationInfo[index] = info
	return state, nil
}

func dustFirstNonce(
	initialNonce DustInitialNonce,
	owner blsfr.Element,
) (blsfr.Element, error) {
	nonceFields, err := persistentHashFields(initialNonce)
	if err != nil {
		return blsfr.Element{}, err
	}
	return ledgercrypto.PoseidonHash(
		nonceFields[0],
		nonceFields[1],
		blsfr.Element{},
		owner,
	), nil
}

func dustPreProjectionCommitment(
	initialValue coin.Amount,
	owner blsfr.Element,
	nonce blsfr.Element,
	creationTime Timestamp,
) blsfr.Element {
	domain, err := ledgercrypto.FieldFromLittleEndian([]byte("mdn:dust:cm"))
	if err != nil {
		panic("static DUST commitment domain must fit the field")
	}
	value, err := ledgercrypto.FieldFromLittleEndian(
		initialValue.AppendBinary(nil),
	)
	if err != nil {
		panic("u128 DUST value must fit the field")
	}
	return ledgercrypto.PoseidonHash(
		domain,
		value,
		owner,
		nonce,
		blsfr.NewElement(uint64(creationTime)),
	)
}

func dustGenerationInfoHash(info DustGenerationInfo) ([32]byte, error) {
	value, err := ledgercrypto.FieldFromLittleEndian(
		info.Value.AppendBinary(nil),
	)
	if err != nil {
		return [32]byte{}, err
	}
	owner, err := dustPublicKeyField(info.Owner)
	if err != nil {
		return [32]byte{}, err
	}
	nonce, err := persistentHashFields(info.Nonce)
	if err != nil {
		return [32]byte{}, err
	}
	hash := ledgercrypto.PoseidonHash(
		value,
		owner,
		nonce[0],
		nonce[1],
		blsfr.NewElement(uint64(info.DestructionTime)),
	)
	return ledgercrypto.UpgradeTransientHash(hash), nil
}

func dustPublicKeyField(key DustPublicKey) (blsfr.Element, error) {
	field, err := ledgercrypto.FieldFromLittleEndian(key[:])
	if err != nil {
		return blsfr.Element{}, fmt.Errorf(
			"%w: %w",
			ErrInvalidDustPublicKey,
			err,
		)
	}
	return field, nil
}

func persistentHashFields[T ~[32]byte](value T) ([2]blsfr.Element, error) {
	high, err := ledgercrypto.FieldFromLittleEndian(value[31:])
	if err != nil {
		return [2]blsfr.Element{}, err
	}
	low, err := ledgercrypto.FieldFromLittleEndian(value[:31])
	if err != nil {
		return [2]blsfr.Element{}, err
	}
	return [2]blsfr.Element{high, low}, nil
}

func validateDustState(state *DustState) error {
	if state == nil || !state.initialized ||
		state.commitmentTree.Height() != dustTreeHeight ||
		state.generationTree.Height() != dustTreeHeight ||
		state.generationSet == nil || state.nightIndices == nil ||
		state.generationInfo == nil {
		return ErrInvalidDustState
	}
	return nil
}

func cloneDustState(state DustState) DustState {
	generationSet := state.generationSet
	state.generationSet = make(
		map[dustGenerationUniquenessInfo]struct{},
		len(generationSet),
	)
	for info := range generationSet {
		state.generationSet[info] = struct{}{}
	}
	nightIndices := state.nightIndices
	state.nightIndices = make(
		map[DustInitialNonce]uint64,
		len(nightIndices),
	)
	for nonce, index := range nightIndices {
		state.nightIndices[nonce] = index
	}
	generationInfo := state.generationInfo
	state.generationInfo = make(
		map[uint64]DustGenerationInfo,
		len(generationInfo),
	)
	for index, info := range generationInfo {
		state.generationInfo[index] = info
	}
	return state
}
