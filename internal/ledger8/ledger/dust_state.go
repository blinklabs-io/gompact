// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"encoding/binary"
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

type dustRootHistory struct {
	byTime map[Timestamp]ledgercrypto.MerkleTreeDigest
	counts map[ledgercrypto.MerkleTreeDigest]uint64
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
	commitmentHistory   dustRootHistory
	generationHistory   dustRootHistory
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
		commitmentHistory: dustRootHistory{
			byTime: make(map[Timestamp]ledgercrypto.MerkleTreeDigest),
			counts: make(map[ledgercrypto.MerkleTreeDigest]uint64),
		},
		generationHistory: dustRootHistory{
			byTime: make(map[Timestamp]ledgercrypto.MerkleTreeDigest),
			counts: make(map[ledgercrypto.MerkleTreeDigest]uint64),
		},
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

// CommitmentRootAt returns the DUST commitment root recorded at timestamp, or
// the most recent root before timestamp.
func (state *DustState) CommitmentRootAt(
	timestamp Timestamp,
) (ledgercrypto.MerkleTreeDigest, bool) {
	if state == nil {
		return ledgercrypto.MerkleTreeDigest{}, false
	}
	return state.commitmentHistory.get(timestamp)
}

// GenerationRootAt returns the DUST generation root recorded at timestamp, or
// the most recent root before timestamp.
func (state *DustState) GenerationRootAt(
	timestamp Timestamp,
) (ledgercrypto.MerkleTreeDigest, bool) {
	if state == nil {
		return ledgercrypto.MerkleTreeDigest{}, false
	}
	return state.generationHistory.get(timestamp)
}

// PostBlockUpdate records the current DUST roots at blockTime and removes
// roots recorded before the active global-TTL window.
func (state DustState) PostBlockUpdate(
	blockTime Timestamp,
	globalTTL Duration,
) (DustState, error) {
	if err := validateDustState(&state); err != nil {
		return DustState{}, err
	}
	next := cloneDustState(state)
	cutoff := subtractDurationFromTimestamp(blockTime, globalTTL)
	next.commitmentHistory.insertAndPrune(
		blockTime,
		next.commitmentTree.Root(),
		cutoff,
	)
	next.generationHistory.insertAndPrune(
		blockTime,
		next.generationTree.Root(),
		cutoff,
	)
	return next, nil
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
		state.generationInfo == nil ||
		!state.commitmentHistory.valid() ||
		!state.generationHistory.valid() {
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
	state.commitmentHistory = state.commitmentHistory.clone()
	state.generationHistory = state.generationHistory.clone()
	return state
}

func (history *dustRootHistory) get(
	timestamp Timestamp,
) (ledgercrypto.MerkleTreeDigest, bool) {
	if history == nil {
		return ledgercrypto.MerkleTreeDigest{}, false
	}
	var (
		result     ledgercrypto.MerkleTreeDigest
		resultTime Timestamp
		found      bool
	)
	for recordedAt, root := range history.byTime {
		if recordedAt <= timestamp && (!found || recordedAt > resultTime) {
			result = root
			resultTime = recordedAt
			found = true
		}
	}
	return result, found
}

func (history *dustRootHistory) insertAndPrune(
	timestamp Timestamp,
	root ledgercrypto.MerkleTreeDigest,
	cutoff Timestamp,
) {
	if previous, ok := history.byTime[timestamp]; ok {
		history.remove(previous)
	}
	history.byTime[timestamp] = root
	history.counts[root]++
	for recordedAt, recordedRoot := range history.byTime {
		if recordedAt < cutoff {
			delete(history.byTime, recordedAt)
			history.remove(recordedRoot)
		}
	}
}

func (history *dustRootHistory) remove(
	root ledgercrypto.MerkleTreeDigest,
) {
	count := history.counts[root]
	if count <= 1 {
		delete(history.counts, root)
		return
	}
	history.counts[root] = count - 1
}

func (history *dustRootHistory) valid() bool {
	if history == nil || history.byTime == nil || history.counts == nil {
		return false
	}
	counts := make(map[ledgercrypto.MerkleTreeDigest]uint64)
	for _, root := range history.byTime {
		counts[root]++
	}
	if len(counts) != len(history.counts) {
		return false
	}
	for root, count := range counts {
		if history.counts[root] != count {
			return false
		}
	}
	return true
}

func (history dustRootHistory) clone() dustRootHistory {
	result := dustRootHistory{
		byTime: make(
			map[Timestamp]ledgercrypto.MerkleTreeDigest,
			len(history.byTime),
		),
		counts: make(
			map[ledgercrypto.MerkleTreeDigest]uint64,
			len(history.counts),
		),
	}
	for timestamp, root := range history.byTime {
		result.byTime[timestamp] = root
	}
	for root, count := range history.counts {
		result.counts[root] = count
	}
	return result
}

func subtractDurationFromTimestamp(
	timestamp Timestamp,
	duration Duration,
) Timestamp {
	low := binary.LittleEndian.Uint64(duration[:8])
	high := binary.LittleEndian.Uint64(duration[8:])
	if duration[15]&0x80 == 0 {
		if low > uint64(timestamp) {
			return 0
		}
		return timestamp - Timestamp(low)
	}
	seconds := ^low + 1
	if high != ^uint64(0) || low == 0 {
		seconds = ^uint64(0)
	}
	return saturatingTimestampAdd(timestamp, seconds)
}
