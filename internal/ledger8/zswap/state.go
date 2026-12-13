// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package zswap

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
	ledgercrypto "github.com/blinklabs-io/gompact/internal/ledger8/crypto"
)

const TreeHeight = 32

var (
	ErrInvalidState             = errors.New("invalid ledger-8 Zswap state")
	ErrUnknownMerkleRoot        = errors.New("unknown ledger-8 Zswap Merkle root")
	ErrNullifierAlreadyPresent  = errors.New("ledger-8 Zswap nullifier already present")
	ErrCommitmentAlreadyPresent = errors.New("ledger-8 Zswap commitment already present")
)

// State tracks the global Ledger-8 shielded commitment tree and spend set.
// ApplyOffer mutates it, so a State is not safe for concurrent use.
type State struct {
	initialized     bool
	tree            ledgercrypto.MerkleTree
	firstFree       uint64
	commitments     map[coin.Commitment]uint64
	nullifiers      map[coin.Nullifier]struct{}
	rootsByTime     map[uint64]ledgercrypto.MerkleTreeDigest
	historicalRoots map[ledgercrypto.MerkleTreeDigest]uint64
}

// NewState returns an empty global Zswap state.
func NewState() State {
	tree, err := ledgercrypto.NewMerkleTree(TreeHeight)
	if err != nil {
		panic("static Zswap tree height must be valid")
	}
	return State{
		initialized:     true,
		tree:            tree,
		commitments:     make(map[coin.Commitment]uint64),
		nullifiers:      make(map[coin.Nullifier]struct{}),
		rootsByTime:     make(map[uint64]ledgercrypto.MerkleTreeDigest),
		historicalRoots: make(map[ledgercrypto.MerkleTreeDigest]uint64),
	}
}

// TreeRoot returns the current commitment-tree root.
func (state *State) TreeRoot() ledgercrypto.MerkleTreeDigest {
	if state == nil {
		return ledgercrypto.MerkleTreeDigest{}
	}
	return state.tree.Root()
}

// FirstFree returns the next commitment-tree index.
func (state *State) FirstFree() uint64 {
	if state == nil {
		return 0
	}
	return state.firstFree
}

// HasNullifier reports whether nullifier has already been spent.
func (state *State) HasNullifier(nullifier coin.Nullifier) bool {
	if state == nil {
		return false
	}
	_, ok := state.nullifiers[nullifier]
	return ok
}

// CommitmentIndex returns the tree index assigned to commitment.
func (state *State) CommitmentIndex(
	commitment coin.Commitment,
) (uint64, bool) {
	if state == nil {
		return 0, false
	}
	index, ok := state.commitments[commitment]
	return index, ok
}

// KnowsRoot reports whether root is inside the retained historical window.
func (state *State) KnowsRoot(root ledgercrypto.MerkleTreeDigest) bool {
	if state == nil {
		return false
	}
	return state.historicalRoots[root] != 0
}

// AppliedOffer contains the consensus values produced while applying an offer.
type AppliedOffer struct {
	CommitmentIndices map[coin.Commitment]uint64
	Binding           ledgercrypto.Pedersen
}

// ApplyOffer atomically validates and applies an offer.
func (state *State) ApplyOffer(
	verified VerifiedOffer,
) (AppliedOffer, error) {
	if err := state.validate(); err != nil {
		return AppliedOffer{}, err
	}
	offer := verified.offer
	binding, err := offer.Validate(verified.segment)
	if err != nil {
		return AppliedOffer{}, err
	}
	if !binding.Point().Equal(verified.binding.Point()) {
		return AppliedOffer{}, fmt.Errorf(
			"%w: verified offer binding mismatch",
			ErrInvalidState,
		)
	}
	pendingNullifiers := make(
		map[coin.Nullifier]struct{},
		len(offer.Inputs)+len(offer.Transients),
	)
	for _, input := range offer.Inputs {
		if !state.KnowsRoot(input.MerkleTreeRoot) {
			return AppliedOffer{}, ErrUnknownMerkleRoot
		}
		if err := state.checkNullifier(
			input.Nullifier,
			pendingNullifiers,
		); err != nil {
			return AppliedOffer{}, err
		}
		pendingNullifiers[input.Nullifier] = struct{}{}
	}

	pendingCommitments := make(
		map[coin.Commitment]struct{},
		len(offer.Outputs)+len(offer.Transients),
	)
	for _, output := range offer.Outputs {
		if err := state.checkCommitment(
			output.CoinCommitment,
			pendingCommitments,
		); err != nil {
			return AppliedOffer{}, err
		}
		pendingCommitments[output.CoinCommitment] = struct{}{}
	}
	for _, transient := range offer.Transients {
		if err := state.checkNullifier(
			transient.Nullifier,
			pendingNullifiers,
		); err != nil {
			return AppliedOffer{}, err
		}
		pendingNullifiers[transient.Nullifier] = struct{}{}
		if err := state.checkCommitment(
			transient.CoinCommitment,
			pendingCommitments,
		); err != nil {
			return AppliedOffer{}, err
		}
		pendingCommitments[transient.CoinCommitment] = struct{}{}
	}

	newCount := uint64( // #nosec G115 -- slice lengths fit uint64
		len(offer.Outputs) + len(offer.Transients),
	)
	const capacity = uint64(1) << TreeHeight
	if state.firstFree > capacity || newCount > capacity-state.firstFree {
		return AppliedOffer{}, fmt.Errorf(
			"%w: commitment tree is full",
			ErrInvalidState,
		)
	}

	newTree := state.tree
	nextIndex := state.firstFree
	indices := make(
		map[coin.Commitment]uint64,
		len(offer.Outputs)+len(offer.Transients),
	)
	for _, output := range offer.Outputs {
		var err error
		newTree, err = newTree.UpdateHash(
			nextIndex,
			[coin.IdentifierSize]byte(output.CoinCommitment),
		)
		if err != nil {
			return AppliedOffer{}, fmt.Errorf("%w: %w", ErrInvalidState, err)
		}
		indices[output.CoinCommitment] = nextIndex
		nextIndex++
	}
	for _, transient := range offer.Transients {
		var err error
		newTree, err = newTree.UpdateHash(
			nextIndex,
			[coin.IdentifierSize]byte(transient.CoinCommitment),
		)
		if err != nil {
			return AppliedOffer{}, fmt.Errorf("%w: %w", ErrInvalidState, err)
		}
		indices[transient.CoinCommitment] = nextIndex
		nextIndex++
	}

	for nullifier := range pendingNullifiers {
		state.nullifiers[nullifier] = struct{}{}
	}
	for commitment, index := range indices {
		state.commitments[commitment] = index
	}
	state.tree = newTree
	state.firstFree = nextIndex
	return AppliedOffer{
		CommitmentIndices: indices,
		Binding:           verified.binding,
	}, nil
}

// PostBlockUpdate returns a state with the current root recorded at timestamp
// and roots older than retentionDuration removed. A root exactly at the
// retention boundary remains valid.
func (state State) PostBlockUpdate(
	timestamp uint64,
	retentionDuration [16]byte,
) (State, error) {
	if err := state.validate(); err != nil {
		return State{}, err
	}
	next := cloneState(state)
	if previous, ok := next.rootsByTime[timestamp]; ok {
		next.removeHistoricalRoot(previous)
	}
	root := next.tree.Root()
	next.rootsByTime[timestamp] = root
	next.historicalRoots[root]++
	cutoff := subtractRetentionDuration(timestamp, retentionDuration)
	for recordedAt, recordedRoot := range next.rootsByTime {
		if recordedAt < cutoff {
			delete(next.rootsByTime, recordedAt)
			next.removeHistoricalRoot(recordedRoot)
		}
	}
	return next, nil
}

func cloneState(state State) State {
	result := state
	result.commitments = make(map[coin.Commitment]uint64, len(state.commitments))
	for commitment, index := range state.commitments {
		result.commitments[commitment] = index
	}
	result.nullifiers = make(map[coin.Nullifier]struct{}, len(state.nullifiers))
	for nullifier := range state.nullifiers {
		result.nullifiers[nullifier] = struct{}{}
	}
	result.rootsByTime = make(
		map[uint64]ledgercrypto.MerkleTreeDigest,
		len(state.rootsByTime),
	)
	for timestamp, root := range state.rootsByTime {
		result.rootsByTime[timestamp] = root
	}
	result.historicalRoots = make(
		map[ledgercrypto.MerkleTreeDigest]uint64,
		len(state.historicalRoots),
	)
	for root, count := range state.historicalRoots {
		result.historicalRoots[root] = count
	}
	return result
}

func subtractRetentionDuration(
	timestamp uint64,
	duration [16]byte,
) uint64 {
	low := binary.LittleEndian.Uint64(duration[:8])
	high := binary.LittleEndian.Uint64(duration[8:])
	if duration[15]&0x80 == 0 {
		if low > timestamp {
			return 0
		}
		return timestamp - low
	}
	seconds := ^low + 1
	if high != ^uint64(0) || low == 0 {
		seconds = ^uint64(0)
	}
	return saturatingTimestampAdd(timestamp, seconds)
}

func saturatingTimestampAdd(timestamp, seconds uint64) uint64 {
	const maxUint64 = ^uint64(0)
	if seconds > maxUint64-timestamp {
		return maxUint64
	}
	return timestamp + seconds
}

func (state *State) validate() error {
	if state == nil || !state.initialized || state.commitments == nil ||
		state.nullifiers == nil || state.rootsByTime == nil ||
		state.historicalRoots == nil {
		return ErrInvalidState
	}
	return nil
}

func (state *State) checkNullifier(
	nullifier coin.Nullifier,
	pending map[coin.Nullifier]struct{},
) error {
	if _, ok := state.nullifiers[nullifier]; ok {
		return ErrNullifierAlreadyPresent
	}
	if _, ok := pending[nullifier]; ok {
		return ErrNullifierAlreadyPresent
	}
	return nil
}

func (state *State) checkCommitment(
	commitment coin.Commitment,
	pending map[coin.Commitment]struct{},
) error {
	if _, ok := state.commitments[commitment]; ok {
		return ErrCommitmentAlreadyPresent
	}
	if _, ok := pending[commitment]; ok {
		return ErrCommitmentAlreadyPresent
	}
	return nil
}

func (state *State) removeHistoricalRoot(
	root ledgercrypto.MerkleTreeDigest,
) {
	count := state.historicalRoots[root]
	if count <= 1 {
		delete(state.historicalRoots, root)
		return
	}
	state.historicalRoots[root] = count - 1
}
