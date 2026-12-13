// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package zswap

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
	ledgercrypto "github.com/blinklabs-io/gompact/internal/ledger8/crypto"
	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

func TestStateAppliesOfferRustRoot(t *testing.T) {
	state := NewState()
	blankRoot := state.TreeRoot()
	var err error
	state, err = state.PostBlockUpdate(100, testDuration(3600))
	if err != nil {
		t.Fatalf("PostBlockUpdate(): %v", err)
	}
	nullifier0 := testNullifier(64)
	nullifier1 := testNullifier(96)
	commitment0 := testCommitment(0)
	commitment1 := testCommitment(32)
	applied, err := state.ApplyOffer(testVerifiedOffer(t, Offer{
		Inputs: []Input{{
			Nullifier:      nullifier0,
			MerkleTreeRoot: blankRoot,
		}},
		Outputs: []Output{{CoinCommitment: commitment0}},
		Transients: []Transient{{
			Nullifier:      nullifier1,
			CoinCommitment: commitment1,
		}},
	}, 0))
	if err != nil {
		t.Fatalf("ApplyOffer(): %v", err)
	}
	if applied.CommitmentIndices[commitment0] != 0 ||
		applied.CommitmentIndices[commitment1] != 1 ||
		state.FirstFree() != 2 {
		t.Fatalf(
			"indices = %v, first free = %d",
			applied.CommitmentIndices,
			state.FirstFree(),
		)
	}
	if !state.HasNullifier(nullifier0) || !state.HasNullifier(nullifier1) {
		t.Fatalf("applied nullifiers are missing")
	}
	if index, ok := state.CommitmentIndex(commitment0); !ok || index != 0 {
		t.Fatalf("commitment 0 index = %d, %t", index, ok)
	}
	if index, ok := state.CommitmentIndex(commitment1); !ok || index != 1 {
		t.Fatalf("commitment 1 index = %d, %t", index, ok)
	}
	if got := fieldHex(state.TreeRoot().Field()); got !=
		"3e05b6ae123dcdd2a245381b3aaa0e85d2974307f5c4f2e2e1c2670c30963567" {
		t.Fatalf("tree root = %s", got)
	}
	if state.KnowsRoot(state.TreeRoot()) {
		t.Fatalf("unfinalized root was added to history")
	}
	if !state.KnowsRoot(blankRoot) {
		t.Fatalf("historical blank root was removed early")
	}
}

func TestStateRejectsOfferAtomically(t *testing.T) {
	state := NewState()
	var err error
	state, err = state.PostBlockUpdate(0, testDuration(3600))
	if err != nil {
		t.Fatalf("PostBlockUpdate(): %v", err)
	}
	root := state.TreeRoot()
	nullifier := testNullifier(1)
	commitment := testCommitment(2)
	testCases := []struct {
		name  string
		offer Offer
		want  error
	}{
		{
			name: "unknown root",
			offer: Offer{Inputs: []Input{{
				Nullifier:      nullifier,
				MerkleTreeRoot: ledgercrypto.MerkleTreeDigestFromField(blsField(1)),
			}}},
			want: ErrUnknownMerkleRoot,
		},
		{
			name: "duplicate nullifier",
			offer: Offer{Inputs: []Input{
				{Nullifier: nullifier, MerkleTreeRoot: root},
				{Nullifier: nullifier, MerkleTreeRoot: root},
			}},
			want: ErrNullifierAlreadyPresent,
		},
		{
			name: "duplicate commitment",
			offer: Offer{
				Outputs: []Output{{CoinCommitment: commitment}},
				Transients: []Transient{{
					Nullifier:      nullifier,
					CoinCommitment: commitment,
				}},
			},
			want: ErrCommitmentAlreadyPresent,
		},
	}
	for _, test := range testCases {
		t.Run(test.name, func(t *testing.T) {
			beforeRoot := state.TreeRoot()
			beforeIndex := state.FirstFree()
			if _, err := state.ApplyOffer(
				testVerifiedOffer(t, test.offer, 0),
			); !errors.Is(err, test.want) {
				t.Fatalf("ApplyOffer() error = %v, want %v", err, test.want)
			}
			if !state.TreeRoot().Equal(beforeRoot) || state.FirstFree() != beforeIndex ||
				state.HasNullifier(nullifier) {
				t.Fatalf("failed offer mutated state")
			}
			if _, ok := state.CommitmentIndex(commitment); ok {
				t.Fatalf("failed offer inserted commitment")
			}
		})
	}

	if _, err := state.ApplyOffer(testVerifiedOffer(t, Offer{
		Inputs:  []Input{{Nullifier: nullifier, MerkleTreeRoot: root}},
		Outputs: []Output{{CoinCommitment: commitment}},
	}, 0)); err != nil {
		t.Fatalf("valid ApplyOffer(): %v", err)
	}
	if _, err := state.ApplyOffer(testVerifiedOffer(t, Offer{
		Inputs: []Input{{Nullifier: nullifier, MerkleTreeRoot: root}},
	}, 0)); !errors.Is(err, ErrNullifierAlreadyPresent) {
		t.Fatalf("repeated nullifier error = %v", err)
	}
	if _, err := state.ApplyOffer(testVerifiedOffer(t, Offer{
		Outputs: []Output{{CoinCommitment: commitment}},
	}, 0)); !errors.Is(err, ErrCommitmentAlreadyPresent) {
		t.Fatalf("repeated commitment error = %v", err)
	}
}

func TestStateHistoricalRootWindow(t *testing.T) {
	state := NewState()
	blankRoot := state.TreeRoot()
	var err error
	state, err = state.PostBlockUpdate(0, testDuration(10))
	if err != nil {
		t.Fatalf("PostBlockUpdate(0): %v", err)
	}
	if _, err := state.ApplyOffer(testVerifiedOffer(t, Offer{
		Outputs: []Output{{CoinCommitment: testCommitment(1)}},
	}, 0)); err != nil {
		t.Fatalf("ApplyOffer(): %v", err)
	}
	currentRoot := state.TreeRoot()
	state, err = state.PostBlockUpdate(10, testDuration(10))
	if err != nil {
		t.Fatalf("PostBlockUpdate(retention): %v", err)
	}
	if !state.KnowsRoot(blankRoot) || !state.KnowsRoot(currentRoot) {
		t.Fatalf("root exactly at the retention boundary was pruned")
	}
	state, err = state.PostBlockUpdate(11, testDuration(10))
	if err != nil {
		t.Fatalf("PostBlockUpdate(retention+1): %v", err)
	}
	if state.KnowsRoot(blankRoot) || !state.KnowsRoot(currentRoot) {
		t.Fatalf("historical root window was not pruned correctly")
	}

	replacement := NewState()
	replacedRoot := replacement.TreeRoot()
	replacement, err = replacement.PostBlockUpdate(10, testDuration(10))
	if err != nil {
		t.Fatalf("replacement PostBlockUpdate(): %v", err)
	}
	if _, err := replacement.ApplyOffer(testVerifiedOffer(t, Offer{
		Outputs: []Output{{CoinCommitment: testCommitment(2)}},
	}, 0)); err != nil {
		t.Fatalf("replacement ApplyOffer(): %v", err)
	}
	replacement, err = replacement.PostBlockUpdate(10, testDuration(10))
	if err != nil {
		t.Fatalf("replacement second PostBlockUpdate(): %v", err)
	}
	if replacement.KnowsRoot(replacedRoot) ||
		!replacement.KnowsRoot(replacement.TreeRoot()) {
		t.Fatalf("same-timestamp root was not replaced")
	}
}

func TestStatePostBlockUpdateIsImmutable(t *testing.T) {
	state := NewState()
	root := state.TreeRoot()
	updated, err := state.PostBlockUpdate(10, testDuration(10))
	if err != nil {
		t.Fatalf("PostBlockUpdate(): %v", err)
	}
	if state.KnowsRoot(root) {
		t.Fatalf("PostBlockUpdate() mutated its receiver")
	}
	if !updated.KnowsRoot(root) {
		t.Fatalf("PostBlockUpdate() did not retain the current root")
	}
}

func TestStatePostBlockUpdateDurationSemantics(t *testing.T) {
	for _, test := range []struct {
		name      string
		timestamp uint64
		duration  [16]byte
		want      uint64
	}{
		{
			name:      "positive saturates at zero",
			timestamp: 5,
			duration:  testDuration(10),
			want:      0,
		},
		{
			name:      "negative adds magnitude",
			timestamp: 5,
			duration:  testDuration(-1),
			want:      6,
		},
		{
			name:      "positive i128 truncates to u64",
			timestamp: 5,
			duration:  testWideDuration(3, 1),
			want:      2,
		},
		{
			name:      "negative magnitude overflow saturates addition",
			timestamp: 5,
			duration:  testWideDuration(0, ^uint64(0)-1),
			want:      ^uint64(0),
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := subtractRetentionDuration(
				test.timestamp,
				test.duration,
			); got != test.want {
				t.Fatalf("subtractRetentionDuration() = %d, want %d", got, test.want)
			}
		})
	}

	state := NewState()
	root := state.TreeRoot()
	updated, err := state.PostBlockUpdate(5, testDuration(-1))
	if err != nil {
		t.Fatalf("PostBlockUpdate(-1): %v", err)
	}
	if updated.KnowsRoot(root) {
		t.Fatalf("negative retention did not prune the inserted root")
	}
}

func TestStateRejectsInvalidAndFullState(t *testing.T) {
	var zero State
	if _, err := zero.ApplyOffer(VerifiedOffer{}); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("zero State ApplyOffer() error = %v", err)
	}
	if _, err := zero.PostBlockUpdate(
		0,
		testDuration(3600),
	); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("zero State PostBlockUpdate() error = %v", err)
	}

	state := NewState()
	state.firstFree = uint64(1) << TreeHeight
	if _, err := state.ApplyOffer(testVerifiedOffer(t, Offer{
		Outputs: []Output{{CoinCommitment: testCommitment(0)}},
	}, 0)); !errors.Is(err, ErrInvalidState) {
		t.Fatalf("full State ApplyOffer() error = %v", err)
	}
}

func testDuration(seconds int64) [16]byte {
	var result [16]byte
	binary.LittleEndian.PutUint64(result[:8], uint64(seconds))
	if seconds < 0 {
		binary.LittleEndian.PutUint64(result[8:], ^uint64(0))
	}
	return result
}

func testWideDuration(low, high uint64) [16]byte {
	var result [16]byte
	binary.LittleEndian.PutUint64(result[:8], low)
	binary.LittleEndian.PutUint64(result[8:], high)
	return result
}

func testNullifier(start byte) coin.Nullifier {
	var result coin.Nullifier
	for index := range result {
		result[index] = start + byte(index)
	}
	return result
}

func testCommitment(start byte) coin.Commitment {
	var result coin.Commitment
	for index := range result {
		result[index] = start + byte(index)
	}
	return result
}

func testVerifiedOffer(t *testing.T, offer Offer, segment uint16) VerifiedOffer {
	t.Helper()
	binding, err := offer.Validate(segment)
	if err != nil {
		t.Fatalf("validate test offer: %v", err)
	}
	return VerifiedOffer{
		offer:   cloneOffer(offer),
		segment: segment,
		binding: binding,
	}
}

func blsField(value uint64) blsfr.Element {
	return blsfr.NewElement(value)
}
