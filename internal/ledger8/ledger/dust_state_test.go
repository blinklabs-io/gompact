// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
	ledgercrypto "github.com/blinklabs-io/gompact/internal/ledger8/crypto"
	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

func TestDustStateRustVectors(t *testing.T) {
	owner := DustPublicKey{3}
	nonce := repeatedDustInitialNonce(0x11)
	ownerField, err := dustPublicKeyField(owner)
	if err != nil {
		t.Fatalf("owner field: %v", err)
	}
	firstNonce, err := dustFirstNonce(nonce, ownerField)
	if err != nil {
		t.Fatalf("first nonce: %v", err)
	}
	assertDustHex(
		t,
		fieldBytes(firstNonce),
		"87a1fdb4511c8da90ba4acbd11da9866fd9f1197155fd5e397f40c99405fab6a",
	)
	commitment := dustPreProjectionCommitment(
		coin.Amount{},
		ownerField,
		firstNonce,
		7,
	)
	assertDustHex(
		t,
		fieldBytes(commitment),
		"b9faf1792b4c41bc49b1cee0875e59269a6d5588304577c7f647aa5c40bf8c02",
	)
	generation, err := dustGenerationInfoHash(DustGenerationInfo{
		Value:           coin.AmountFromUint64(5),
		Owner:           owner,
		Nonce:           nonce,
		DestructionTime: Timestamp(^uint64(0)),
	})
	if err != nil {
		t.Fatalf("generation hash: %v", err)
	}
	assertDustHex(
		t,
		generation[:],
		"9b7ce1c9daf4da2380f03ec040d3e05cec1da324ef7e50aa768b1fcae6a53600",
	)
}

func TestApplyDustUpdateSystemTransaction(t *testing.T) {
	nonce := repeatedDustInitialNonce(0x11)
	create := DustUpdateEvent{
		Value:  coin.AmountFromUint64(5),
		Owner:  DustPublicKey{3},
		Time:   7,
		Action: CreateDustUpdate,
		Nonce:  nonce,
	}
	initial := NewDustState()
	afterCreate, err := ApplyDustUpdateSystemTransaction(
		initial,
		CNightGeneratesDustUpdateSystemTransaction{
			Events: []DustUpdateEvent{create},
		},
	)
	if err != nil {
		t.Fatalf("create DUST: %v", err)
	}
	if afterCreate.CommitmentFirstFree() != 1 ||
		afterCreate.GenerationFirstFree() != 1 {
		t.Fatalf(
			"first free = (%d, %d), want (1, 1)",
			afterCreate.CommitmentFirstFree(),
			afterCreate.GenerationFirstFree(),
		)
	}
	info, ok := afterCreate.GenerationInfo(nonce)
	if !ok || info.Value != create.Value || info.Owner != create.Owner ||
		info.Nonce != nonce || info.DestructionTime != Timestamp(^uint64(0)) {
		t.Fatalf("generation info = %#v, %v", info, ok)
	}
	if afterCreate.CommitmentRoot().Equal(initial.CommitmentRoot()) ||
		afterCreate.GenerationRoot().Equal(initial.GenerationRoot()) {
		t.Fatal("create did not update both DUST roots")
	}
	commitmentRoot := afterCreate.CommitmentRoot()
	generationRoot := afterCreate.GenerationRoot()
	afterDestroy, err := ApplyDustUpdateSystemTransaction(
		afterCreate,
		CNightGeneratesDustUpdateSystemTransaction{
			Events: []DustUpdateEvent{{
				Value:  coin.AmountFromUint64(99),
				Owner:  DustPublicKey{9},
				Time:   11,
				Action: DestroyDustUpdate,
				Nonce:  nonce,
			}},
		},
	)
	if err != nil {
		t.Fatalf("destroy DUST: %v", err)
	}
	if !afterDestroy.CommitmentRoot().Equal(commitmentRoot) ||
		afterDestroy.GenerationRoot().Equal(generationRoot) ||
		afterDestroy.CommitmentFirstFree() != 1 ||
		afterDestroy.GenerationFirstFree() != 1 {
		t.Fatalf("destroy state did not match Rust semantics")
	}
	info, ok = afterDestroy.GenerationInfo(nonce)
	if !ok || info.Value != create.Value || info.Owner != create.Owner ||
		info.DestructionTime != 11 {
		t.Fatalf("destroyed generation info = %#v, %v", info, ok)
	}
	blank := NewDustState()
	if !initial.CommitmentRoot().Equal(blank.CommitmentRoot()) ||
		initial.CommitmentFirstFree() != 0 {
		t.Fatal("initial state mutated")
	}
}

func TestApplyDustUpdateSystemTransactionIgnoresUnknownDestroy(t *testing.T) {
	initial := NewDustState()
	got, err := ApplyDustUpdateSystemTransaction(
		initial,
		CNightGeneratesDustUpdateSystemTransaction{
			Events: []DustUpdateEvent{{
				Time:   11,
				Action: DestroyDustUpdate,
				Nonce:  repeatedDustInitialNonce(0x22),
			}},
		},
	)
	if err != nil {
		t.Fatalf("destroy unknown DUST: %v", err)
	}
	if !got.CommitmentRoot().Equal(initial.CommitmentRoot()) ||
		!got.GenerationRoot().Equal(initial.GenerationRoot()) ||
		got.CommitmentFirstFree() != 0 || got.GenerationFirstFree() != 0 {
		t.Fatal("unknown destroy changed DUST state")
	}
}

func TestDustStatePostBlockUpdate(t *testing.T) {
	initial := NewDustState()
	blankCommitment := initial.CommitmentRoot()
	blankGeneration := initial.GenerationRoot()
	updated, err := initial.PostBlockUpdate(10, DurationFromSeconds(10))
	if err != nil {
		t.Fatalf("PostBlockUpdate(10): %v", err)
	}
	assertDustHistoricalRoot(
		t,
		updated.CommitmentRootAt,
		9,
		ledgercrypto.MerkleTreeDigest{},
		false,
	)
	assertDustHistoricalRoot(
		t,
		updated.CommitmentRootAt,
		10,
		blankCommitment,
		true,
	)
	assertDustHistoricalRoot(
		t,
		updated.GenerationRootAt,
		11,
		blankGeneration,
		true,
	)
	if _, ok := initial.CommitmentRootAt(10); ok {
		t.Fatal("post-block update mutated the original state")
	}

	created, err := ApplyDustUpdateSystemTransaction(
		updated,
		CNightGeneratesDustUpdateSystemTransaction{
			Events: []DustUpdateEvent{{
				Value:  coin.AmountFromUint64(5),
				Owner:  DustPublicKey{3},
				Time:   11,
				Action: CreateDustUpdate,
				Nonce:  repeatedDustInitialNonce(0x33),
			}},
		},
	)
	if err != nil {
		t.Fatalf("create DUST: %v", err)
	}
	createdCommitment := created.CommitmentRoot()
	createdGeneration := created.GenerationRoot()
	created, err = created.PostBlockUpdate(20, DurationFromSeconds(10))
	if err != nil {
		t.Fatalf("PostBlockUpdate(20): %v", err)
	}
	assertDustHistoricalRoot(
		t,
		created.CommitmentRootAt,
		19,
		blankCommitment,
		true,
	)
	assertDustHistoricalRoot(
		t,
		created.CommitmentRootAt,
		20,
		createdCommitment,
		true,
	)
	assertDustHistoricalRoot(
		t,
		created.GenerationRootAt,
		20,
		createdGeneration,
		true,
	)

	created, err = created.PostBlockUpdate(21, DurationFromSeconds(10))
	if err != nil {
		t.Fatalf("PostBlockUpdate(21): %v", err)
	}
	assertDustHistoricalRoot(
		t,
		created.CommitmentRootAt,
		19,
		ledgercrypto.MerkleTreeDigest{},
		false,
	)
	assertDustHistoricalRoot(
		t,
		created.CommitmentRootAt,
		21,
		createdCommitment,
		true,
	)
	if err := validateDustState(&created); err != nil {
		t.Fatalf("post-block state is invalid: %v", err)
	}
}

func TestDustStatePostBlockUpdateReplacesTimestamp(t *testing.T) {
	state := NewDustState()
	blankCommitment := state.CommitmentRoot()
	state, err := state.PostBlockUpdate(10, DurationFromSeconds(10))
	if err != nil {
		t.Fatalf("initial PostBlockUpdate(): %v", err)
	}
	state, err = ApplyDustUpdateSystemTransaction(
		state,
		CNightGeneratesDustUpdateSystemTransaction{
			Events: []DustUpdateEvent{{
				Value:  coin.AmountFromUint64(5),
				Owner:  DustPublicKey{3},
				Time:   10,
				Action: CreateDustUpdate,
				Nonce:  repeatedDustInitialNonce(0x44),
			}},
		},
	)
	if err != nil {
		t.Fatalf("create DUST: %v", err)
	}
	state, err = state.PostBlockUpdate(10, DurationFromSeconds(10))
	if err != nil {
		t.Fatalf("replacement PostBlockUpdate(): %v", err)
	}
	root, ok := state.CommitmentRootAt(10)
	if !ok || !root.Equal(state.CommitmentRoot()) ||
		root.Equal(blankCommitment) {
		t.Fatal("same-timestamp root was not replaced")
	}
	if err := validateDustState(&state); err != nil {
		t.Fatalf("replacement state is invalid: %v", err)
	}
}

func TestDustStatePostBlockUpdateDurationSemantics(t *testing.T) {
	state := NewDustState()
	state, err := state.PostBlockUpdate(5, DurationFromSeconds(10))
	if err != nil {
		t.Fatalf("saturating PostBlockUpdate(): %v", err)
	}
	if _, ok := state.CommitmentRootAt(5); !ok {
		t.Fatal("positive duration did not saturate the cutoff at zero")
	}
	state, err = state.PostBlockUpdate(6, DurationFromSeconds(-1))
	if err != nil {
		t.Fatalf("negative-duration PostBlockUpdate(): %v", err)
	}
	if _, ok := state.CommitmentRootAt(6); ok {
		t.Fatal("negative duration did not move the cutoff into the future")
	}

	var zero DustState
	if _, err := zero.PostBlockUpdate(
		0,
		DurationFromSeconds(0),
	); !errors.Is(err, ErrInvalidDustState) {
		t.Fatalf("zero state PostBlockUpdate() error = %v", err)
	}
}

func TestSubtractDurationFromTimestampMatchesRustCasts(t *testing.T) {
	positiveAboveUint64 := Duration{0: 2, 8: 1}
	negativeUint64Overflow := Duration{}
	for index := 8; index < len(negativeUint64Overflow); index++ {
		negativeUint64Overflow[index] = 0xff
	}
	testCases := []struct {
		name      string
		timestamp Timestamp
		duration  Duration
		want      Timestamp
	}{
		{
			name:      "positive i128 truncates to low u64",
			timestamp: 10,
			duration:  positiveAboveUint64,
			want:      8,
		},
		{
			name:      "negative magnitude above u64 saturates",
			timestamp: 10,
			duration:  negativeUint64Overflow,
			want:      Timestamp(^uint64(0)),
		},
	}
	for _, test := range testCases {
		t.Run(test.name, func(t *testing.T) {
			if got := subtractDurationFromTimestamp(
				test.timestamp,
				test.duration,
			); got != test.want {
				t.Fatalf("cutoff = %d, want %d", got, test.want)
			}
		})
	}
}

func TestApplyDustUpdateSystemTransactionRejectsInvalidAtomically(
	t *testing.T,
) {
	event := DustUpdateEvent{
		Value:  coin.AmountFromUint64(5),
		Owner:  DustPublicKey{3},
		Time:   7,
		Action: CreateDustUpdate,
		Nonce:  repeatedDustInitialNonce(0x11),
	}
	initial := NewDustState()
	created, err := ApplyDustUpdateSystemTransaction(
		initial,
		CNightGeneratesDustUpdateSystemTransaction{
			Events: []DustUpdateEvent{event},
		},
	)
	if err != nil {
		t.Fatalf("create DUST: %v", err)
	}
	newNonce := repeatedDustInitialNonce(0x22)
	got, err := ApplyDustUpdateSystemTransaction(
		created,
		CNightGeneratesDustUpdateSystemTransaction{
			Events: []DustUpdateEvent{
				{
					Value:  coin.AmountFromUint64(6),
					Owner:  DustPublicKey{4},
					Time:   8,
					Action: CreateDustUpdate,
					Nonce:  newNonce,
				},
				event,
			},
		},
	)
	if !errors.Is(err, ErrDustGenerationInfoAlreadyPresent) ||
		validateDustState(&got) == nil {
		t.Fatalf("duplicate create = %#v, %v", got, err)
	}
	if created.CommitmentFirstFree() != 1 ||
		created.GenerationFirstFree() != 1 {
		t.Fatal("state mutated by duplicate create")
	}
	if _, exists := created.GenerationInfo(newNonce); exists {
		t.Fatal("state retained an earlier event from the rejected batch")
	}
	_, err = ApplyDustUpdateSystemTransaction(
		DustState{},
		CNightGeneratesDustUpdateSystemTransaction{},
	)
	if !errors.Is(err, ErrInvalidDustState) {
		t.Fatalf("zero state error = %v", err)
	}
	_, err = ApplyDustUpdateSystemTransaction(
		initial,
		CNightGeneratesDustUpdateSystemTransaction{
			Events: []DustUpdateEvent{{Action: DustUpdateAction(2)}},
		},
	)
	if !errors.Is(err, ErrInvalidDustUpdateAction) {
		t.Fatalf("invalid action error = %v", err)
	}
}

func repeatedDustInitialNonce(value byte) DustInitialNonce {
	var nonce DustInitialNonce
	copy(nonce[:], bytes.Repeat([]byte{value}, len(nonce)))
	return nonce
}

func fieldBytes(value blsfr.Element) []byte {
	result := make([]byte, blsfr.Bytes)
	copy(result, ledgercrypto.FieldLittleEndian(value))
	return result
}

func assertDustHex(t *testing.T, got []byte, want string) {
	t.Helper()
	wantBytes, err := hex.DecodeString(want)
	if err != nil {
		t.Fatalf("decode vector: %v", err)
	}
	if !bytes.Equal(got, wantBytes) {
		t.Fatalf("value = %x, want %x", got, wantBytes)
	}
}

func assertDustHistoricalRoot(
	t *testing.T,
	lookup func(Timestamp) (ledgercrypto.MerkleTreeDigest, bool),
	timestamp Timestamp,
	want ledgercrypto.MerkleTreeDigest,
	wantOK bool,
) {
	t.Helper()
	got, ok := lookup(timestamp)
	if ok != wantOK || !got.Equal(want) {
		t.Fatalf(
			"root at %d = %x, %v, want %x, %v",
			timestamp,
			got,
			ok,
			want,
			wantOK,
		)
	}
}
