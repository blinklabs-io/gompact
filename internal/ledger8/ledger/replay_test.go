// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"errors"
	"testing"
)

func TestReplayProtectionAppliesIntentAtTTLEdges(t *testing.T) {
	state := NewReplayProtectionState()
	currentHash := filledIntentHash(1)
	futureHash := filledIntentHash(2)
	var err error
	state, err = state.ApplyIntent(
		currentHash,
		100,
		100,
		DurationFromSeconds(60),
	)
	if err != nil {
		t.Fatalf("ApplyIntent(current TTL): %v", err)
	}
	state, err = state.ApplyIntent(
		futureHash,
		160,
		100,
		DurationFromSeconds(60),
	)
	if err != nil {
		t.Fatalf("ApplyIntent(maximum TTL): %v", err)
	}
	if state.Len() != 2 {
		t.Fatalf("Len() = %d, want 2", state.Len())
	}
	if ttl, ok := state.Expiration(currentHash); !ok || ttl != 100 {
		t.Fatalf("current expiration = %d, %v", ttl, ok)
	}
	if ttl, ok := state.Expiration(futureHash); !ok || ttl != 160 {
		t.Fatalf("future expiration = %d, %v", ttl, ok)
	}
	if _, err := state.ApplyIntent(
		currentHash,
		100,
		100,
		DurationFromSeconds(60),
	); !errors.Is(
		err,
		ErrIntentAlreadyExists,
	) {
		t.Fatalf("duplicate intent error = %v", err)
	}
}

func TestReplayProtectionRejectsInvalidTTL(t *testing.T) {
	state := NewReplayProtectionState()
	if _, err := state.ApplyIntent(
		filledIntentHash(1),
		99,
		100,
		DurationFromSeconds(60),
	); !errors.Is(
		err,
		ErrIntentTTLExpired,
	) {
		t.Fatalf("expired intent error = %v", err)
	}
	if _, err := state.ApplyIntent(
		filledIntentHash(2),
		161,
		100,
		DurationFromSeconds(60),
	); !errors.Is(
		err,
		ErrIntentTTLTooFarInFuture,
	) {
		t.Fatalf("future intent error = %v", err)
	}
	if state.Len() != 0 {
		t.Fatalf("rejected intents changed state length to %d", state.Len())
	}
}

func TestReplayProtectionSaturatesMaximumTTL(t *testing.T) {
	const maxTimestamp = Timestamp(^uint64(0))
	state := NewReplayProtectionState()
	var err error
	state, err = state.ApplyIntent(
		filledIntentHash(1),
		maxTimestamp,
		maxTimestamp-5,
		DurationFromSeconds(10),
	)
	if err != nil {
		t.Fatalf("ApplyIntent(): %v", err)
	}
	if ttl, ok := state.Expiration(filledIntentHash(1)); !ok ||
		ttl != maxTimestamp {
		t.Fatalf("expiration = %d, %v", ttl, ok)
	}
}

func TestReplayProtectionPostBlockBoundary(t *testing.T) {
	state := NewReplayProtectionState()
	expiredHash := filledIntentHash(1)
	boundaryHash := filledIntentHash(2)
	futureHash := filledIntentHash(3)
	for hash, ttl := range map[IntentHash]Timestamp{
		expiredHash:  100,
		boundaryHash: 101,
		futureHash:   102,
	} {
		var err error
		state, err = state.ApplyIntent(
			hash,
			ttl,
			100,
			DurationFromSeconds(10),
		)
		if err != nil {
			t.Fatalf("ApplyIntent(%x): %v", hash, err)
		}
	}
	updated, err := state.PostBlockUpdate(101)
	if err != nil {
		t.Fatalf("PostBlockUpdate(): %v", err)
	}
	if _, ok := updated.Expiration(expiredHash); ok {
		t.Fatal("entry before the cutoff was retained")
	}
	if _, ok := updated.Expiration(boundaryHash); !ok {
		t.Fatal("entry at the cutoff was removed")
	}
	if _, ok := updated.Expiration(futureHash); !ok {
		t.Fatal("entry after the cutoff was removed")
	}
	if updated.Len() != 2 {
		t.Fatalf("updated Len() = %d, want 2", updated.Len())
	}
	if state.Len() != 3 {
		t.Fatalf("PostBlockUpdate() mutated receiver length to %d", state.Len())
	}
}

func TestReplayProtectionDurationSemantics(t *testing.T) {
	widePositive := Duration{}
	widePositive[0] = 3
	widePositive[8] = 1
	state := NewReplayProtectionState()
	updated, err := state.ApplyIntent(
		filledIntentHash(1),
		103,
		100,
		widePositive,
	)
	if err != nil {
		t.Fatalf("ApplyIntent(wide positive): %v", err)
	}
	if state.Len() != 0 || updated.Len() != 1 {
		t.Fatalf(
			"state lengths = %d, %d, want 0, 1",
			state.Len(),
			updated.Len(),
		)
	}
	if _, err := state.ApplyIntent(
		filledIntentHash(2),
		104,
		100,
		widePositive,
	); !errors.Is(err, ErrIntentTTLTooFarInFuture) {
		t.Fatalf("wide positive overflow error = %v", err)
	}
	if _, err := state.ApplyIntent(
		filledIntentHash(3),
		100,
		100,
		DurationFromSeconds(-1),
	); !errors.Is(err, ErrIntentTTLTooFarInFuture) {
		t.Fatalf("negative duration error = %v", err)
	}
}

func TestReplayProtectionRejectsInvalidState(t *testing.T) {
	var zero ReplayProtectionState
	if _, err := zero.ApplyIntent(
		IntentHash{},
		0,
		0,
		DurationFromSeconds(0),
	); !errors.Is(
		err,
		ErrInvalidReplayProtectionState,
	) {
		t.Fatalf("zero state ApplyIntent() error = %v", err)
	}
	if _, err := zero.PostBlockUpdate(0); !errors.Is(
		err,
		ErrInvalidReplayProtectionState,
	) {
		t.Fatalf("zero state PostBlockUpdate() error = %v", err)
	}
	var state *ReplayProtectionState
	if _, err := state.ApplyIntent(
		IntentHash{},
		0,
		0,
		DurationFromSeconds(0),
	); !errors.Is(
		err,
		ErrInvalidReplayProtectionState,
	) {
		t.Fatalf("nil state ApplyIntent() error = %v", err)
	}
	if state.Len() != 0 {
		t.Fatal("nil state has non-zero length")
	}
	if _, ok := state.Expiration(IntentHash{}); ok {
		t.Fatal("nil state contains an intent")
	}
}
