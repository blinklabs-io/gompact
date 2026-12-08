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
	if err := state.ApplyIntent(currentHash, 100, 100, 60); err != nil {
		t.Fatalf("ApplyIntent(current TTL): %v", err)
	}
	if err := state.ApplyIntent(futureHash, 160, 100, 60); err != nil {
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
	if err := state.ApplyIntent(currentHash, 100, 100, 60); !errors.Is(
		err,
		ErrIntentAlreadyExists,
	) {
		t.Fatalf("duplicate intent error = %v", err)
	}
}

func TestReplayProtectionRejectsInvalidTTL(t *testing.T) {
	state := NewReplayProtectionState()
	if err := state.ApplyIntent(filledIntentHash(1), 99, 100, 60); !errors.Is(
		err,
		ErrIntentTTLExpired,
	) {
		t.Fatalf("expired intent error = %v", err)
	}
	if err := state.ApplyIntent(filledIntentHash(2), 161, 100, 60); !errors.Is(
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
	if err := state.ApplyIntent(
		filledIntentHash(1),
		maxTimestamp,
		maxTimestamp-5,
		10,
	); err != nil {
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
		if err := state.ApplyIntent(hash, ttl, 100, 10); err != nil {
			t.Fatalf("ApplyIntent(%x): %v", hash, err)
		}
	}
	if err := state.PostBlockUpdate(101); err != nil {
		t.Fatalf("PostBlockUpdate(): %v", err)
	}
	if _, ok := state.Expiration(expiredHash); ok {
		t.Fatal("entry before the cutoff was retained")
	}
	if _, ok := state.Expiration(boundaryHash); !ok {
		t.Fatal("entry at the cutoff was removed")
	}
	if _, ok := state.Expiration(futureHash); !ok {
		t.Fatal("entry after the cutoff was removed")
	}
	if state.Len() != 2 {
		t.Fatalf("Len() = %d, want 2", state.Len())
	}
}

func TestReplayProtectionRejectsInvalidState(t *testing.T) {
	var zero ReplayProtectionState
	if err := zero.ApplyIntent(IntentHash{}, 0, 0, 0); !errors.Is(
		err,
		ErrInvalidReplayProtectionState,
	) {
		t.Fatalf("zero state ApplyIntent() error = %v", err)
	}
	if err := zero.PostBlockUpdate(0); !errors.Is(
		err,
		ErrInvalidReplayProtectionState,
	) {
		t.Fatalf("zero state PostBlockUpdate() error = %v", err)
	}
	var state *ReplayProtectionState
	if err := state.ApplyIntent(IntentHash{}, 0, 0, 0); !errors.Is(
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
