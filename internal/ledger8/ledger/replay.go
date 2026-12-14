// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"encoding/binary"
	"errors"
	"fmt"
)

var (
	ErrInvalidReplayProtectionState = errors.New(
		"invalid ledger-8 replay-protection state",
	)
	ErrIntentAlreadyExists = errors.New(
		"ledger-8 intent already exists",
	)
	ErrIntentTTLExpired = errors.New(
		"ledger-8 intent TTL has expired",
	)
	ErrIntentTTLTooFarInFuture = errors.New(
		"ledger-8 intent TTL is too far in the future",
	)
)

// ReplayProtectionState retains intent hashes through their declared TTL.
type ReplayProtectionState struct {
	initialized bool
	expiresAt   map[IntentHash]Timestamp
}

// NewReplayProtectionState returns an empty initialized replay-protection
// state.
func NewReplayProtectionState() ReplayProtectionState {
	return ReplayProtectionState{
		initialized: true,
		expiresAt:   make(map[IntentHash]Timestamp),
	}
}

// Len returns the number of retained intent hashes.
func (state *ReplayProtectionState) Len() int {
	if state == nil {
		return 0
	}
	return len(state.expiresAt)
}

// Expiration returns the retained TTL for hash.
func (state *ReplayProtectionState) Expiration(
	hash IntentHash,
) (Timestamp, bool) {
	if state == nil {
		return 0, false
	}
	ttl, ok := state.expiresAt[hash]
	return ttl, ok
}

// ApplyIntent validates and returns a state recording an intent hash through
// ttl. globalTTL is the maximum duration an intent may extend beyond blockTime.
func (state *ReplayProtectionState) ApplyIntent(
	hash IntentHash,
	ttl Timestamp,
	blockTime Timestamp,
	globalTTL Duration,
) (ReplayProtectionState, error) {
	if state == nil {
		return ReplayProtectionState{}, ErrInvalidReplayProtectionState
	}
	if err := state.validate(); err != nil {
		return ReplayProtectionState{}, err
	}
	if _, exists := state.expiresAt[hash]; exists {
		return ReplayProtectionState{}, ErrIntentAlreadyExists
	}
	if ttl < blockTime {
		return ReplayProtectionState{}, fmt.Errorf(
			"%w: TTL %d, block time %d",
			ErrIntentTTLExpired,
			ttl,
			blockTime,
		)
	}
	maxTTL := addDurationToTimestamp(blockTime, globalTTL)
	if ttl > maxTTL {
		return ReplayProtectionState{}, fmt.Errorf(
			"%w: TTL %d, maximum %d",
			ErrIntentTTLTooFarInFuture,
			ttl,
			maxTTL,
		)
	}
	next := cloneReplayProtectionState(state)
	next.expiresAt[hash] = ttl
	return next, nil
}

// PostBlockUpdate returns a state without entries whose TTL is earlier than
// blockTime. Entries expiring exactly at blockTime remain protected through
// that block.
func (state *ReplayProtectionState) PostBlockUpdate(
	blockTime Timestamp,
) (ReplayProtectionState, error) {
	if state == nil {
		return ReplayProtectionState{}, ErrInvalidReplayProtectionState
	}
	if err := state.validate(); err != nil {
		return ReplayProtectionState{}, err
	}
	next := cloneReplayProtectionState(state)
	for hash, ttl := range next.expiresAt {
		if ttl < blockTime {
			delete(next.expiresAt, hash)
		}
	}
	return next, nil
}

func (state *ReplayProtectionState) validate() error {
	if state == nil || !state.initialized || state.expiresAt == nil {
		return ErrInvalidReplayProtectionState
	}
	return nil
}

func cloneReplayProtectionState(
	state *ReplayProtectionState,
) ReplayProtectionState {
	result := NewReplayProtectionState()
	for intentHash, expiration := range state.expiresAt {
		result.expiresAt[intentHash] = expiration
	}
	return result
}

func saturatingTimestampAdd(value Timestamp, seconds uint64) Timestamp {
	const maxUint64 = ^uint64(0)
	if seconds > maxUint64-uint64(value) {
		return Timestamp(maxUint64)
	}
	return value + Timestamp(seconds)
}

func addDurationToTimestamp(value Timestamp, duration Duration) Timestamp {
	low := binary.LittleEndian.Uint64(duration[:8])
	high := binary.LittleEndian.Uint64(duration[8:])
	if duration[15]&0x80 == 0 {
		return saturatingTimestampAdd(value, low)
	}
	seconds := ^low + 1
	if high != ^uint64(0) || low == 0 {
		seconds = ^uint64(0)
	}
	if seconds > uint64(value) {
		return 0
	}
	return value - Timestamp(seconds)
}
