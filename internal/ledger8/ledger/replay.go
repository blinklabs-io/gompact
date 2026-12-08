// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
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

// ReplayProtectionState retains intent hashes through their declared TTL. It
// is not safe for concurrent use.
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

// ApplyIntent validates and records an intent hash through ttl. globalTTL is
// the maximum number of seconds an intent may extend beyond blockTime.
func (state *ReplayProtectionState) ApplyIntent(
	hash IntentHash,
	ttl Timestamp,
	blockTime Timestamp,
	globalTTL uint64,
) error {
	if state == nil {
		return ErrInvalidReplayProtectionState
	}
	if err := state.validate(); err != nil {
		return err
	}
	if _, exists := state.expiresAt[hash]; exists {
		return ErrIntentAlreadyExists
	}
	if ttl < blockTime {
		return fmt.Errorf(
			"%w: TTL %d, block time %d",
			ErrIntentTTLExpired,
			ttl,
			blockTime,
		)
	}
	maxTTL := saturatingTimestampAdd(blockTime, globalTTL)
	if ttl > maxTTL {
		return fmt.Errorf(
			"%w: TTL %d, maximum %d",
			ErrIntentTTLTooFarInFuture,
			ttl,
			maxTTL,
		)
	}
	state.expiresAt[hash] = ttl
	return nil
}

// PostBlockUpdate removes entries whose TTL is earlier than blockTime. Entries
// expiring exactly at blockTime remain protected through that block.
func (state *ReplayProtectionState) PostBlockUpdate(blockTime Timestamp) error {
	if state == nil {
		return ErrInvalidReplayProtectionState
	}
	if err := state.validate(); err != nil {
		return err
	}
	for hash, ttl := range state.expiresAt {
		if ttl < blockTime {
			delete(state.expiresAt, hash)
		}
	}
	return nil
}

func (state *ReplayProtectionState) validate() error {
	if state == nil || !state.initialized || state.expiresAt == nil {
		return ErrInvalidReplayProtectionState
	}
	return nil
}

func saturatingTimestampAdd(value Timestamp, seconds uint64) Timestamp {
	const maxUint64 = ^uint64(0)
	if seconds > maxUint64-uint64(value) {
		return Timestamp(maxUint64)
	}
	return value + Timestamp(seconds)
}
