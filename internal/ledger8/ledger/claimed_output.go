// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import "github.com/blinklabs-io/gompact/internal/ledger8/coin"

// ApplyClaimedOutput atomically records a claim-created UTXO and its replay
// protection entry.
func ApplyClaimedOutput(
	utxos *UTXOState,
	replayProtection *ReplayProtectionState,
	instruction OutputInstructionUnshielded,
	tokenType coin.UnshieldedTokenType,
	blockTime Timestamp,
	globalTTL uint64,
) (UTXO, error) {
	if utxos == nil {
		return UTXO{}, ErrInvalidUTXOState
	}
	if err := utxos.validate(); err != nil {
		return UTXO{}, err
	}
	if replayProtection == nil {
		return UTXO{}, ErrInvalidReplayProtectionState
	}
	if err := replayProtection.validate(); err != nil {
		return UTXO{}, err
	}

	nextUTXOs := cloneUTXOState(utxos)
	nextReplayProtection := cloneReplayProtectionState(replayProtection)
	intentHash := instruction.IntentHash(tokenType)
	if err := nextReplayProtection.ApplyIntent(
		intentHash,
		saturatingTimestampAdd(blockTime, globalTTL),
		blockTime,
		globalTTL,
	); err != nil {
		return UTXO{}, err
	}
	output := UTXO{
		Value:      instruction.Amount,
		Owner:      instruction.TargetAddress,
		Type:       tokenType,
		IntentHash: intentHash,
		OutputNo:   0,
	}
	if err := nextUTXOs.Insert(
		output,
		UTXOMetadata{CreationTime: blockTime},
	); err != nil {
		return UTXO{}, err
	}

	*utxos = nextUTXOs
	*replayProtection = nextReplayProtection
	return output, nil
}

func cloneUTXOState(state *UTXOState) UTXOState {
	result := NewUTXOState()
	for utxo, metadata := range state.utxos {
		result.utxos[utxo] = metadata
	}
	return result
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
