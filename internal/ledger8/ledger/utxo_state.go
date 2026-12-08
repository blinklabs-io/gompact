// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"errors"
	"fmt"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
)

var (
	ErrInvalidUTXOState = errors.New(
		"invalid ledger-8 unshielded UTXO state",
	)
	ErrUnshieldedInputNotFound = errors.New(
		"ledger-8 unshielded input is not in the UTXO state",
	)
)

// UTXOState tracks unspent unshielded outputs and their creation metadata. It
// is not safe for concurrent use.
type UTXOState struct {
	initialized bool
	utxos       map[UTXO]UTXOMetadata
}

// NewUTXOState returns an empty initialized unshielded UTXO state.
func NewUTXOState() UTXOState {
	return UTXOState{
		initialized: true,
		utxos:       make(map[UTXO]UTXOMetadata),
	}
}

// Len returns the number of unspent outputs.
func (state *UTXOState) Len() int {
	if state == nil {
		return 0
	}
	return len(state.utxos)
}

// Lookup returns the metadata associated with an unspent output.
func (state *UTXOState) Lookup(utxo UTXO) (UTXOMetadata, bool) {
	if state == nil {
		return UTXOMetadata{}, false
	}
	metadata, ok := state.utxos[utxo]
	return metadata, ok
}

// NightBalance returns the total native NIGHT value held by unspent outputs.
func (state *UTXOState) NightBalance() (coin.Amount, error) {
	if state == nil {
		return coin.Amount{}, ErrInvalidUTXOState
	}
	if err := state.validate(); err != nil {
		return coin.Amount{}, err
	}
	var total coin.Amount
	for utxo := range state.utxos {
		if utxo.Type != coin.NightTokenType() {
			continue
		}
		var ok bool
		total, ok = total.Add(utxo.Value)
		if !ok {
			return coin.Amount{
				Low:  ^uint64(0),
				High: ^uint64(0),
			}, nil
		}
	}
	return total, nil
}

// Insert adds or replaces an unspent output. It is intended for genesis and
// persisted-state restoration; transaction application uses ApplyOffer.
func (state *UTXOState) Insert(utxo UTXO, metadata UTXOMetadata) error {
	if state == nil {
		return ErrInvalidUTXOState
	}
	if err := state.validate(); err != nil {
		return err
	}
	state.utxos[utxo] = metadata
	return nil
}

// ApplyOffer atomically consumes every input and creates output-numbered UTXOs
// bound to the verified parent intent and block time.
func (state *UTXOState) ApplyOffer(
	verified VerifiedUnshieldedOffer,
	blockTime Timestamp,
) error {
	if state == nil {
		return ErrInvalidUTXOState
	}
	if err := state.validate(); err != nil {
		return err
	}
	next := make(map[UTXO]UTXOMetadata, len(state.utxos))
	for utxo, metadata := range state.utxos {
		next[utxo] = metadata
	}
	for index, input := range verified.offer.Inputs {
		utxo := input.UTXO()
		if _, ok := next[utxo]; !ok {
			return fmt.Errorf(
				"%w: input %d",
				ErrUnshieldedInputNotFound,
				index,
			)
		}
		delete(next, utxo)
	}
	metadata := UTXOMetadata{CreationTime: blockTime}
	for outputNo, output := range verified.offer.Outputs {
		// Transactions are bounded to fewer than 2^32 outputs.
		outputNumber := uint32(outputNo) // #nosec G115
		utxo := UTXO{
			Value:      output.Value,
			Owner:      output.Owner,
			Type:       output.Type,
			IntentHash: verified.intentHash,
			OutputNo:   outputNumber,
		}
		next[utxo] = metadata
	}
	state.utxos = next
	return nil
}

func (state *UTXOState) validate() error {
	if state == nil || !state.initialized || state.utxos == nil {
		return ErrInvalidUTXOState
	}
	return nil
}
