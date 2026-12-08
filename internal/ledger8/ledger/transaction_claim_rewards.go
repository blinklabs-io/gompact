// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package ledger

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/blinklabs-io/gompact/internal/ledger8/serialize"
	"github.com/blinklabs-io/gompact/internal/ledger8/storage"
)

const (
	claimRewardsTransactionEnvelopeTag       = "transaction[v9](signature[v1],proof,pedersen-schnorr[v1])"
	claimRewardsTransactionVariant     uint8 = 1
)

var ErrInvalidClaimRewardsTransactionEnvelope = errors.New(
	"invalid ledger-8 claim rewards transaction envelope",
)

// EncodeTaggedClaimRewardsLedgerTransaction wraps a claim rewards transaction
// in the deployed ledger-8 transaction enum encoding.
func EncodeTaggedClaimRewardsLedgerTransaction(
	transaction ClaimRewardsTransaction,
) ([]byte, error) {
	payload, err := encodeClaimRewardsPayload(transaction)
	if err != nil {
		return nil, fmt.Errorf(
			"%w: %w",
			ErrInvalidClaimRewardsTransactionEnvelope,
			err,
		)
	}
	nodeData := make([]byte, 1, len(payload)+1)
	nodeData[0] = claimRewardsTransactionVariant
	nodeData = append(nodeData, payload...)
	graph, err := storage.NewGraph([]storage.Node{{Data: nodeData}})
	if err != nil {
		return nil, fmt.Errorf(
			"%w: %w",
			ErrInvalidClaimRewardsTransactionEnvelope,
			err,
		)
	}
	encoded, err := graph.Encode()
	if err != nil {
		return nil, fmt.Errorf(
			"%w: %w",
			ErrInvalidClaimRewardsTransactionEnvelope,
			err,
		)
	}
	return serialize.Tagged(claimRewardsTransactionEnvelopeTag, encoded), nil
}

// DecodeTaggedClaimRewardsLedgerTransaction decodes a claim rewards variant
// from the deployed ledger-8 transaction enum encoding.
func DecodeTaggedClaimRewardsLedgerTransaction(
	data []byte,
) (ClaimRewardsTransaction, error) {
	payload, err := serialize.Untagged(
		data,
		claimRewardsTransactionEnvelopeTag,
	)
	if err != nil {
		return ClaimRewardsTransaction{}, fmt.Errorf(
			"%w: %w",
			ErrInvalidClaimRewardsTransactionEnvelope,
			err,
		)
	}
	graph, err := storage.DecodeGraph(payload)
	if err != nil {
		return ClaimRewardsTransaction{}, fmt.Errorf(
			"%w: %w",
			ErrInvalidClaimRewardsTransactionEnvelope,
			err,
		)
	}
	if graph.Len() != 1 {
		return ClaimRewardsTransaction{}, fmt.Errorf(
			"%w: got %d storage nodes, want 1",
			ErrInvalidClaimRewardsTransactionEnvelope,
			graph.Len(),
		)
	}
	root, ok := graph.Root()
	if !ok || len(root.Children) != 0 || len(root.Data) == 0 {
		return ClaimRewardsTransaction{}, fmt.Errorf(
			"%w: invalid claim rewards storage node",
			ErrInvalidClaimRewardsTransactionEnvelope,
		)
	}
	if root.Data[0] != claimRewardsTransactionVariant {
		return ClaimRewardsTransaction{}, fmt.Errorf(
			"%w: transaction variant %d",
			ErrInvalidClaimRewardsTransactionEnvelope,
			root.Data[0],
		)
	}
	transaction, err := decodeClaimRewardsPayload(root.Data[1:])
	if err != nil {
		return ClaimRewardsTransaction{}, fmt.Errorf(
			"%w: %w",
			ErrInvalidClaimRewardsTransactionEnvelope,
			err,
		)
	}
	encoded, err := EncodeTaggedClaimRewardsLedgerTransaction(transaction)
	if err != nil {
		return ClaimRewardsTransaction{}, err
	}
	if !bytes.Equal(encoded, data) {
		return ClaimRewardsTransaction{}, fmt.Errorf(
			"%w: storage graph is not in normal form",
			ErrInvalidClaimRewardsTransactionEnvelope,
		)
	}
	return transaction, nil
}
