// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package zswap

import (
	"errors"
	"sort"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
	ledgercrypto "github.com/blinklabs-io/gompact/internal/ledger8/crypto"
)

var ErrNonDisjointOffer = errors.New("ledger-8 Zswap offers are not disjoint")

// AsInput projects transient into its spend side. The Merkle root contains
// only transient's commitment at index zero.
func (transient Transient) AsInput() Input {
	tree, err := ledgercrypto.NewMerkleTree(TreeHeight)
	if err != nil {
		panic("static Zswap tree height must be valid")
	}
	tree, err = tree.UpdateHash(
		0,
		[coin.IdentifierSize]byte(transient.CoinCommitment),
	)
	if err != nil {
		panic("index zero must fit the static Zswap tree")
	}
	return Input{
		Nullifier:       transient.Nullifier,
		ValueCommitment: transient.InputValueCommitment,
		ContractAddress: cloneContractAddress(transient.ContractAddress),
		MerkleTreeRoot:  tree.Root(),
		Proof:           append([]byte(nil), transient.InputProof...),
	}
}

// AsOutput projects transient into its output side.
func (transient Transient) AsOutput() Output {
	return Output{
		CoinCommitment:  transient.CoinCommitment,
		ValueCommitment: transient.OutputValueCommitment,
		ContractAddress: cloneContractAddress(transient.ContractAddress),
		Ciphertext:      cloneCoinCiphertext(transient.Ciphertext),
		Proof:           append([]byte(nil), transient.OutputProof...),
	}
}

// EraseProofs returns an independent copy with every proof removed.
func (offer Offer) EraseProofs() Offer {
	result := cloneOffer(offer)
	for index := range result.Inputs {
		result.Inputs[index].Proof = nil
	}
	for index := range result.Outputs {
		result.Outputs[index].Proof = nil
	}
	for index := range result.Transients {
		result.Transients[index].InputProof = nil
		result.Transients[index].OutputProof = nil
	}
	return result
}

// Merge combines disjoint offer sets and returns their canonical normal form.
func (offer Offer) Merge(other Offer) (Offer, error) {
	inputs, ok := mergeSet(offer.Inputs, other.Inputs, compareInput)
	if !ok {
		return Offer{}, ErrNonDisjointOffer
	}
	outputs, ok := mergeSet(offer.Outputs, other.Outputs, compareOutput)
	if !ok {
		return Offer{}, ErrNonDisjointOffer
	}
	transients, ok := mergeSet(
		offer.Transients,
		other.Transients,
		compareTransient,
	)
	if !ok {
		return Offer{}, ErrNonDisjointOffer
	}
	deltas := make([]Delta, 0, len(offer.Deltas)+len(other.Deltas))
	deltas = append(deltas, offer.Deltas...)
	deltas = append(deltas, other.Deltas...)
	return Offer{
		Inputs:     cloneInputs(inputs),
		Outputs:    cloneOutputs(outputs),
		Transients: cloneTransients(transients),
		Deltas:     NormalizeDeltas(deltas),
	}, nil
}

func mergeSet[T any](
	left []T,
	right []T,
	compare func(T, T) int,
) ([]T, bool) {
	left = uniqueSorted(left, compare)
	right = uniqueSorted(right, compare)
	result := make([]T, 0, len(left)+len(right))
	leftIndex := 0
	rightIndex := 0
	for leftIndex < len(left) && rightIndex < len(right) {
		comparison := compare(left[leftIndex], right[rightIndex])
		switch {
		case comparison < 0:
			result = append(result, left[leftIndex])
			leftIndex++
		case comparison > 0:
			result = append(result, right[rightIndex])
			rightIndex++
		default:
			return nil, false
		}
	}
	result = append(result, left[leftIndex:]...)
	result = append(result, right[rightIndex:]...)
	return result, true
}

func uniqueSorted[T any](values []T, compare func(T, T) int) []T {
	result := append([]T(nil), values...)
	sort.Slice(result, func(i, j int) bool {
		return compare(result[i], result[j]) < 0
	})
	write := 0
	for read := range result {
		if write != 0 && compare(result[write-1], result[read]) == 0 {
			continue
		}
		result[write] = result[read]
		write++
	}
	return result[:write]
}

func cloneOffer(offer Offer) Offer {
	return Offer{
		Inputs:     cloneInputs(offer.Inputs),
		Outputs:    cloneOutputs(offer.Outputs),
		Transients: cloneTransients(offer.Transients),
		Deltas:     append([]Delta(nil), offer.Deltas...),
	}
}

func cloneInputs(values []Input) []Input {
	result := append([]Input(nil), values...)
	for index := range result {
		result[index].ContractAddress = cloneContractAddress(
			result[index].ContractAddress,
		)
		result[index].Proof = append([]byte(nil), result[index].Proof...)
	}
	return result
}

func cloneOutputs(values []Output) []Output {
	result := append([]Output(nil), values...)
	for index := range result {
		result[index].ContractAddress = cloneContractAddress(
			result[index].ContractAddress,
		)
		result[index].Ciphertext = cloneCoinCiphertext(result[index].Ciphertext)
		result[index].Proof = append([]byte(nil), result[index].Proof...)
	}
	return result
}

func cloneTransients(values []Transient) []Transient {
	result := append([]Transient(nil), values...)
	for index := range result {
		result[index].ContractAddress = cloneContractAddress(
			result[index].ContractAddress,
		)
		result[index].Ciphertext = cloneCoinCiphertext(
			result[index].Ciphertext,
		)
		result[index].InputProof = append(
			[]byte(nil),
			result[index].InputProof...,
		)
		result[index].OutputProof = append(
			[]byte(nil),
			result[index].OutputProof...,
		)
	}
	return result
}

func cloneContractAddress(value *coin.ContractAddress) *coin.ContractAddress {
	if value == nil {
		return nil
	}
	result := *value
	return &result
}

func cloneCoinCiphertext(value *CoinCiphertext) *CoinCiphertext {
	if value == nil {
		return nil
	}
	result := *value
	return &result
}
