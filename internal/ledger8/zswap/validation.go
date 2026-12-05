// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package zswap

import (
	"bytes"
	"errors"
	"sort"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
	ledgercrypto "github.com/blinklabs-io/gompact/internal/ledger8/crypto"
	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

var (
	ErrOfferNotNormalized = errors.New("ledger-8 Zswap offer is not normalized")
	ErrContractCiphertext = errors.New("contract-owned Zswap output has a ciphertext")
)

// Normalize puts the offer into its canonical set and delta ordering.
func (offer *Offer) Normalize() {
	if offer == nil {
		return
	}
	sort.SliceStable(offer.Inputs, func(i, j int) bool {
		return compareInput(offer.Inputs[i], offer.Inputs[j]) < 0
	})
	sort.SliceStable(offer.Outputs, func(i, j int) bool {
		return compareOutput(offer.Outputs[i], offer.Outputs[j]) < 0
	})
	sort.SliceStable(offer.Transients, func(i, j int) bool {
		return compareTransient(offer.Transients[i], offer.Transients[j]) < 0
	})
	offer.Deltas = NormalizeDeltas(offer.Deltas)
}

// IsNormalized reports whether the offer has canonical ordering and deltas.
func (offer Offer) IsNormalized() bool {
	return sorted(offer.Inputs, compareInput) &&
		sorted(offer.Outputs, compareOutput) &&
		sorted(offer.Transients, compareTransient) &&
		normalizedDeltas(offer.Deltas)
}

// Validate checks the proof-independent offer rules and returns its aggregate
// value-binding commitment for segment.
func (offer Offer) Validate(segment uint16) (ledgercrypto.Pedersen, error) {
	if !offer.IsNormalized() {
		return ledgercrypto.Pedersen{}, ErrOfferNotNormalized
	}
	for _, output := range offer.Outputs {
		if output.ContractAddress != nil && output.Ciphertext != nil {
			return ledgercrypto.Pedersen{}, ErrContractCiphertext
		}
	}
	for _, transient := range offer.Transients {
		if transient.ContractAddress != nil && transient.Ciphertext != nil {
			return ledgercrypto.Pedersen{}, ErrContractCiphertext
		}
	}

	var inputOutput ledgercrypto.Pedersen
	for _, input := range offer.Inputs {
		inputOutput = inputOutput.Add(input.ValueCommitment)
	}
	for _, output := range offer.Outputs {
		inputOutput = inputOutput.Sub(output.ValueCommitment)
	}
	for _, transient := range offer.Transients {
		inputOutput = inputOutput.Add(
			transient.InputValueCommitment.Sub(
				transient.OutputValueCommitment,
			),
		)
	}

	var deltas ledgercrypto.Pedersen
	for _, delta := range offer.Deltas {
		deltas = deltas.Add(ledgercrypto.CommitPedersen(
			deltaTypeFields(delta.TokenType, segment),
			signedAmountScalar(delta.Value),
			ledgercrypto.JubjubScalar{},
		))
	}
	return inputOutput.Sub(deltas), nil
}

func sorted[T any](values []T, compare func(T, T) int) bool {
	for index := 1; index < len(values); index++ {
		if compare(values[index-1], values[index]) > 0 {
			return false
		}
	}
	return true
}

func normalizedDeltas(deltas []Delta) bool {
	for index, delta := range deltas {
		if delta.Value.IsZero() {
			return false
		}
		if index != 0 && bytes.Compare(
			deltas[index-1].TokenType[:],
			delta.TokenType[:],
		) >= 0 {
			return false
		}
	}
	return true
}

func deltaTypeFields(
	tokenType coin.ShieldedTokenType,
	segment uint16,
) []blsfr.Element {
	high, err := ledgercrypto.FieldFromLittleEndian(tokenType[31:])
	if err != nil {
		panic("one-byte token-type chunk must fit the BLS scalar field")
	}
	low, err := ledgercrypto.FieldFromLittleEndian(tokenType[:31])
	if err != nil {
		panic("31-byte token-type chunk must fit the BLS scalar field")
	}
	return []blsfr.Element{high, low, blsfr.NewElement(uint64(segment))}
}

func signedAmountScalar(value SignedAmount) ledgercrypto.JubjubScalar {
	negative := value.High < 0
	low := value.Low
	high := uint64(value.High) // #nosec G115 -- preserves two's-complement bits
	if negative {
		low = ^low + 1
		high = ^high
		if low == 0 {
			high++
		}
	}
	twoTo64 := ledgercrypto.JubjubScalarFromUint64(^uint64(0)).Add(
		ledgercrypto.JubjubScalarFromUint64(1),
	)
	result := ledgercrypto.JubjubScalarFromUint64(high).
		Mul(twoTo64).
		Add(ledgercrypto.JubjubScalarFromUint64(low))
	if negative {
		return result.Neg()
	}
	return result
}

func compareInput(left, right Input) int {
	if result := bytes.Compare(left.Nullifier[:], right.Nullifier[:]); result != 0 {
		return result
	}
	if result := comparePedersen(left.ValueCommitment, right.ValueCommitment); result != 0 {
		return result
	}
	if result := compareContractAddress(left.ContractAddress, right.ContractAddress); result != 0 {
		return result
	}
	leftRoot := left.MerkleTreeRoot.Field()
	rightRoot := right.MerkleTreeRoot.Field()
	if result := leftRoot.Cmp(&rightRoot); result != 0 {
		return result
	}
	return bytes.Compare(left.Proof, right.Proof)
}

func compareOutput(left, right Output) int {
	if result := bytes.Compare(left.CoinCommitment[:], right.CoinCommitment[:]); result != 0 {
		return result
	}
	if result := comparePedersen(left.ValueCommitment, right.ValueCommitment); result != 0 {
		return result
	}
	if result := compareContractAddress(left.ContractAddress, right.ContractAddress); result != 0 {
		return result
	}
	if result := compareCoinCiphertext(left.Ciphertext, right.Ciphertext); result != 0 {
		return result
	}
	return bytes.Compare(left.Proof, right.Proof)
}

func compareTransient(left, right Transient) int {
	if result := bytes.Compare(left.Nullifier[:], right.Nullifier[:]); result != 0 {
		return result
	}
	if result := bytes.Compare(left.CoinCommitment[:], right.CoinCommitment[:]); result != 0 {
		return result
	}
	if result := comparePedersen(
		left.InputValueCommitment,
		right.InputValueCommitment,
	); result != 0 {
		return result
	}
	if result := comparePedersen(
		left.OutputValueCommitment,
		right.OutputValueCommitment,
	); result != 0 {
		return result
	}
	if result := compareContractAddress(left.ContractAddress, right.ContractAddress); result != 0 {
		return result
	}
	if result := compareCoinCiphertext(left.Ciphertext, right.Ciphertext); result != 0 {
		return result
	}
	if result := bytes.Compare(left.InputProof, right.InputProof); result != 0 {
		return result
	}
	return bytes.Compare(left.OutputProof, right.OutputProof)
}

func comparePedersen(left, right ledgercrypto.Pedersen) int {
	leftX, leftY, leftOK := left.Point().Coordinates()
	rightX, rightY, rightOK := right.Point().Coordinates()
	if leftOK != rightOK {
		if leftOK {
			return 1
		}
		return -1
	}
	if !leftOK {
		return 0
	}
	if result := leftX.Cmp(&rightX); result != 0 {
		return result
	}
	return leftY.Cmp(&rightY)
}

func compareContractAddress(left, right *coin.ContractAddress) int {
	if left == nil || right == nil {
		switch {
		case left == nil && right == nil:
			return 0
		case left == nil:
			return -1
		default:
			return 1
		}
	}
	return bytes.Compare(left[:], right[:])
}

func compareCoinCiphertext(left, right *CoinCiphertext) int {
	if left == nil || right == nil {
		switch {
		case left == nil && right == nil:
			return 0
		case left == nil:
			return -1
		default:
			return 1
		}
	}
	if result := compareJubjubPoint(left.challenge, right.challenge); result != 0 {
		return result
	}
	for index := range left.elements {
		if result := left.elements[index].Cmp(&right.elements[index]); result != 0 {
			return result
		}
	}
	return 0
}

func compareJubjubPoint(left, right ledgercrypto.JubjubPoint) int {
	leftX, leftY, leftOK := left.Coordinates()
	rightX, rightY, rightOK := right.Coordinates()
	if leftOK != rightOK {
		if leftOK {
			return 1
		}
		return -1
	}
	if !leftOK {
		return 0
	}
	if result := leftX.Cmp(&rightX); result != 0 {
		return result
	}
	return leftY.Cmp(&rightY)
}
