// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

// Package crypto implements ledger-8 cryptographic primitives.
package crypto

import (
	"encoding/binary"
	"errors"

	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

const (
	poseidonWidth         = 3
	poseidonFullRounds    = 8
	poseidonPartialRounds = 60
)

func fieldElement(limb0, limb1, limb2, limb3 uint64) blsfr.Element {
	var encoded [blsfr.Bytes]byte
	binary.BigEndian.PutUint64(encoded[24:32], limb0)
	binary.BigEndian.PutUint64(encoded[16:24], limb1)
	binary.BigEndian.PutUint64(encoded[8:16], limb2)
	binary.BigEndian.PutUint64(encoded[0:8], limb3)
	var result blsfr.Element
	if err := result.SetBytesCanonical(encoded[:]); err != nil {
		panic("invalid generated Poseidon field constant")
	}
	return result
}

// PoseidonHash applies Midnight's fixed-length Poseidon hash to inputs.
func PoseidonHash(inputs ...blsfr.Element) blsfr.Element {
	inputLength := uint64(len(inputs)) // #nosec G115 -- slice length fits uint64
	state := [poseidonWidth]blsfr.Element{
		{},
		{},
		blsfr.NewElement(inputLength),
	}
	for offset := 0; offset < len(inputs); offset += poseidonWidth - 1 {
		end := min(offset+poseidonWidth-1, len(inputs))
		for index := offset; index < end; index++ {
			state[index-offset].Add(
				&state[index-offset],
				&inputs[index],
			)
		}
		poseidonPermutation(&state)
	}
	return state[0]
}

// PoseidonHash2 applies Midnight's fixed-length Poseidon hash to two BLS
// scalar-field elements.
func PoseidonHash2(left, right blsfr.Element) blsfr.Element {
	return PoseidonHash(left, right)
}

// PoseidonSponge implements Midnight's unbounded Poseidon sponge. Its zero
// value is ready for use.
type PoseidonSponge struct {
	state           [poseidonWidth]blsfr.Element
	queue           []blsfr.Element
	squeezePosition int
	initialized     bool
}

func (sponge *PoseidonSponge) initialize() {
	if sponge.initialized {
		return
	}
	sponge.state[poseidonWidth-1] = fieldElement(0, 1, 0, 0)
	sponge.initialized = true
}

// Absorb queues field elements for the next squeeze.
func (sponge *PoseidonSponge) Absorb(inputs ...blsfr.Element) {
	sponge.initialize()
	sponge.queue = append(sponge.queue, inputs...)
	sponge.squeezePosition = 0
}

// Squeeze returns the next sponge output.
func (sponge *PoseidonSponge) Squeeze() blsfr.Element {
	sponge.initialize()
	if sponge.squeezePosition > 0 {
		result := sponge.state[sponge.squeezePosition%(poseidonWidth-1)]
		sponge.squeezePosition = (sponge.squeezePosition + 1) %
			(poseidonWidth - 1)
		return result
	}

	padding := blsfr.NewElement(uint64(len(sponge.queue)))
	sponge.queue = append(sponge.queue, padding)
	for offset := 0; offset < len(sponge.queue); offset += poseidonWidth - 1 {
		end := min(offset+poseidonWidth-1, len(sponge.queue))
		for index := offset; index < end; index++ {
			sponge.state[index-offset].Add(
				&sponge.state[index-offset],
				&sponge.queue[index],
			)
		}
		poseidonPermutation(&sponge.state)
	}
	sponge.queue = sponge.queue[:0]
	sponge.squeezePosition = 1
	return sponge.state[0]
}

func poseidonPermutation(state *[poseidonWidth]blsfr.Element) {
	for i := range state {
		state[i].Add(&state[i], &poseidonRoundConstants[0][i])
	}
	for round := 0; round < poseidonFullRounds+poseidonPartialRounds; round++ {
		full := round < poseidonFullRounds/2 ||
			round >= poseidonFullRounds/2+poseidonPartialRounds
		if full {
			for i := range state {
				poseidonSBox(&state[i])
			}
		} else {
			poseidonSBox(&state[poseidonWidth-1])
		}
		var next [poseidonWidth]blsfr.Element
		if round+1 < len(poseidonRoundConstants) {
			next = poseidonRoundConstants[round+1]
		}
		for i := range next {
			for j := range state {
				var product blsfr.Element
				product.Mul(&poseidonMDS[i][j], &state[j])
				next[i].Add(&next[i], &product)
			}
		}
		*state = next
	}
}

func poseidonSBox(value *blsfr.Element) {
	var square, fourth blsfr.Element
	square.Square(value)
	fourth.Square(&square)
	value.Mul(&fourth, value)
}

// PoseidonMDSMatrix returns Midnight's BLS scalar-field MDS matrix. The
// returned array is a copy and may be modified by the caller.
func PoseidonMDSMatrix() [poseidonWidth][poseidonWidth]blsfr.Element {
	return poseidonMDS
}

// FieldFromLittleEndian decodes a canonical little-endian BLS scalar.
func FieldFromLittleEndian(data []byte) (blsfr.Element, error) {
	if len(data) > blsfr.Bytes {
		return blsfr.Element{}, errors.New("bls scalar encoding exceeds 32 bytes")
	}
	var encoded [blsfr.Bytes]byte
	for i, value := range data {
		encoded[len(encoded)-1-i] = value
	}
	var result blsfr.Element
	err := result.SetBytesCanonical(encoded[:])
	return result, err
}

// FieldLittleEndian returns the canonical little-endian scalar encoding with
// trailing zero bytes removed.
func FieldLittleEndian(value blsfr.Element) []byte {
	encoded := value.Bytes()
	result := make([]byte, len(encoded))
	for i := range encoded {
		result[i] = encoded[len(encoded)-1-i]
	}
	for len(result) > 0 && result[len(result)-1] == 0 {
		result = result[:len(result)-1]
	}
	return result
}

// DegradePersistentHash maps a 32-byte persistent hash into the transient
// field representation used by Midnight Merkle-tree leaves.
func DegradePersistentHash(hash [32]byte) blsfr.Element {
	result, err := FieldFromLittleEndian(hash[:31])
	if err != nil {
		panic("31-byte persistent hash chunk must fit the BLS scalar field")
	}
	return result
}

// UpgradeTransientHash maps a transient field hash into Midnight's 32-byte
// persistent representation. Ledger 8 stores the low 31 little-endian bytes
// and leaves the final byte zero.
func UpgradeTransientHash(value blsfr.Element) [32]byte {
	encoded := FieldLittleEndian(value)
	var result [32]byte
	copy(result[:31], encoded[:min(len(encoded), 31)])
	return result
}
