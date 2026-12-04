// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

// Package proof implements the proof-verification primitives used by the
// Midnight ledger-8 release.
package proof

import (
	"bytes"
	"fmt"
	"hash"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	"golang.org/x/crypto/blake2b"
)

const (
	challengePrefix byte = 0
	commonPrefix    byte = 1
)

var transcriptKey = []byte("Domain separator for transcript")

// Transcript reproduces the midnight-proofs 0.7.1 Blake2b proof transcript.
// It reads prover messages from proof and accumulates common verifier inputs
// without adding them to the proof bytes.
type Transcript struct {
	state hash.Hash
	proof *bytes.Reader
}

// NewTranscript initializes a proof transcript over proof.
func NewTranscript(proof []byte) *Transcript {
	state, err := blake2b.New512(transcriptKey)
	if err != nil {
		panic(fmt.Sprintf("initialize proof transcript: %v", err))
	}
	return &Transcript{
		state: state,
		proof: bytes.NewReader(proof),
	}
}

// CommonUint32 absorbs a verifier-supplied little-endian integer.
func (t *Transcript) CommonUint32(value uint32) {
	encoded := uint32Bytes(value)
	t.absorb(encoded[:])
}

// CommonScalar absorbs a verifier-supplied canonical scalar.
func (t *Transcript) CommonScalar(value *blsfr.Element) {
	encoded := scalarBytes(value)
	t.absorb(encoded[:])
}

// CommonPoint absorbs a verifier-supplied compressed G1 point.
func (t *Transcript) CommonPoint(value *bls12381.G1Affine) {
	encoded := pointBytes(value)
	t.absorb(encoded[:])
}

// ReadUint32 reads and absorbs a prover-supplied little-endian integer.
func (t *Transcript) ReadUint32() (uint32, error) {
	value, encoded, err := readUint32(t.proof)
	if err != nil {
		return 0, err
	}
	t.absorb(encoded)
	return value, nil
}

// ReadScalar reads and absorbs a prover-supplied canonical scalar.
func (t *Transcript) ReadScalar() (blsfr.Element, error) {
	value, encoded, err := readScalar(t.proof)
	if err != nil {
		return blsfr.Element{}, err
	}
	t.absorb(encoded)
	return value, nil
}

// ReadPoint reads and absorbs a prover-supplied compressed G1 point. Point
// decoding includes the curve and prime-subgroup checks used by ledger 8.
func (t *Transcript) ReadPoint() (bls12381.G1Affine, error) {
	value, encoded, err := readPoint(t.proof)
	if err != nil {
		return bls12381.G1Affine{}, err
	}
	t.absorb(encoded)
	return value, nil
}

// SqueezeChallenge derives the next scalar challenge. The Blake2b digest is
// interpreted as a 512-bit little-endian integer reduced into the BLS scalar
// field, matching ff::FromUniformBytes.
func (t *Transcript) SqueezeChallenge() blsfr.Element {
	_, _ = t.state.Write([]byte{challengePrefix})
	digest := t.state.Sum(nil)
	reverse(digest)
	var challenge blsfr.Element
	challenge.SetBytes(digest)
	return challenge
}

// AssertEmpty rejects proof encodings with unconsumed trailing bytes.
func (t *Transcript) AssertEmpty() error {
	if t.proof.Len() != 0 {
		return fmt.Errorf("proof has %d trailing bytes", t.proof.Len())
	}
	return nil
}

// Remaining returns the number of unread proof bytes.
func (t *Transcript) Remaining() int {
	return t.proof.Len()
}

func (t *Transcript) absorb(value []byte) {
	_, _ = t.state.Write([]byte{commonPrefix})
	_, _ = t.state.Write(value)
}
