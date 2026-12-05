// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"errors"
	"fmt"

	"github.com/blinklabs-io/gompact/internal/ledger8/serialize"
	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
)

const (
	architectureVersion = 1
	verifierKeyVersion  = 3
	maxVerifierKeySize  = 50_000
)

var ErrInvalidVerifierKey = errors.New("invalid ledger-8 verifier key")

// Architecture records the standard-library chips configured for a
// ledger-8 circuit.
type Architecture struct {
	Jubjub           bool
	Poseidon         bool
	SHA256           bool
	SHA512           bool
	Keccak256        bool
	SHA3_256         bool
	Blake2b          bool
	Secp256k1        bool
	BLS12381         bool
	Base64           bool
	Automaton        bool
	Pow2RangeColumns uint8
}

// VerifierKey is the processed verifier-key representation stored by ledger
// 8. Commitment-count validation against the configured circuit is performed
// when the architecture is compiled into a verification plan.
type VerifierKey struct {
	Architecture           Architecture
	MaxBitLen              uint8
	PublicInputs           uint32
	K                      uint8
	FixedCommitments       []bls12381.G1Affine
	PermutationCommitments []bls12381.G1Affine
}

// DecodeVerifierKey decodes the canonical processed verifier-key encoding
// used by the ledger-8 transient-crypto crate.
func DecodeVerifierKey(data []byte) (VerifierKey, error) {
	if len(data) > maxVerifierKeySize {
		return VerifierKey{}, fmt.Errorf(
			"%w: processed key has %d bytes, maximum is %d",
			ErrInvalidVerifierKey,
			len(data),
			maxVerifierKeySize,
		)
	}
	reader := serialize.NewReader(data)
	architecture, err := decodeArchitecture(reader)
	if err != nil {
		return VerifierKey{}, err
	}

	maxBitLen, err := reader.Uint8()
	if err != nil {
		return VerifierKey{}, invalidVerifierKey("read maximum bit length", err)
	}
	publicInputs, err := reader.Uint32()
	if err != nil {
		return VerifierKey{}, invalidVerifierKey("read public-input count", err)
	}
	version, err := reader.Uint8()
	if err != nil {
		return VerifierKey{}, invalidVerifierKey("read proof-system version", err)
	}
	if version != verifierKeyVersion {
		return VerifierKey{}, fmt.Errorf(
			"%w: unsupported proof-system version %d",
			ErrInvalidVerifierKey,
			version,
		)
	}
	k, err := reader.Uint8()
	if err != nil {
		return VerifierKey{}, invalidVerifierKey("read circuit size", err)
	}
	if k > ledger8MaxDegree {
		return VerifierKey{}, fmt.Errorf(
			"%w: circuit size %d exceeds ledger-8 maximum %d",
			ErrInvalidVerifierKey,
			k,
			ledger8MaxDegree,
		)
	}

	fixedCount, err := reader.Uint32()
	if err != nil {
		return VerifierKey{}, invalidVerifierKey("read fixed-commitment count", err)
	}
	remainingCommitments := uint64( // #nosec G115 -- Remaining is nonnegative
		reader.Remaining() / pointSize,
	)
	if uint64(fixedCount) > remainingCommitments {
		return VerifierKey{}, fmt.Errorf(
			"%w: fixed commitment count %d exceeds remaining input",
			ErrInvalidVerifierKey,
			fixedCount,
		)
	}
	fixedCommitmentCount := int(fixedCount) // #nosec G115 -- bounded by an int above
	fixedCommitments, err := readCommitments(
		reader,
		fixedCommitmentCount,
		"fixed",
	)
	if err != nil {
		return VerifierKey{}, err
	}
	if reader.Remaining()%pointSize != 0 {
		return VerifierKey{}, fmt.Errorf(
			"%w: permutation commitments occupy %d bytes",
			ErrInvalidVerifierKey,
			reader.Remaining(),
		)
	}
	permutationCommitments, err := readCommitments(
		reader,
		reader.Remaining()/pointSize,
		"permutation",
	)
	if err != nil {
		return VerifierKey{}, err
	}
	if err := reader.Done(); err != nil {
		return VerifierKey{}, invalidVerifierKey("check key boundary", err)
	}

	return VerifierKey{
		Architecture:           architecture,
		MaxBitLen:              maxBitLen,
		PublicInputs:           publicInputs,
		K:                      k,
		FixedCommitments:       fixedCommitments,
		PermutationCommitments: permutationCommitments,
	}, nil
}

func decodeArchitecture(reader *serialize.Reader) (Architecture, error) {
	version, err := reader.Uint32()
	if err != nil {
		return Architecture{}, invalidVerifierKey("read architecture version", err)
	}
	if version != architectureVersion {
		return Architecture{}, fmt.Errorf(
			"%w: unsupported architecture version %d",
			ErrInvalidVerifierKey,
			version,
		)
	}

	values := make([]bool, 11)
	for index := range values {
		values[index], err = reader.Bool()
		if err != nil {
			return Architecture{}, invalidVerifierKey(
				fmt.Sprintf("read architecture flag %d", index),
				err,
			)
		}
	}
	pow2RangeColumns, err := reader.Uint8()
	if err != nil {
		return Architecture{}, invalidVerifierKey("read range-column count", err)
	}

	return Architecture{
		Jubjub:           values[0],
		Poseidon:         values[1],
		SHA256:           values[2],
		SHA512:           values[3],
		Keccak256:        values[4],
		SHA3_256:         values[5],
		Blake2b:          values[6],
		Secp256k1:        values[7],
		BLS12381:         values[8],
		Base64:           values[9],
		Automaton:        values[10],
		Pow2RangeColumns: pow2RangeColumns,
	}, nil
}

func readCommitments(
	reader *serialize.Reader,
	count int,
	kind string,
) ([]bls12381.G1Affine, error) {
	if count > reader.Remaining()/pointSize {
		return nil, fmt.Errorf(
			"%w: %s commitment count %d exceeds remaining input",
			ErrInvalidVerifierKey,
			kind,
			count,
		)
	}
	commitments := make([]bls12381.G1Affine, count)
	for index := range commitments {
		encoded, err := reader.Fixed(pointSize)
		if err != nil {
			return nil, invalidVerifierKey(
				fmt.Sprintf("read %s commitment %d", kind, index),
				err,
			)
		}
		consumed, err := commitments[index].SetBytes(encoded)
		if err != nil || consumed != pointSize {
			if err == nil {
				err = fmt.Errorf("decoded %d of %d bytes", consumed, pointSize)
			}
			return nil, invalidVerifierKey(
				fmt.Sprintf("decode %s commitment %d", kind, index),
				err,
			)
		}
	}
	return commitments, nil
}

func invalidVerifierKey(action string, err error) error {
	return fmt.Errorf("%w: %s: %w", ErrInvalidVerifierKey, action, err)
}
