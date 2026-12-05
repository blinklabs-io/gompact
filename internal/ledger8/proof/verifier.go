// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"fmt"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

// Verifier owns the immutable ledger-8 verification plan reconstructed from a
// processed verifier key.
type Verifier struct {
	plan VerificationPlan
}

// BatchProof contains one ledger-8 proof and its flat public statement.
type BatchProof struct {
	Verifier  Verifier
	Statement []blsfr.Element
	Proof     []byte
}

// NewVerifier decodes a processed ledger-8 verifier key and reconstructs the
// exact standard-library circuit described by its architecture.
func NewVerifier(processedKey []byte) (Verifier, error) {
	key, err := DecodeVerifierKey(processedKey)
	if err != nil {
		return Verifier{}, err
	}
	metadata, err := BuildCircuitMetadata(key.Architecture)
	if err != nil {
		return Verifier{}, fmt.Errorf(
			"build ledger-8 verifier circuit: %w",
			err,
		)
	}
	plan, err := CompileVerificationPlan(key, metadata)
	if err != nil {
		return Verifier{}, fmt.Errorf(
			"compile ledger-8 verifier: %w",
			err,
		)
	}
	return Verifier{plan: plan}, nil
}

// Prepare verifies the proof structure and algebraic constraints and returns
// its KZG accumulator without performing the final pairing check.
func (v Verifier) Prepare(
	statement []blsfr.Element,
	proof []byte,
) (PreparedProof, error) {
	return PrepareProof(
		v.plan,
		v.plan.vkRepr,
		ledger8ProofInputs(statement),
		proof,
	)
}

// Verify checks one proof against its flat ledger-8 public statement.
func (v Verifier) Verify(
	statement []blsfr.Element,
	proof []byte,
) (bool, error) {
	prepared, err := v.Prepare(statement, proof)
	if err != nil {
		return false, err
	}
	params := Ledger8VerifierParams()
	valid, err := prepared.Accumulator.Check(&params)
	if err != nil {
		return false, proofVerificationWrap(err)
	}
	return valid, nil
}

// VerifyBatch prepares independently keyed ledger-8 proofs, combines their
// KZG accumulators with the ledger-8 batch challenge, and performs one pairing
// check.
func VerifyBatch(proofs []BatchProof) (bool, error) {
	accumulators := make([]DualMSM, len(proofs))
	summaries := make([]blsfr.Element, len(proofs))
	for index := range proofs {
		prepared, err := proofs[index].Verifier.Prepare(
			proofs[index].Statement,
			proofs[index].Proof,
		)
		if err != nil {
			return false, fmt.Errorf(
				"prepare ledger-8 proof %d: %w",
				index,
				err,
			)
		}
		accumulators[index] = prepared.Accumulator
		summaries[index] = prepared.Summary
	}
	params := Ledger8VerifierParams()
	valid, err := BatchCheck(accumulators, summaries, &params)
	if err != nil {
		return false, proofVerificationWrap(err)
	}
	return valid, nil
}

func ledger8ProofInputs(statement []blsfr.Element) []ProofInputs {
	var committed bls12381.G1Affine
	committed.SetInfinity()
	return []ProofInputs{{
		Committed: []bls12381.G1Affine{committed},
		Values:    [][]blsfr.Element{statement},
	}}
}
