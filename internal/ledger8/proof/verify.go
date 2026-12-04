// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"errors"
	"fmt"

	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

var ErrInvalidProofVerification = errors.New(
	"invalid ledger-8 proof verification",
)

// PreparedProof contains the KZG accumulator for one proof encoding and the
// next proof challenge used to combine independently prepared proofs.
type PreparedProof struct {
	Accumulator DualMSM
	Summary     blsfr.Element
}

// PrepareProof consumes a complete proof using an immutable verification
// plan. It returns the final KZG accumulator without performing its pairing
// check, allowing callers to batch independently prepared proofs.
func PrepareProof(
	plan VerificationPlan,
	vkRepresentation blsfr.Element,
	inputs []ProofInputs,
	proof []byte,
) (PreparedProof, error) {
	if !plan.valid {
		return PreparedProof{}, proofVerificationError(
			"uninitialized verification plan",
		)
	}
	if err := validateProofPublicInputs(plan, inputs); err != nil {
		return PreparedProof{}, err
	}

	trace, transcript, err := ParseProofTrace(
		plan.shape,
		vkRepresentation,
		inputs,
		proof,
	)
	if err != nil {
		return PreparedProof{}, proofVerificationWrap(err)
	}
	instanceEvaluations, err := EvaluateInstanceQueries(
		plan.shape,
		&plan.domain,
		inputs,
		&trace,
	)
	if err != nil {
		return PreparedProof{}, proofVerificationWrap(err)
	}
	gateConstraints, err := EvaluateGateArgument(
		plan.gates,
		&trace,
		instanceEvaluations,
	)
	if err != nil {
		return PreparedProof{}, proofVerificationWrap(err)
	}
	permutation, err := EvaluatePermutationArgument(
		plan.permutation,
		&plan.domain,
		&trace,
		instanceEvaluations,
	)
	if err != nil {
		return PreparedProof{}, proofVerificationWrap(err)
	}
	lookups, err := EvaluateLookupArgument(
		plan.lookups,
		&plan.domain,
		&trace,
		instanceEvaluations,
	)
	if err != nil {
		return PreparedProof{}, proofVerificationWrap(err)
	}
	trash, err := EvaluateTrashArgument(
		plan.trash,
		&trace,
		instanceEvaluations,
	)
	if err != nil {
		return PreparedProof{}, proofVerificationWrap(err)
	}
	algebraic, err := PrepareAlgebraicConstraints(
		&plan.domain,
		&trace,
		gateConstraints,
		permutation.Constraints,
		lookups.Constraints,
		trash.Constraints,
	)
	if err != nil {
		return PreparedProof{}, proofVerificationWrap(err)
	}
	queries, err := AssembleOpeningQueries(
		plan.opening,
		plan.shape,
		&plan.domain,
		inputs,
		&trace,
		instanceEvaluations,
		permutation,
		lookups,
		trash,
		algebraic,
	)
	if err != nil {
		return PreparedProof{}, proofVerificationWrap(err)
	}
	accumulator, err := PrepareOpening(queries, transcript)
	if err != nil {
		return PreparedProof{}, proofVerificationWrap(err)
	}
	summary := transcript.SqueezeChallenge()
	if err := transcript.AssertEmpty(); err != nil {
		return PreparedProof{}, proofVerificationWrap(err)
	}
	return PreparedProof{
		Accumulator: accumulator,
		Summary:     summary,
	}, nil
}

// VerifyProof prepares one proof and performs its final KZG pairing check.
func VerifyProof(
	plan VerificationPlan,
	vkRepresentation blsfr.Element,
	inputs []ProofInputs,
	proof []byte,
	params *VerifierParams,
) (bool, error) {
	prepared, err := PrepareProof(
		plan,
		vkRepresentation,
		inputs,
		proof,
	)
	if err != nil {
		return false, err
	}
	valid, err := prepared.Accumulator.Check(params)
	if err != nil {
		return false, proofVerificationWrap(err)
	}
	return valid, nil
}

func validateProofPublicInputs(
	plan VerificationPlan,
	inputs []ProofInputs,
) error {
	if len(inputs) == 0 {
		return proofVerificationError("no proof inputs")
	}
	for proofIndex, input := range inputs {
		values := uint64(0)
		for _, column := range input.Values {
			values += uint64(
				len(column),
			) // #nosec G115 -- slice length is nonnegative
		}
		if values != uint64(plan.publicInputs) {
			return proofVerificationError(fmt.Sprintf(
				"proof %d has %d public inputs, want %d",
				proofIndex,
				values,
				plan.publicInputs,
			))
		}
	}
	return nil
}

func proofVerificationWrap(err error) error {
	return fmt.Errorf("%w: %w", ErrInvalidProofVerification, err)
}

func proofVerificationError(message string) error {
	return fmt.Errorf("%w: %s", ErrInvalidProofVerification, message)
}
