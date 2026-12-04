// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"errors"
	"fmt"

	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

var ErrInvalidAlgebraicConstraints = errors.New(
	"invalid ledger-8 algebraic constraints",
)

// AlgebraicConstraints contains the ordered constraint evaluations and their
// vanishing-polynomial opening queries. Both returned slices own their storage.
type AlgebraicConstraints struct {
	Evaluations      []blsfr.Element
	VanishingQueries []VerifierQuery
}

// PrepareAlgebraicConstraints orders each proof's gate, permutation, lookup,
// and trash constraints, then prepares the vanishing argument for the complete
// sequence. Input matrices are borrowed only for the duration of the call.
func PrepareAlgebraicConstraints(
	domain *EvaluationDomain,
	trace *ProofTrace,
	gateConstraints [][]blsfr.Element,
	permutationConstraints [][]blsfr.Element,
	lookupConstraints [][]blsfr.Element,
	trashConstraints [][]blsfr.Element,
) (AlgebraicConstraints, error) {
	proofs := len(gateConstraints)
	if proofs == 0 || len(permutationConstraints) != proofs ||
		len(lookupConstraints) != proofs || len(trashConstraints) != proofs {
		return AlgebraicConstraints{}, fmt.Errorf(
			"%w: inconsistent proof counts",
			ErrInvalidAlgebraicConstraints,
		)
	}

	total := 0
	for proofIndex := range gateConstraints {
		total += len(gateConstraints[proofIndex])
		total += len(permutationConstraints[proofIndex])
		total += len(lookupConstraints[proofIndex])
		total += len(trashConstraints[proofIndex])
	}
	evaluations := make([]blsfr.Element, 0, total)
	for proofIndex := range gateConstraints {
		evaluations = append(evaluations, gateConstraints[proofIndex]...)
		evaluations = append(
			evaluations,
			permutationConstraints[proofIndex]...,
		)
		evaluations = append(evaluations, lookupConstraints[proofIndex]...)
		evaluations = append(evaluations, trashConstraints[proofIndex]...)
	}
	queries, err := PrepareVanishingQueries(domain, trace, evaluations)
	if err != nil {
		return AlgebraicConstraints{}, fmt.Errorf(
			"%w: %w",
			ErrInvalidAlgebraicConstraints,
			err,
		)
	}
	return AlgebraicConstraints{
		Evaluations:      evaluations,
		VanishingQueries: queries,
	}, nil
}
