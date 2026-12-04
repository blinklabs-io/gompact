// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"errors"
	"fmt"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

var ErrInvalidOpeningQueries = errors.New(
	"invalid ledger-8 opening queries",
)

// PolynomialQuery identifies a polynomial column and domain rotation.
type PolynomialQuery struct {
	Column   int
	Rotation int32
}

// OpeningPlanConfig describes circuit-dependent advice and fixed queries.
// NewOpeningPlan validates and snapshots its slices.
type OpeningPlanConfig struct {
	AdviceQueries    []PolynomialQuery
	FixedQueries     []PolynomialQuery
	FixedCommitments []bls12381.G1Affine
}

// OpeningPlan is an immutable circuit-opening plan.
type OpeningPlan struct {
	valid            bool
	adviceQueries    []PolynomialQuery
	fixedQueries     []PolynomialQuery
	fixedCommitments []bls12381.G1Affine
}

// NewOpeningPlan validates and snapshots a circuit-opening plan.
func NewOpeningPlan(config OpeningPlanConfig) (OpeningPlan, error) {
	for index, query := range config.AdviceQueries {
		if query.Column < 0 {
			return OpeningPlan{}, openingQueryError(
				fmt.Sprintf("advice query %d has a negative column", index),
			)
		}
	}
	for index, query := range config.FixedQueries {
		if query.Column < 0 || query.Column >= len(config.FixedCommitments) {
			return OpeningPlan{}, openingQueryError(
				fmt.Sprintf("fixed query %d has an invalid column", index),
			)
		}
	}
	return OpeningPlan{
		valid: true,
		adviceQueries: append(
			[]PolynomialQuery(nil),
			config.AdviceQueries...),
		fixedQueries: append(
			[]PolynomialQuery(nil),
			config.FixedQueries...),
		fixedCommitments: append(
			[]bls12381.G1Affine(nil),
			config.FixedCommitments...),
	}, nil
}

// AssembleOpeningQueries interleaves each proof's circuit and argument
// queries, then appends the fixed, common-permutation, and vanishing queries
// consumed by the ledger-8 KZG multi-opening verifier. Inputs are borrowed for
// the duration of the call; returned circuit commitments own their point data.
func AssembleOpeningQueries(
	plan OpeningPlan,
	shape ProofShape,
	domain *EvaluationDomain,
	inputs []ProofInputs,
	trace *ProofTrace,
	instanceEvaluations [][]blsfr.Element,
	permutation PermutationArgument,
	lookup LookupArgument,
	trash TrashArgument,
	algebraic AlgebraicConstraints,
) ([]VerifierQuery, error) {
	proofs, committedColumns, err := validateOpeningInputs(
		plan,
		shape,
		domain,
		inputs,
		trace,
		instanceEvaluations,
		permutation,
		lookup,
		trash,
	)
	if err != nil {
		return nil, err
	}
	if len(algebraic.VanishingQueries) != 2 {
		return nil, openingQueryError("invalid vanishing query count")
	}

	queries := make([]VerifierQuery, 0, openingQueryCapacity(
		shape,
		committedColumns,
		proofs,
		permutation,
		lookup,
		trash,
		algebraic,
	))
	for proofIndex := range inputs {
		instanceCommitments := commitmentsFromPoints(
			inputs[proofIndex].Committed,
		)
		adviceEvaluations := make(
			[]blsfr.Element,
			len(trace.AdviceEvaluations[proofIndex]),
		)
		copy(adviceEvaluations, trace.AdviceEvaluations[proofIndex])
		adviceCommitments := commitmentsFromPoints(
			trace.AdviceCommitments[proofIndex],
		)
		for queryIndex, query := range shape.instanceQueries {
			if query.Column >= committedColumns {
				continue
			}
			queries = append(queries, NewVerifierQuery(
				domain.Rotate(trace.X, query.Rotation),
				instanceCommitments[query.Column],
				instanceEvaluations[proofIndex][queryIndex],
			))
		}
		for queryIndex, query := range plan.adviceQueries {
			queries = append(queries, NewVerifierQuery(
				domain.Rotate(trace.X, query.Rotation),
				adviceCommitments[query.Column],
				adviceEvaluations[queryIndex],
			))
		}
		queries = append(queries, permutation.ProofQueries[proofIndex]...)
		queries = append(queries, lookup.ProofQueries[proofIndex]...)
		queries = append(queries, trash.ProofQueries[proofIndex]...)
	}

	fixedCommitments := commitmentsFromPoints(plan.fixedCommitments)
	for queryIndex, query := range plan.fixedQueries {
		queries = append(queries, NewVerifierQuery(
			domain.Rotate(trace.X, query.Rotation),
			fixedCommitments[query.Column],
			trace.FixedEvaluations[queryIndex],
		))
	}
	queries = append(queries, permutation.CommonQueries...)
	queries = append(queries, algebraic.VanishingQueries...)
	return queries, nil
}

func validateOpeningInputs(
	plan OpeningPlan,
	shape ProofShape,
	domain *EvaluationDomain,
	inputs []ProofInputs,
	trace *ProofTrace,
	instanceEvaluations [][]blsfr.Element,
	permutation PermutationArgument,
	lookup LookupArgument,
	trash TrashArgument,
) (int, int, error) {
	if !plan.valid || !shape.valid {
		return 0, 0, openingQueryError("uninitialized plan")
	}
	quotientDegree := uint64(
		shape.quotientDegree,
	) // #nosec G115 -- shape is validated
	if domain == nil || domain.n == 0 ||
		domain.quotientPolyDegree != quotientDegree {
		return 0, 0, openingQueryError("incompatible evaluation domain")
	}
	proofs := len(inputs)
	if proofs == 0 || trace == nil ||
		len(trace.AdviceCommitments) != proofs ||
		len(trace.AdviceEvaluations) != proofs ||
		len(instanceEvaluations) != proofs ||
		len(permutation.ProofQueries) != proofs ||
		len(lookup.ProofQueries) != proofs ||
		len(trash.ProofQueries) != proofs {
		return 0, 0, openingQueryError("inconsistent proof counts")
	}
	if len(plan.adviceQueries) != shape.adviceQueries ||
		len(plan.fixedQueries) != shape.fixedQueries ||
		len(trace.FixedEvaluations) != len(plan.fixedQueries) {
		return 0, 0, openingQueryError("inconsistent circuit query counts")
	}

	committedColumns := len(inputs[0].Committed)
	for proofIndex, input := range inputs {
		if len(input.Committed) != committedColumns ||
			len(input.Committed)+len(input.Values) != shape.instanceColumns ||
			len(
				instanceEvaluations[proofIndex],
			) != len(
				shape.instanceQueries,
			) ||
			len(
				trace.AdviceCommitments[proofIndex],
			) != len(
				shape.advicePhases,
			) ||
			len(
				trace.AdviceEvaluations[proofIndex],
			) != len(
				plan.adviceQueries,
			) {
			return 0, 0, openingQueryError(
				fmt.Sprintf(
					"proof %d has inconsistent circuit data",
					proofIndex,
				),
			)
		}
	}
	for index, query := range plan.adviceQueries {
		if query.Column >= len(shape.advicePhases) {
			return 0, 0, openingQueryError(
				fmt.Sprintf("advice query %d has an invalid column", index),
			)
		}
	}
	return proofs, committedColumns, nil
}

func openingQueryCapacity(
	shape ProofShape,
	committedColumns int,
	proofs int,
	permutation PermutationArgument,
	lookup LookupArgument,
	trash TrashArgument,
	algebraic AlgebraicConstraints,
) int {
	instanceQueries := len(shape.instanceQueries)
	for _, query := range shape.instanceQueries {
		if query.Column >= committedColumns {
			instanceQueries--
		}
	}
	total := proofs*(instanceQueries+shape.adviceQueries) + shape.fixedQueries +
		len(permutation.CommonQueries) + len(algebraic.VanishingQueries)
	for proofIndex := range permutation.ProofQueries {
		total += len(permutation.ProofQueries[proofIndex])
		total += len(lookup.ProofQueries[proofIndex])
		total += len(trash.ProofQueries[proofIndex])
	}
	return total
}

func commitmentsFromPoints(points []bls12381.G1Affine) []*Commitment {
	commitments := make([]*Commitment, len(points))
	for index := range points {
		commitments[index] = NewCommitment(points[index])
	}
	return commitments
}

func openingQueryError(message string) error {
	return fmt.Errorf("%w: %s", ErrInvalidOpeningQueries, message)
}
