// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"errors"
	"fmt"
	"math"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

var ErrInvalidPermutationArgument = errors.New(
	"invalid ledger-8 permutation argument",
)

// PolynomialColumnKind identifies the evaluation list containing a
// permutation column.
type PolynomialColumnKind uint8

const (
	AdviceColumn PolynomialColumnKind = iota
	FixedColumn
	InstanceColumn
)

// PermutationColumn identifies a current-rotation column evaluation.
type PermutationColumn struct {
	Kind       PolynomialColumnKind
	Evaluation int
}

// PermutationPlanConfig describes the circuit-dependent permutation argument.
type PermutationPlanConfig struct {
	Degree          int
	BlindingFactors int
	Columns         []PermutationColumn
	Commitments     []bls12381.G1Affine
}

// PermutationPlan is an immutable permutation verification plan.
type PermutationPlan struct {
	valid           bool
	degree          int
	blindingFactors int
	columns         []PermutationColumn
	commitments     []bls12381.G1Affine
	columnsPerSet   int
	permutationSets int
}

// NewPermutationPlan validates and snapshots a permutation plan.
func NewPermutationPlan(config PermutationPlanConfig) (PermutationPlan, error) {
	if config.Degree < 3 {
		return PermutationPlan{}, fmt.Errorf(
			"%w: constraint-system degree %d is below 3",
			ErrInvalidPermutationArgument,
			config.Degree,
		)
	}
	if config.BlindingFactors < 0 || config.BlindingFactors >= math.MaxInt32 {
		return PermutationPlan{}, fmt.Errorf(
			"%w: invalid blinding-factor count %d",
			ErrInvalidPermutationArgument,
			config.BlindingFactors,
		)
	}
	if len(config.Commitments) != len(config.Columns) {
		return PermutationPlan{}, fmt.Errorf(
			"%w: %d columns and %d commitments",
			ErrInvalidPermutationArgument,
			len(config.Columns),
			len(config.Commitments),
		)
	}
	for index, column := range config.Columns {
		if column.Kind > InstanceColumn || column.Evaluation < 0 {
			return PermutationPlan{}, fmt.Errorf(
				"%w: invalid column %d",
				ErrInvalidPermutationArgument,
				index,
			)
		}
	}
	columnsPerSet := config.Degree - 2
	sets := 0
	if len(config.Columns) > 0 {
		sets = (len(config.Columns) + columnsPerSet - 1) / columnsPerSet
	}
	return PermutationPlan{
		valid:           true,
		degree:          config.Degree,
		blindingFactors: config.BlindingFactors,
		columns:         append([]PermutationColumn(nil), config.Columns...),
		commitments: append(
			[]bls12381.G1Affine(nil),
			config.Commitments...),
		columnsPerSet:   columnsPerSet,
		permutationSets: sets,
	}, nil
}

// PermutationArgument contains constraint evaluations and polynomial-opening
// queries grouped by proof, followed by the common permutation queries.
// Queries retains the complete flattened order for callers that do not need
// to interleave other proof arguments.
type PermutationArgument struct {
	Constraints   [][]blsfr.Element
	ProofQueries  [][]VerifierQuery
	CommonQueries []VerifierQuery
	Queries       []VerifierQuery
}

// EvaluatePermutationArgument derives the permutation constraints and opening
// queries from a decoded proof trace.
func EvaluatePermutationArgument(
	plan PermutationPlan,
	domain *EvaluationDomain,
	trace *ProofTrace,
	instanceEvaluations [][]blsfr.Element,
) (PermutationArgument, error) {
	if !plan.valid {
		return PermutationArgument{}, permutationError("uninitialized plan")
	}
	quotientDegree := uint64(plan.degree - 1) // #nosec G115 -- degree is validated
	if domain == nil || domain.n == 0 ||
		domain.quotientPolyDegree != quotientDegree {
		return PermutationArgument{}, permutationError(
			"incompatible evaluation domain",
		)
	}
	blindingRows := uint64(
		plan.blindingFactors + 1,
	) // #nosec G115 -- count is validated
	if blindingRows >= domain.n {
		return PermutationArgument{}, permutationError(
			"blinding factors consume the domain",
		)
	}
	if trace == nil || len(trace.Permutations) == 0 ||
		len(trace.Permutations) != len(trace.AdviceEvaluations) ||
		len(trace.Permutations) != len(instanceEvaluations) {
		return PermutationArgument{}, permutationError("invalid proof count")
	}
	if len(trace.PermutationValues) != len(plan.columns) {
		return PermutationArgument{}, permutationError(
			"invalid common evaluation count",
		)
	}

	rotations := make([]int32, plan.blindingFactors+2)
	for index := range rotations {
		rotations[index] = int32(
			index - plan.blindingFactors - 1,
		) // #nosec G115 -- validated above
	}
	lagrange := domain.EvaluateLagrange(trace.X, rotations)
	lLast := lagrange[0]
	var lBlind blsfr.Element
	for index := 1; index <= plan.blindingFactors; index++ {
		lBlind.Add(&lBlind, &lagrange[index])
	}
	l0 := lagrange[len(lagrange)-1]
	var boundary, one blsfr.Element
	boundary.Add(&lLast, &lBlind)
	one.SetOne()
	boundary.Sub(&one, &boundary)
	delta := permutationDelta()

	result := PermutationArgument{
		Constraints:  make([][]blsfr.Element, len(trace.Permutations)),
		ProofQueries: make([][]VerifierQuery, len(trace.Permutations)),
	}
	productCommitments := make([][]*Commitment, len(trace.Permutations))
	for proofIndex, sets := range trace.Permutations {
		if len(sets) != plan.permutationSets {
			return PermutationArgument{}, permutationError(
				fmt.Sprintf("proof %d has an invalid set count", proofIndex),
			)
		}
		for setIndex := range sets {
			shouldHaveLast := setIndex+1 < len(sets)
			if sets[setIndex].HasLastEvaluation != shouldHaveLast {
				return PermutationArgument{}, permutationError(
					fmt.Sprintf(
						"proof %d set %d has invalid last evaluation",
						proofIndex,
						setIndex,
					),
				)
			}
		}
		constraints, err := evaluatePermutationConstraints(
			plan,
			trace,
			proofIndex,
			instanceEvaluations[proofIndex],
			l0,
			lLast,
			boundary,
			delta,
		)
		if err != nil {
			return PermutationArgument{}, err
		}
		result.Constraints[proofIndex] = constraints

		productCommitments[proofIndex] = make([]*Commitment, len(sets))
		for setIndex := range sets {
			commitment := NewCommitment(sets[setIndex].ProductCommitment)
			productCommitments[proofIndex][setIndex] = commitment
			result.ProofQueries[proofIndex] = append(
				result.ProofQueries[proofIndex],
				NewVerifierQuery(
					trace.X,
					commitment,
					sets[setIndex].ProductEvaluation,
				),
				NewVerifierQuery(
					domain.Rotate(trace.X, 1),
					commitment,
					sets[setIndex].ProductNextEvaluation,
				),
			)
		}
		xLast := domain.Rotate(
			trace.X,
			-int32(plan.blindingFactors+1),
		) // #nosec G115 -- validated above
		for setIndex := len(sets) - 2; setIndex >= 0; setIndex-- {
			result.ProofQueries[proofIndex] = append(
				result.ProofQueries[proofIndex],
				NewVerifierQuery(
					xLast,
					productCommitments[proofIndex][setIndex],
					sets[setIndex].ProductLastEvaluation,
				),
			)
		}
		result.Queries = append(
			result.Queries,
			result.ProofQueries[proofIndex]...)
	}
	for index := range plan.commitments {
		result.CommonQueries = append(result.CommonQueries, NewVerifierQuery(
			trace.X,
			NewCommitment(plan.commitments[index]),
			trace.PermutationValues[index],
		))
	}
	result.Queries = append(result.Queries, result.CommonQueries...)
	return result, nil
}

func evaluatePermutationConstraints(
	plan PermutationPlan,
	trace *ProofTrace,
	proofIndex int,
	instanceEvaluations []blsfr.Element,
	l0 blsfr.Element,
	lLast blsfr.Element,
	boundary blsfr.Element,
	delta blsfr.Element,
) ([]blsfr.Element, error) {
	sets := trace.Permutations[proofIndex]
	if len(sets) == 0 {
		return nil, nil
	}
	constraints := make([]blsfr.Element, 0, 1+2*len(sets))
	var first, one blsfr.Element
	one.SetOne()
	first.Sub(&one, &sets[0].ProductEvaluation)
	first.Mul(&first, &l0)
	constraints = append(constraints, first)

	lastSet := sets[len(sets)-1]
	var last, squared blsfr.Element
	squared.Square(&lastSet.ProductEvaluation)
	last.Sub(&squared, &lastSet.ProductEvaluation)
	last.Mul(&last, &lLast)
	constraints = append(constraints, last)
	for setIndex := 1; setIndex < len(sets); setIndex++ {
		var bridge blsfr.Element
		bridge.Sub(
			&sets[setIndex].ProductEvaluation,
			&sets[setIndex-1].ProductLastEvaluation,
		)
		bridge.Mul(&bridge, &l0)
		constraints = append(constraints, bridge)
	}

	for setIndex, set := range sets {
		start := setIndex * plan.columnsPerSet
		end := min(start+plan.columnsPerSet, len(plan.columns))
		var left, right blsfr.Element
		left = set.ProductNextEvaluation
		right = set.ProductEvaluation
		currentDelta := powScalar(
			delta,
			uint64(start),
		) // #nosec G115 -- start is nonnegative
		currentDelta.Mul(&currentDelta, &trace.Beta)
		currentDelta.Mul(&currentDelta, &trace.X)
		for columnIndex := start; columnIndex < end; columnIndex++ {
			value, err := permutationColumnValue(
				plan.columns[columnIndex],
				trace,
				proofIndex,
				instanceEvaluations,
			)
			if err != nil {
				return nil, err
			}
			var leftFactor, permuted, rightFactor blsfr.Element
			permuted.Mul(&trace.Beta, &trace.PermutationValues[columnIndex])
			leftFactor.Add(&value, &permuted)
			leftFactor.Add(&leftFactor, &trace.Gamma)
			left.Mul(&left, &leftFactor)
			rightFactor.Add(&value, &currentDelta)
			rightFactor.Add(&rightFactor, &trace.Gamma)
			right.Mul(&right, &rightFactor)
			currentDelta.Mul(&currentDelta, &delta)
		}
		var recurrence blsfr.Element
		recurrence.Sub(&left, &right)
		recurrence.Mul(&recurrence, &boundary)
		constraints = append(constraints, recurrence)
	}
	return constraints, nil
}

func permutationColumnValue(
	column PermutationColumn,
	trace *ProofTrace,
	proofIndex int,
	instanceEvaluations []blsfr.Element,
) (blsfr.Element, error) {
	var values []blsfr.Element
	switch column.Kind {
	case AdviceColumn:
		values = trace.AdviceEvaluations[proofIndex]
	case FixedColumn:
		values = trace.FixedEvaluations
	case InstanceColumn:
		values = instanceEvaluations
	default:
		return blsfr.Element{}, permutationError("unknown column kind")
	}
	if column.Evaluation >= len(values) {
		return blsfr.Element{}, permutationError(
			"column evaluation is out of range",
		)
	}
	return values[column.Evaluation], nil
}

func permutationDelta() blsfr.Element {
	var generator blsfr.Element
	generator.SetUint64(7)
	return powScalar(generator, uint64(1)<<scalarTwoAdicity)
}

func permutationError(message string) error {
	return fmt.Errorf("%w: %s", ErrInvalidPermutationArgument, message)
}
