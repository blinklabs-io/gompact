// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strconv"
	"strings"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

var (
	// ErrDuplicateQuery reports a repeated commitment and evaluation-point
	// pair, which the ledger-8 multi-opening protocol forbids.
	ErrDuplicateQuery = errors.New("duplicate polynomial opening query")
	// ErrInvalidOpening reports a malformed or algebraically undefined
	// multi-opening proof.
	ErrInvalidOpening = errors.New("invalid polynomial opening proof")
)

// Commitment identifies one polynomial commitment. A commitment can be a
// single G1 point or the ordered pieces of a high-degree polynomial.
type Commitment struct {
	parts       []bls12381.G1Affine
	pieceDegree uint64
}

// NewCommitment constructs a one-piece polynomial commitment.
func NewCommitment(point bls12381.G1Affine) *Commitment {
	return &Commitment{parts: []bls12381.G1Affine{point}}
}

// NewChoppedCommitment constructs a commitment to little-endian polynomial
// pieces whose individual degree bound is pieceDegree.
func NewChoppedCommitment(
	parts []bls12381.G1Affine,
	pieceDegree uint64,
) (*Commitment, error) {
	if len(parts) == 0 || pieceDegree == 0 {
		return nil, fmt.Errorf(
			"%w: empty chopped commitment",
			ErrInvalidOpening,
		)
	}
	return &Commitment{
		parts:       append([]bls12381.G1Affine(nil), parts...),
		pieceDegree: pieceDegree,
	}, nil
}

// VerifierQuery supplies a commitment evaluation claimed at Point.
type VerifierQuery struct {
	Point      blsfr.Element
	Commitment *Commitment
	Evaluation blsfr.Element
}

// NewVerifierQuery constructs a polynomial opening query.
func NewVerifierQuery(
	point blsfr.Element,
	commitment *Commitment,
	evaluation blsfr.Element,
) VerifierQuery {
	return VerifierQuery{
		Point:      point,
		Commitment: commitment,
		Evaluation: evaluation,
	}
}

type commitmentData struct {
	commitment   *Commitment
	setIndex     int
	pointIndices []int
	evaluations  []blsfr.Element
}

// PrepareOpening consumes the ledger-8 KZG multi-opening proof messages and
// constructs the pairing accumulator checked by DualMSM.Check.
func PrepareOpening(
	queries []VerifierQuery,
	transcript *Transcript,
) (DualMSM, error) {
	x1 := transcript.SqueezeChallenge()
	x2 := transcript.SqueezeChallenge()

	commitments, pointSets, err := constructIntermediateSets(queries)
	if err != nil {
		return DualMSM{}, err
	}

	qCommitments := make([][]MSM, len(pointSets))
	qEvaluationSets := make([][][]blsfr.Element, len(pointSets))
	for _, data := range commitments {
		var evaluationPoint *blsfr.Element
		if data.commitment.pieceDegree != 0 {
			if len(data.pointIndices) != 1 {
				return DualMSM{}, fmt.Errorf(
					"%w: chopped commitment has %d evaluation points",
					ErrInvalidOpening,
					len(data.pointIndices),
				)
			}
			evaluationPoint = &pointSets[data.setIndex][0]
		}
		terms, err := data.commitment.terms(evaluationPoint)
		if err != nil {
			return DualMSM{}, err
		}
		var msm MSM
		for _, term := range terms {
			msm.AppendTerm(term.scalar, term.point)
		}
		qCommitments[data.setIndex] = append(qCommitments[data.setIndex], msm)
		qEvaluationSets[data.setIndex] = append(
			qEvaluationSets[data.setIndex],
			data.evaluations,
		)
	}

	maxCommitments := 0
	for _, commitments := range qCommitments {
		maxCommitments = max(maxCommitments, len(commitments))
	}
	x1Powers := scalarPowers(x1, maxCommitments)
	combinedCommitments := make([]MSM, len(qCommitments))
	combinedEvaluations := make([][]blsfr.Element, len(qEvaluationSets))
	for index := range qCommitments {
		combinedCommitments[index] = combineMSMs(
			qCommitments[index],
			x1Powers,
		)
		combinedEvaluations[index], err = combineEvaluationSets(
			qEvaluationSets[index],
			x1Powers,
		)
		if err != nil {
			return DualMSM{}, err
		}
	}

	fCommitment, err := transcript.ReadPoint()
	if err != nil {
		return DualMSM{}, fmt.Errorf(
			"read aggregate opening commitment: %w",
			err,
		)
	}
	x3 := transcript.SqueezeChallenge()
	qEvaluationsAtX3 := make([]blsfr.Element, len(combinedEvaluations))
	for index := range qEvaluationsAtX3 {
		qEvaluationsAtX3[index], err = transcript.ReadScalar()
		if err != nil {
			return DualMSM{}, fmt.Errorf(
				"read aggregate opening evaluation %d: %w",
				index,
				err,
			)
		}
	}

	fEvaluation, err := aggregateQuotientEvaluation(
		pointSets,
		combinedEvaluations,
		qEvaluationsAtX3,
		x2,
		x3,
	)
	if err != nil {
		return DualMSM{}, err
	}
	x4 := transcript.SqueezeChallenge()

	commitmentTerms := append([]MSM(nil), combinedCommitments...)
	var fMSM MSM
	var one blsfr.Element
	one.SetOne()
	fMSM.AppendTerm(one, fCommitment)
	commitmentTerms = append(commitmentTerms, fMSM)
	finalCommitment := combineMSMs(
		commitmentTerms,
		scalarPowers(x4, len(commitmentTerms)),
	)

	evaluations := append([]blsfr.Element(nil), qEvaluationsAtX3...)
	evaluations = append(evaluations, fEvaluation)
	v := scalarInnerProduct(evaluations, scalarPowers(x4, len(evaluations)))

	openingProof, err := transcript.ReadPoint()
	if err != nil {
		return DualMSM{}, fmt.Errorf("read KZG opening point: %w", err)
	}
	var left MSM
	left.AppendTerm(one, openingProof)
	_, _, generator, _ := bls12381.Generators()
	var negativeGenerator bls12381.G1Affine
	negativeGenerator.Neg(&generator)
	finalCommitment.AppendTerm(x3, openingProof)
	finalCommitment.AppendTerm(v, negativeGenerator)

	return DualMSM{Left: left, Right: finalCommitment}, nil
}

type commitmentTerm struct {
	scalar blsfr.Element
	point  bls12381.G1Affine
}

func (commitment *Commitment) terms(
	evaluationPoint *blsfr.Element,
) ([]commitmentTerm, error) {
	if commitment == nil || len(commitment.parts) == 0 {
		return nil, fmt.Errorf("%w: empty commitment", ErrInvalidOpening)
	}
	if commitment.pieceDegree == 0 {
		if len(commitment.parts) != 1 || evaluationPoint != nil {
			return nil, fmt.Errorf(
				"%w: invalid one-piece commitment",
				ErrInvalidOpening,
			)
		}
		var one blsfr.Element
		one.SetOne()
		return []commitmentTerm{{scalar: one, point: commitment.parts[0]}}, nil
	}
	if evaluationPoint == nil {
		return nil, fmt.Errorf(
			"%w: chopped commitment lacks evaluation point",
			ErrInvalidOpening,
		)
	}

	var splittingFactor blsfr.Element
	splittingFactor.Exp(
		*evaluationPoint,
		new(big.Int).SetUint64(commitment.pieceDegree-1),
	)
	terms := make([]commitmentTerm, len(commitment.parts))
	var scalar blsfr.Element
	scalar.SetOne()
	for index, point := range commitment.parts {
		terms[index] = commitmentTerm{scalar: scalar, point: point}
		scalar.Mul(&scalar, &splittingFactor)
	}
	return terms, nil
}

func constructIntermediateSets(
	queries []VerifierQuery,
) ([]commitmentData, [][]blsfr.Element, error) {
	pointIndices := make(map[blsfr.Element]int)
	commitmentIndices := make(map[*Commitment]int)
	commitments := make([]commitmentData, 0)
	for _, query := range queries {
		if query.Commitment == nil {
			return nil, nil, fmt.Errorf("%w: nil commitment", ErrInvalidOpening)
		}
		pointIndex, exists := pointIndices[query.Point]
		if !exists {
			pointIndex = len(pointIndices)
			pointIndices[query.Point] = pointIndex
		}
		commitmentIndex, exists := commitmentIndices[query.Commitment]
		if !exists {
			commitmentIndex = len(commitments)
			commitmentIndices[query.Commitment] = commitmentIndex
			commitments = append(commitments, commitmentData{
				commitment: query.Commitment,
			})
		}
		data := &commitments[commitmentIndex]
		for _, existing := range data.pointIndices {
			if existing == pointIndex {
				return nil, nil, ErrDuplicateQuery
			}
		}
		data.pointIndices = append(data.pointIndices, pointIndex)
	}

	pointsByIndex := make([]blsfr.Element, len(pointIndices))
	for point, index := range pointIndices {
		pointsByIndex[index] = point
	}
	setIndices := make([][]int, 0)
	setMap := make(map[string]int)
	for index := range commitments {
		indices := append([]int(nil), commitments[index].pointIndices...)
		sort.Ints(indices)
		key := pointSetKey(indices)
		setIndex, exists := setMap[key]
		if !exists {
			setIndex = len(setIndices)
			setMap[key] = setIndex
			setIndices = append(setIndices, indices)
		}
		commitments[index].setIndex = setIndex
		commitments[index].pointIndices = indices
		commitments[index].evaluations = make([]blsfr.Element, len(indices))
	}

	for _, query := range queries {
		data := &commitments[commitmentIndices[query.Commitment]]
		pointIndex := pointIndices[query.Point]
		position := sort.SearchInts(data.pointIndices, pointIndex)
		data.evaluations[position] = query.Evaluation
	}

	pointSets := make([][]blsfr.Element, len(setIndices))
	for setIndex, indices := range setIndices {
		pointSets[setIndex] = make([]blsfr.Element, len(indices))
		for index, pointIndex := range indices {
			pointSets[setIndex][index] = pointsByIndex[pointIndex]
		}
	}
	return commitments, pointSets, nil
}

func pointSetKey(indices []int) string {
	var key strings.Builder
	for _, value := range indices {
		key.WriteString(strconv.Itoa(value))
		key.WriteByte(',')
	}
	return key.String()
}

func combineMSMs(msms []MSM, powers []blsfr.Element) MSM {
	var combined MSM
	for index := range msms {
		for term := range msms[index].scalars {
			scalar := msms[index].scalars[term]
			scalar.Mul(&scalar, &powers[index])
			combined.AppendTerm(scalar, msms[index].bases[term])
		}
	}
	return combined
}

func combineEvaluationSets(
	sets [][]blsfr.Element,
	powers []blsfr.Element,
) ([]blsfr.Element, error) {
	if len(sets) == 0 {
		return nil, nil
	}
	combined := make([]blsfr.Element, len(sets[0]))
	for setIndex, evaluations := range sets {
		if len(evaluations) != len(combined) {
			return nil, fmt.Errorf(
				"%w: inconsistent evaluation set size",
				ErrInvalidOpening,
			)
		}
		for index := range evaluations {
			var scaled blsfr.Element
			scaled.Mul(&evaluations[index], &powers[setIndex])
			combined[index].Add(&combined[index], &scaled)
		}
	}
	return combined, nil
}

func aggregateQuotientEvaluation(
	pointSets [][]blsfr.Element,
	evaluationSets [][]blsfr.Element,
	proofEvaluations []blsfr.Element,
	x2 blsfr.Element,
	x3 blsfr.Element,
) (blsfr.Element, error) {
	if len(pointSets) != len(evaluationSets) ||
		len(pointSets) != len(proofEvaluations) {
		return blsfr.Element{}, fmt.Errorf(
			"%w: inconsistent quotient set count",
			ErrInvalidOpening,
		)
	}
	var result blsfr.Element
	for index := len(pointSets) - 1; index >= 0; index-- {
		interpolation, err := lagrangeInterpolate(
			pointSets[index],
			evaluationSets[index],
		)
		if err != nil {
			return blsfr.Element{}, err
		}
		rEvaluation := evaluatePolynomial(interpolation, x3)
		var denominator blsfr.Element
		denominator.SetOne()
		for _, point := range pointSets[index] {
			var factor blsfr.Element
			factor.Sub(&x3, &point)
			denominator.Mul(&denominator, &factor)
		}
		if denominator.IsZero() {
			return blsfr.Element{}, fmt.Errorf(
				"%w: challenge equals query point",
				ErrInvalidOpening,
			)
		}
		var numerator, inverse, quotient blsfr.Element
		numerator.Sub(&proofEvaluations[index], &rEvaluation)
		inverse.Inverse(&denominator)
		quotient.Mul(&numerator, &inverse)
		result.Mul(&result, &x2)
		result.Add(&result, &quotient)
	}
	return result, nil
}

func lagrangeInterpolate(
	points []blsfr.Element,
	evaluations []blsfr.Element,
) ([]blsfr.Element, error) {
	if len(points) == 0 || len(points) != len(evaluations) {
		return nil, fmt.Errorf(
			"%w: invalid interpolation inputs",
			ErrInvalidOpening,
		)
	}
	result := make([]blsfr.Element, len(points))
	for index := range points {
		basis := []blsfr.Element{{}}
		basis[0].SetOne()
		var denominator blsfr.Element
		denominator.SetOne()
		for other := range points {
			if other == index {
				continue
			}
			var negativePoint, difference blsfr.Element
			negativePoint.Neg(&points[other])
			var one blsfr.Element
			one.SetOne()
			basis = multiplyPolynomial(
				basis,
				[]blsfr.Element{negativePoint, one},
			)
			difference.Sub(&points[index], &points[other])
			denominator.Mul(&denominator, &difference)
		}
		if denominator.IsZero() {
			return nil, fmt.Errorf(
				"%w: duplicate interpolation point",
				ErrInvalidOpening,
			)
		}
		var inverse, scale blsfr.Element
		inverse.Inverse(&denominator)
		scale.Mul(&evaluations[index], &inverse)
		for coefficient := range basis {
			var term blsfr.Element
			term.Mul(&basis[coefficient], &scale)
			result[coefficient].Add(&result[coefficient], &term)
		}
	}
	return result, nil
}

func multiplyPolynomial(left, right []blsfr.Element) []blsfr.Element {
	result := make([]blsfr.Element, len(left)+len(right)-1)
	for leftIndex := range left {
		for rightIndex := range right {
			var term blsfr.Element
			term.Mul(&left[leftIndex], &right[rightIndex])
			result[leftIndex+rightIndex].Add(
				&result[leftIndex+rightIndex],
				&term,
			)
		}
	}
	return result
}

func evaluatePolynomial(
	coefficients []blsfr.Element,
	point blsfr.Element,
) blsfr.Element {
	var result blsfr.Element
	for index := len(coefficients) - 1; index >= 0; index-- {
		result.Mul(&result, &point)
		result.Add(&result, &coefficients[index])
	}
	return result
}

func scalarPowers(base blsfr.Element, count int) []blsfr.Element {
	powers := make([]blsfr.Element, count)
	var current blsfr.Element
	current.SetOne()
	for index := range powers {
		powers[index] = current
		current.Mul(&current, &base)
	}
	return powers
}

func scalarInnerProduct(
	values []blsfr.Element,
	powers []blsfr.Element,
) blsfr.Element {
	var result blsfr.Element
	for index := range values {
		var term blsfr.Element
		term.Mul(&values[index], &powers[index])
		result.Add(&result, &term)
	}
	return result
}
