// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"math/big"

	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

const (
	packedKeccakAdviceColumnCount = 10
	packedKeccakFixedColumnCount  = 8
	packedKeccakLimbCount         = 6
)

func configurePackedKeccak(
	builder *ConstraintSystemBuilder,
	constantColumn CircuitColumn,
	advice []CircuitColumn,
	fixed []CircuitColumn,
) error {
	if len(advice) < packedKeccakAdviceColumnCount {
		return constraintSystemError(
			"packed Keccak requires ten advice columns",
		)
	}
	if len(fixed) < packedKeccakFixedColumnCount {
		return constraintSystemError(
			"packed Keccak requires eight fixed columns",
		)
	}
	advice = advice[:packedKeccakAdviceColumnCount]
	fixed = fixed[:packedKeccakFixedColumnCount]
	if err := builder.EnableConstant(constantColumn); err != nil {
		return err
	}
	tagTable := builder.LookupTableColumn()
	denseTable := builder.LookupTableColumn()
	spreadTable := builder.LookupTableColumn()

	assignSpread := builder.ComplexSelector()
	rotateNext := builder.SimpleSelector()
	bootstrap := builder.SimpleSelector()
	computeC := builder.SimpleSelector()
	computeTheta := builder.SimpleSelector()
	computeChi := builder.SimpleSelector()
	bytesToLane := builder.ComplexSelector()

	if err := builder.EnableEquality(advice[0]); err != nil {
		return err
	}
	if err := configurePackedKeccakDecomposition(
		builder,
		assignSpread,
		rotateNext,
		advice,
		fixed,
		tagTable,
		spreadTable,
	); err != nil {
		return err
	}
	if err := builder.EnableEquality(advice[3]); err != nil {
		return err
	}
	if err := configurePackedKeccakBootstrap(
		builder,
		bootstrap,
		advice,
	); err != nil {
		return err
	}
	for _, column := range advice[1:3] {
		if err := builder.EnableEquality(column); err != nil {
			return err
		}
	}
	if err := configurePackedKeccakLinearCombinations(
		builder,
		computeC,
		computeTheta,
		computeChi,
		advice,
	); err != nil {
		return err
	}
	for _, column := range advice[4:8] {
		if err := builder.EnableEquality(column); err != nil {
			return err
		}
	}
	if err := builder.EnableEquality(advice[1]); err != nil {
		return err
	}
	if err := builder.EnableEquality(advice[0]); err != nil {
		return err
	}
	return configurePackedKeccakBytesToLane(
		builder,
		bytesToLane,
		advice,
		tagTable,
		denseTable,
		spreadTable,
	)
}

func configurePackedKeccakDecomposition(
	builder *ConstraintSystemBuilder,
	assignSpread CircuitSelector,
	rotateNext CircuitSelector,
	advice []CircuitColumn,
	fixed []CircuitColumn,
	tagTable CircuitTableColumn,
	spreadTable CircuitTableColumn,
) error {
	limbs := advice[4:10]
	for _, column := range limbs[:3] {
		selector, err := builder.QuerySelector(assignSpread)
		if err != nil {
			return err
		}
		limb, err := builder.QueryAdvice(column, 0)
		if err != nil {
			return err
		}
		input, err := multiplyExpressions(selector, limb)
		if err != nil {
			return err
		}
		if err := builder.Lookup([]CircuitTableLookup{{
			Input: input,
			Table: spreadTable,
		}}); err != nil {
			return err
		}
	}
	selector, err := builder.QuerySelector(assignSpread)
	if err != nil {
		return err
	}
	lowLimb, err := builder.QueryAdvice(limbs[3], 0)
	if err != nil {
		return err
	}
	selectedTag, err := multiplyExpressions(
		selector,
		ConstantExpression(blsfr.NewElement(12)),
	)
	if err != nil {
		return err
	}
	selectedLowLimb, err := multiplyExpressions(selector, lowLimb)
	if err != nil {
		return err
	}
	if err := builder.Lookup([]CircuitTableLookup{
		{Input: selectedTag, Table: tagTable},
		{Input: selectedLowLimb, Table: spreadTable},
	}); err != nil {
		return err
	}
	for index := range 2 {
		selector, err := builder.QuerySelector(assignSpread)
		if err != nil {
			return err
		}
		tag, err := builder.QueryFixed(fixed[index], 0)
		if err != nil {
			return err
		}
		limb, err := builder.QueryAdvice(limbs[4+index], 0)
		if err != nil {
			return err
		}
		selectedTag, err := multiplyExpressions(selector, tag)
		if err != nil {
			return err
		}
		selectedLimb, err := multiplyExpressions(selector, limb)
		if err != nil {
			return err
		}
		if err := builder.Lookup([]CircuitTableLookup{
			{Input: selectedTag, Table: tagTable},
			{Input: selectedLimb, Table: spreadTable},
		}); err != nil {
			return err
		}
	}
	if err := configurePackedKeccakDecompositionLC(
		builder,
		assignSpread,
		advice,
		fixed,
	); err != nil {
		return err
	}
	return configurePackedKeccakRotation(
		builder,
		rotateNext,
		advice,
		fixed,
	)
}

func configurePackedKeccakDecompositionLC(
	builder *ConstraintSystemBuilder,
	selector CircuitSelector,
	advice []CircuitColumn,
	fixed []CircuitColumn,
) error {
	runningSum := ConstantExpression(blsfr.Element{})
	for index := range packedKeccakLimbCount {
		coefficient, err := builder.QueryFixed(fixed[2+index], 0)
		if err != nil {
			return err
		}
		limb, err := builder.QueryAdvice(advice[4+index], 0)
		if err != nil {
			return err
		}
		product, err := multiplyExpressions(coefficient, limb)
		if err != nil {
			return err
		}
		runningSum = runningSum.Add(product)
	}
	result, err := builder.QueryAdvice(advice[0], 0)
	if err != nil {
		return err
	}
	return createPackedKeccakGate(
		builder,
		selector,
		"linear combination constraint",
		result.Subtract(runningSum),
	)
}

func configurePackedKeccakRotation(
	builder *ConstraintSystemBuilder,
	selector CircuitSelector,
	advice []CircuitColumn,
	fixed []CircuitColumn,
) error {
	runningSum := ConstantExpression(blsfr.Element{})
	for index := range packedKeccakLimbCount {
		coefficient, err := builder.QueryFixed(fixed[2+index], 1)
		if err != nil {
			return err
		}
		limb, err := builder.QueryAdvice(advice[4+index], 0)
		if err != nil {
			return err
		}
		product, err := multiplyExpressions(coefficient, limb)
		if err != nil {
			return err
		}
		runningSum = runningSum.Add(product)
	}
	result, err := builder.QueryAdvice(advice[0], 1)
	if err != nil {
		return err
	}
	return createPackedKeccakGate(
		builder,
		selector,
		"rotation constraint",
		result.Subtract(runningSum),
	)
}

func configurePackedKeccakBootstrap(
	builder *ConstraintSystemBuilder,
	selector CircuitSelector,
	advice []CircuitColumn,
) error {
	accumulator, err := builder.QueryAdvice(advice[3], 0)
	if err != nil {
		return err
	}
	nextAccumulator, err := builder.QueryAdvice(advice[3], 1)
	if err != nil {
		return err
	}
	nextPart, err := builder.QueryAdvice(advice[0], 1)
	if err != nil {
		return err
	}
	doubled, err := multiplyExpressions(
		ConstantExpression(blsfr.NewElement(2)),
		accumulator,
	)
	if err != nil {
		return err
	}
	return createPackedKeccakGate(
		builder,
		selector,
		"bootstrap constraint",
		nextAccumulator.Subtract(doubled).Subtract(nextPart),
	)
}

func configurePackedKeccakLinearCombinations(
	builder *ConstraintSystemBuilder,
	computeC CircuitSelector,
	computeTheta CircuitSelector,
	computeChi CircuitSelector,
	advice []CircuitColumn,
) error {
	if err := configurePackedKeccakComputeC(builder, computeC, advice); err != nil {
		return err
	}
	if err := configurePackedKeccakTheta(
		builder,
		computeTheta,
		advice,
	); err != nil {
		return err
	}
	return configurePackedKeccakChi(builder, computeChi, advice)
}

func configurePackedKeccakComputeC(
	builder *ConstraintSystemBuilder,
	selector CircuitSelector,
	advice []CircuitColumn,
) error {
	terms := make([]Expression, 0, 6)
	for index := range 6 {
		term, err := builder.QueryAdvice(advice[1+index%2], int32(index/2))
		if err != nil {
			return err
		}
		terms = append(terms, term)
	}
	result, err := builder.QueryAdvice(advice[3], 2)
	if err != nil {
		return err
	}
	return createPackedKeccakGate(
		builder,
		selector,
		"compute c gate with error",
		result.Subtract(sumExpressions(terms...)),
	)
}

func configurePackedKeccakTheta(
	builder *ConstraintSystemBuilder,
	selector CircuitSelector,
	advice []CircuitColumn,
) error {
	terms := make([]Expression, 0, 4)
	for index := range 4 {
		term, err := builder.QueryAdvice(advice[1+index%2], int32(index/2))
		if err != nil {
			return err
		}
		terms = append(terms, term)
	}
	result, err := builder.QueryAdvice(advice[3], 1)
	if err != nil {
		return err
	}
	return createPackedKeccakGate(
		builder,
		selector,
		"compute theta gate",
		result.Subtract(sumExpressions(terms...)),
	)
}

func configurePackedKeccakChi(
	builder *ConstraintSystemBuilder,
	selector CircuitSelector,
	advice []CircuitColumn,
) error {
	currentFirst, err := builder.QueryAdvice(advice[1], 0)
	if err != nil {
		return err
	}
	currentSecond, err := builder.QueryAdvice(advice[2], 0)
	if err != nil {
		return err
	}
	firstSum, err := multiplyExpressions(
		ConstantExpression(blsfr.NewElement(2)),
		currentFirst.Add(currentSecond),
	)
	if err != nil {
		return err
	}
	nextFirst, err := builder.QueryAdvice(advice[1], 1)
	if err != nil {
		return err
	}
	nextSecond, err := builder.QueryAdvice(advice[2], 1)
	if err != nil {
		return err
	}
	secondSum := ConstantExpression(packedKeccakSpreadOnes()).
		Subtract(nextFirst).
		Add(nextSecond)
	result, err := builder.QueryAdvice(advice[3], 1)
	if err != nil {
		return err
	}
	return createPackedKeccakGate(
		builder,
		selector,
		"compute chi gate",
		result.Subtract(firstSum.Add(secondSum)),
	)
}

func configurePackedKeccakBytesToLane(
	builder *ConstraintSystemBuilder,
	selector CircuitSelector,
	advice []CircuitColumn,
	tagTable CircuitTableColumn,
	denseTable CircuitTableColumn,
	spreadTable CircuitTableColumn,
) error {
	for index := range 4 {
		selected, err := builder.QuerySelector(selector)
		if err != nil {
			return err
		}
		dense, err := builder.QueryAdvice(advice[4+index], 0)
		if err != nil {
			return err
		}
		spread, err := builder.QueryAdvice(advice[4+index], 1)
		if err != nil {
			return err
		}
		selectedTag, err := multiplyExpressions(
			selected,
			ConstantExpression(blsfr.NewElement(8)),
		)
		if err != nil {
			return err
		}
		selectedDense, err := multiplyExpressions(selected, dense)
		if err != nil {
			return err
		}
		selectedSpread, err := multiplyExpressions(selected, spread)
		if err != nil {
			return err
		}
		if err := builder.Lookup([]CircuitTableLookup{
			{Input: selectedTag, Table: tagTable},
			{Input: selectedDense, Table: denseTable},
			{Input: selectedSpread, Table: spreadTable},
		}); err != nil {
			return err
		}
	}
	previous, err := builder.QueryAdvice(advice[1], 1)
	if err != nil {
		return err
	}
	computed, err := multiplyExpressions(
		previous,
		ConstantExpression(packedKeccakPowerOfTwo(96)),
	)
	if err != nil {
		return err
	}
	exponents := []uint{72, 48, 24, 0}
	for index, exponent := range exponents {
		limb, err := builder.QueryAdvice(advice[4+index], 1)
		if err != nil {
			return err
		}
		product, err := multiplyExpressions(
			ConstantExpression(packedKeccakPowerOfTwo(exponent)),
			limb,
		)
		if err != nil {
			return err
		}
		computed = computed.Add(product)
	}
	result, err := builder.QueryAdvice(advice[0], 1)
	if err != nil {
		return err
	}
	return createPackedKeccakGate(
		builder,
		selector,
		"byte to lane constraint",
		result.Subtract(computed),
	)
}

func packedKeccakSpreadOnes() blsfr.Element {
	var integer big.Int
	for index := range 64 {
		integer.SetBit(&integer, 3*index, 1)
	}
	var result blsfr.Element
	result.SetBigInt(&integer)
	return result
}

func packedKeccakPowerOfTwo(exponent uint) blsfr.Element {
	var integer big.Int
	integer.SetUint64(1)
	integer.Lsh(&integer, exponent)
	var result blsfr.Element
	result.SetBigInt(&integer)
	return result
}

func createPackedKeccakGate(
	builder *ConstraintSystemBuilder,
	selector CircuitSelector,
	name string,
	expression Expression,
) error {
	return builder.CreateSelectedGate(selector, []CircuitConstraint{{
		Name:       name,
		Expression: expression,
	}})
}
