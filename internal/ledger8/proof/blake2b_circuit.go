// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"math/big"

	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

const blake2bAdviceColumnCount = 9

func configureBlake2b(
	builder *ConstraintSystemBuilder,
	constantColumn CircuitColumn,
	advice []CircuitColumn,
) error {
	if len(advice) < blake2bAdviceColumnCount {
		return constraintSystemError("Blake2b requires nine advice columns")
	}
	advice = advice[:blake2bAdviceColumnCount]
	if err := builder.EnableConstant(constantColumn); err != nil {
		return err
	}
	for _, column := range advice {
		if err := builder.EnableEquality(column); err != nil {
			return err
		}
	}

	decompose := builder.ComplexSelector()
	if err := configureBlake2bDecomposition(builder, decompose, advice); err != nil {
		return err
	}
	rangeCheck := builder.ComplexSelector()
	rangeTable := builder.LookupTableColumn()
	if err := configureBlake2bRangeChecks(
		builder,
		rangeCheck,
		rangeTable,
		advice[1:],
	); err != nil {
		return err
	}
	if err := configureBlake2bRotate63(builder, advice[0]); err != nil {
		return err
	}
	if err := configureBlake2bNegate(builder, advice[0]); err != nil {
		return err
	}
	if err := configureBlake2bAddition(builder, advice[0], advice[1]); err != nil {
		return err
	}
	return configureBlake2bXOR(builder, advice[1:])
}

func configureBlake2bDecomposition(
	builder *ConstraintSystemBuilder,
	selector CircuitSelector,
	advice []CircuitColumn,
) error {
	fullNumber, err := builder.QueryAdvice(advice[0], 0)
	if err != nil {
		return err
	}
	limbs := make([]Expression, 8)
	for index := range limbs {
		limbs[index], err = builder.QueryAdvice(advice[index+1], 0)
		if err != nil {
			return err
		}
	}
	identity := fullNumber.Subtract(limbs[0])
	for index := 1; index < len(limbs); index++ {
		term, multiplyErr := multiplyExpressions(
			limbs[index],
			ConstantExpression(blake2bPowerOfTwo(uint(8*index))),
		)
		if multiplyErr != nil {
			return multiplyErr
		}
		identity = identity.Subtract(term)
	}
	return createBlake2bGate(
		builder,
		selector,
		"decompose in 8 bit words",
		identity,
	)
}

func configureBlake2bRangeChecks(
	builder *ConstraintSystemBuilder,
	selector CircuitSelector,
	table CircuitTableColumn,
	limbs []CircuitColumn,
) error {
	for _, column := range limbs {
		limb, err := builder.QueryAdvice(column, 0)
		if err != nil {
			return err
		}
		selected, err := builder.QuerySelector(selector)
		if err != nil {
			return err
		}
		input, err := multiplyExpressions(selected, limb)
		if err != nil {
			return err
		}
		if err := builder.Lookup([]CircuitTableLookup{{
			Input: input,
			Table: table,
		}}); err != nil {
			return err
		}
	}
	return nil
}

func configureBlake2bRotate63(
	builder *ConstraintSystemBuilder,
	fullNumber CircuitColumn,
) error {
	selector := builder.ComplexSelector()
	input, err := builder.QueryAdvice(fullNumber, -1)
	if err != nil {
		return err
	}
	output, err := builder.QueryAdvice(fullNumber, 0)
	if err != nil {
		return err
	}
	doubledInput, err := multiplyExpressions(
		ConstantExpression(blsfr.NewElement(2)),
		input,
	)
	if err != nil {
		return err
	}
	first := doubledInput.Subtract(output)
	second := doubledInput.Subtract(output).
		Subtract(ConstantExpression(blake2bUint64Max()))
	selected, err := builder.QuerySelector(selector)
	if err != nil {
		return err
	}
	identity, err := multiplyExpressions(selected, first, second)
	if err != nil {
		return err
	}
	return builder.CreateGate([]CircuitConstraint{{
		Name:       "rotate right 63",
		Expression: identity,
	}})
}

func configureBlake2bNegate(
	builder *ConstraintSystemBuilder,
	fullNumber CircuitColumn,
) error {
	selector := builder.ComplexSelector()
	value, err := builder.QueryAdvice(fullNumber, 0)
	if err != nil {
		return err
	}
	negated, err := builder.QueryAdvice(fullNumber, 1)
	if err != nil {
		return err
	}
	identity := ConstantExpression(blake2bUint64Max()).
		Subtract(value).
		Subtract(negated)
	return createBlake2bGate(builder, selector, "negate", identity)
}

func configureBlake2bAddition(
	builder *ConstraintSystemBuilder,
	fullNumber CircuitColumn,
	carryColumn CircuitColumn,
) error {
	selector := builder.ComplexSelector()
	left, err := builder.QueryAdvice(fullNumber, 0)
	if err != nil {
		return err
	}
	right, err := builder.QueryAdvice(fullNumber, 1)
	if err != nil {
		return err
	}
	result, err := builder.QueryAdvice(fullNumber, 2)
	if err != nil {
		return err
	}
	carry, err := builder.QueryAdvice(carryColumn, 1)
	if err != nil {
		return err
	}
	carryTerm, err := multiplyExpressions(
		carry,
		ConstantExpression(blake2bPowerOfTwo(64)),
	)
	if err != nil {
		return err
	}
	selected, err := builder.QuerySelector(selector)
	if err != nil {
		return err
	}
	additionIdentity := result.Subtract(left).
		Subtract(right).
		Add(carryTerm)
	selectedAddition, err := multiplyExpressions(selected, additionIdentity)
	if err != nil {
		return err
	}
	selectedCarry, err := multiplyExpressions(
		selected,
		carry,
		ConstantExpression(blsfr.NewElement(1)).Subtract(carry),
	)
	if err != nil {
		return err
	}
	return builder.CreateGate([]CircuitConstraint{
		{
			Name:       "sum mod 2 ^ 64",
			Expression: selectedAddition,
		},
		{Name: "carry bit", Expression: selectedCarry},
	})
}

func configureBlake2bXOR(
	builder *ConstraintSystemBuilder,
	limbs []CircuitColumn,
) error {
	selector := builder.ComplexSelector()
	leftTable := builder.LookupTableColumn()
	rightTable := builder.LookupTableColumn()
	outputTable := builder.LookupTableColumn()
	for _, column := range limbs {
		left, err := builder.QueryAdvice(column, 0)
		if err != nil {
			return err
		}
		right, err := builder.QueryAdvice(column, 1)
		if err != nil {
			return err
		}
		output, err := builder.QueryAdvice(column, 2)
		if err != nil {
			return err
		}
		selected, err := builder.QuerySelector(selector)
		if err != nil {
			return err
		}
		selectedLeft, err := multiplyExpressions(selected, left)
		if err != nil {
			return err
		}
		selectedRight, err := multiplyExpressions(selected, right)
		if err != nil {
			return err
		}
		selectedOutput, err := multiplyExpressions(selected, output)
		if err != nil {
			return err
		}
		if err := builder.Lookup([]CircuitTableLookup{
			{Input: selectedLeft, Table: leftTable},
			{Input: selectedRight, Table: rightTable},
			{Input: selectedOutput, Table: outputTable},
		}); err != nil {
			return err
		}
	}
	return nil
}

func blake2bPowerOfTwo(exponent uint) blsfr.Element {
	var integer big.Int
	integer.SetUint64(1)
	integer.Lsh(&integer, exponent)
	var result blsfr.Element
	result.SetBigInt(&integer)
	return result
}

func blake2bUint64Max() blsfr.Element {
	return blsfr.NewElement(^uint64(0))
}

func createBlake2bGate(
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
