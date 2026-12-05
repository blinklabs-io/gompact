// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"fmt"
	"math/big"

	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

const (
	sha512AdviceColumnCount = 8
	sha512FixedColumnCount  = 2
)

type sha512AdviceQuery struct {
	column   int
	rotation int32
}

func configureSHA512(
	builder *ConstraintSystemBuilder,
	adviceColumns []CircuitColumn,
	fixedColumns []CircuitColumn,
) error {
	if len(adviceColumns) < sha512AdviceColumnCount {
		return constraintSystemError("SHA-512 requires eight advice columns")
	}
	if len(fixedColumns) < sha512FixedColumnCount {
		return constraintSystemError("SHA-512 requires two fixed columns")
	}
	sharedAdvice := adviceColumns[:sha512AdviceColumnCount]
	advice := []CircuitColumn{
		sharedAdvice[6],
		sharedAdvice[0],
		sharedAdvice[7],
		sharedAdvice[1],
		sharedAdvice[2],
		sharedAdvice[3],
		sharedAdvice[4],
		sharedAdvice[5],
	}
	for index, column := range advice {
		if index == 0 || index == 2 {
			continue
		}
		if err := builder.EnableEquality(column); err != nil {
			return err
		}
	}

	qLookup := builder.ComplexSelector()
	nbitsTable := builder.LookupTableColumn()
	plainTable := builder.LookupTableColumn()
	spreadTable := builder.LookupTableColumn()
	selectors := make([]CircuitSelector, 11)
	for index := range selectors {
		selectors[index] = builder.SimpleSelector()
	}
	if err := configureSHA512Lookups(
		builder,
		qLookup,
		advice,
		fixedColumns,
		nbitsTable,
		plainTable,
		spreadTable,
	); err != nil {
		return err
	}
	gateConfigurations := []func(
		*ConstraintSystemBuilder,
		CircuitSelector,
		[]CircuitColumn,
	) error{
		configureSHA512Maj,
		configureSHA512HalfCh,
		configureSHA512BigSigma0,
		configureSHA512BigSigma1,
		configureSHA512SmallSigma0,
		configureSHA512SmallSigma1,
		configureSHA512Decompose13x412,
		configureSHA512Decompose13125613132,
		configureSHA512Decompose131013104131,
		configureSHA512Decompose313x3311151,
		configureSHA512AddMod64,
	}
	for index, configure := range gateConfigurations {
		if err := configure(builder, selectors[index], advice); err != nil {
			return err
		}
	}
	return nil
}

func configureSHA512Lookups(
	builder *ConstraintSystemBuilder,
	selector CircuitSelector,
	advice []CircuitColumn,
	fixed []CircuitColumn,
	nbitsTable CircuitTableColumn,
	plainTable CircuitTableColumn,
	spreadTable CircuitTableColumn,
) error {
	for index := range 2 {
		selected, err := builder.QuerySelector(selector)
		if err != nil {
			return err
		}
		nbits, err := builder.QueryFixed(fixed[index], 0)
		if err != nil {
			return err
		}
		plain, err := builder.QueryAdvice(advice[2*index], 0)
		if err != nil {
			return err
		}
		spread, err := builder.QueryAdvice(advice[2*index+1], 0)
		if err != nil {
			return err
		}
		selectedNBits, err := multiplyExpressions(selected, nbits)
		if err != nil {
			return err
		}
		selectedPlain, err := multiplyExpressions(selected, plain)
		if err != nil {
			return err
		}
		selectedSpread, err := multiplyExpressions(selected, spread)
		if err != nil {
			return err
		}
		if err := builder.Lookup([]CircuitTableLookup{
			{Input: selectedNBits, Table: nbitsTable},
			{Input: selectedPlain, Table: plainTable},
			{Input: selectedSpread, Table: spreadTable},
		}); err != nil {
			return err
		}
	}
	return nil
}

func configureSHA512Maj(
	builder *ConstraintSystemBuilder,
	selector CircuitSelector,
	advice []CircuitColumn,
) error {
	values, err := querySHA512Advice(builder, advice, []sha512AdviceQuery{
		{5, -1},
		{6, -1},
		{5, 0},
		{1, -1},
		{1, 0},
		{1, 1},
		{1, 2},
		{1, 3},
		{3, -1},
		{3, 0},
		{3, 1},
		{3, 2},
		{3, 3},
	})
	if err != nil {
		return err
	}
	spreadEven, err := sha512Pow4(
		[]uint8{51, 38, 25, 12, 0},
		values[8:13],
	)
	if err != nil {
		return err
	}
	spreadOdd, err := sha512Pow4(
		[]uint8{51, 38, 25, 12, 0},
		values[3:8],
	)
	if err != nil {
		return err
	}
	identity, err := sha512BitwiseIdentity(
		sumExpressions(values[0], values[1], values[2]),
		spreadEven,
		spreadOdd,
	)
	if err != nil {
		return err
	}
	return createSHA512Gate(builder, selector, "Maj", identity)
}

func configureSHA512HalfCh(
	builder *ConstraintSystemBuilder,
	selector CircuitSelector,
	advice []CircuitColumn,
) error {
	values, err := querySHA512Advice(builder, advice, []sha512AdviceQuery{
		{5, -1},
		{6, -1},
		{1, -1},
		{1, 0},
		{1, 1},
		{1, 2},
		{1, 3},
		{3, -1},
		{3, 0},
		{3, 1},
		{3, 2},
		{3, 3},
		{4, 0},
		{5, 0},
		{6, 0},
	})
	if err != nil {
		return err
	}
	spreadEven, err := sha512Pow4(
		[]uint8{51, 38, 25, 12, 0},
		values[7:12],
	)
	if err != nil {
		return err
	}
	spreadOdd, err := sha512Pow4(
		[]uint8{51, 38, 25, 12, 0},
		values[2:7],
	)
	if err != nil {
		return err
	}
	spreadIdentity, err := sha512BitwiseIdentity(
		values[0].Add(values[1]),
		spreadEven,
		spreadOdd,
	)
	if err != nil {
		return err
	}
	return builder.CreateSelectedGate(selector, []CircuitConstraint{
		{Name: "Half-Ch spreadded", Expression: spreadIdentity},
		{
			Name:       "Half Ch sum (2 terms)",
			Expression: values[12].Add(values[13]).Subtract(values[14]),
		},
	})
}

func configureSHA512BigSigma0(
	builder *ConstraintSystemBuilder,
	selector CircuitSelector,
	advice []CircuitColumn,
) error {
	values, err := querySHA512BigSigma(builder, advice)
	if err != nil {
		return err
	}
	first, err := sha512Pow4(
		[]uint8{51, 38, 36, 23, 11, 6, 0},
		selectExpressions(values, 4, 5, 6, 0, 1, 2, 3),
	)
	if err != nil {
		return err
	}
	second, err := sha512Pow4(
		[]uint8{58, 45, 32, 30, 17, 5, 0},
		selectExpressions(values, 3, 4, 5, 6, 0, 1, 2),
	)
	if err != nil {
		return err
	}
	third, err := sha512Pow4(
		[]uint8{59, 53, 40, 27, 25, 12, 0},
		selectExpressions(values, 2, 3, 4, 5, 6, 0, 1),
	)
	if err != nil {
		return err
	}
	identity, err := sha512SigmaIdentity(first, second, third, values[7:])
	if err != nil {
		return err
	}
	return createSHA512Gate(builder, selector, "Sigma_0", identity)
}

func configureSHA512BigSigma1(
	builder *ConstraintSystemBuilder,
	selector CircuitSelector,
	advice []CircuitColumn,
) error {
	values, err := querySHA512BigSigma(builder, advice)
	if err != nil {
		return err
	}
	first, err := sha512Pow4(
		[]uint8{51, 50, 37, 27, 14, 4, 0},
		selectExpressions(values, 5, 6, 0, 1, 2, 3, 4),
	)
	if err != nil {
		return err
	}
	second, err := sha512Pow4(
		[]uint8{60, 47, 46, 33, 23, 10, 0},
		selectExpressions(values, 4, 5, 6, 0, 1, 2, 3),
	)
	if err != nil {
		return err
	}
	third, err := sha512Pow4(
		[]uint8{51, 41, 37, 24, 23, 10, 0},
		selectExpressions(values, 2, 3, 4, 5, 6, 0, 1),
	)
	if err != nil {
		return err
	}
	identity, err := sha512SigmaIdentity(first, second, third, values[7:])
	if err != nil {
		return err
	}
	return createSHA512Gate(builder, selector, "Sigma_1", identity)
}

func querySHA512BigSigma(
	builder *ConstraintSystemBuilder,
	advice []CircuitColumn,
) ([]Expression, error) {
	return querySHA512Advice(builder, advice, []sha512AdviceQuery{
		{5, -1},
		{6, -1},
		{5, 0},
		{6, 0},
		{5, 1},
		{6, 1},
		{5, 2},
		{1, -1},
		{1, 0},
		{1, 1},
		{1, 2},
		{1, 3},
		{3, -1},
		{3, 0},
		{3, 1},
		{3, 2},
		{3, 3},
	})
}

func configureSHA512SmallSigma0(
	builder *ConstraintSystemBuilder,
	selector CircuitSelector,
	advice []CircuitColumn,
) error {
	values, err := querySHA512SmallSigma(builder, advice)
	if err != nil {
		return err
	}
	first, err := sha512Pow4(
		[]uint8{54, 41, 28, 15, 12, 1, 0},
		values[:7],
	)
	if err != nil {
		return err
	}
	second, err := sha512Pow4(
		[]uint8{63, 60, 47, 34, 21, 18, 7, 6, 5, 0},
		selectExpressions(values, 9, 0, 1, 2, 3, 4, 5, 6, 7, 8),
	)
	if err != nil {
		return err
	}
	third, err := sha512Pow4(
		[]uint8{63, 62, 57, 56, 53, 40, 27, 14, 11, 0},
		selectExpressions(values, 6, 7, 8, 9, 0, 1, 2, 3, 4, 5),
	)
	if err != nil {
		return err
	}
	identity, err := sha512SigmaIdentity(first, second, third, values[10:])
	if err != nil {
		return err
	}
	return createSHA512Gate(builder, selector, "sigma_0", identity)
}

func configureSHA512SmallSigma1(
	builder *ConstraintSystemBuilder,
	selector CircuitSelector,
	advice []CircuitColumn,
) error {
	values, err := querySHA512SmallSigma(builder, advice)
	if err != nil {
		return err
	}
	first, err := sha512Pow4(
		[]uint8{55, 42, 29, 16, 13, 2, 1, 0},
		values[:8],
	)
	if err != nil {
		return err
	}
	second, err := sha512Pow4(
		[]uint8{53, 52, 51, 46, 45, 42, 29, 16, 3, 0},
		selectExpressions(values, 5, 6, 7, 8, 9, 0, 1, 2, 3, 4),
	)
	if err != nil {
		return err
	}
	third, err := sha512Pow4(
		[]uint8{51, 38, 25, 22, 11, 10, 9, 4, 3, 0},
		selectExpressions(values, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0),
	)
	if err != nil {
		return err
	}
	identity, err := sha512SigmaIdentity(first, second, third, values[10:])
	if err != nil {
		return err
	}
	return createSHA512Gate(builder, selector, "sigma_1", identity)
}

func querySHA512SmallSigma(
	builder *ConstraintSystemBuilder,
	advice []CircuitColumn,
) ([]Expression, error) {
	return querySHA512Advice(builder, advice, []sha512AdviceQuery{
		{5, -1},
		{6, -1},
		{5, 0},
		{6, 0},
		{5, 1},
		{6, 1},
		{5, 2},
		{6, 2},
		{5, 3},
		{6, 3},
		{1, -1},
		{1, 0},
		{1, 1},
		{1, 2},
		{1, 3},
		{3, -1},
		{3, 0},
		{3, 1},
		{3, 2},
		{3, 3},
	})
}

func sha512SigmaIdentity(
	first Expression,
	second Expression,
	third Expression,
	spreadValues []Expression,
) (Expression, error) {
	spreadEven, err := sha512Pow4(
		[]uint8{51, 38, 25, 12, 0},
		spreadValues[:5],
	)
	if err != nil {
		return Expression{}, err
	}
	spreadOdd, err := sha512Pow4(
		[]uint8{51, 38, 25, 12, 0},
		spreadValues[5:],
	)
	if err != nil {
		return Expression{}, err
	}
	return sha512BitwiseIdentity(
		sumExpressions(first, second, third),
		spreadEven,
		spreadOdd,
	)
}

func sha512BitwiseIdentity(
	left Expression,
	spreadEven Expression,
	spreadOdd Expression,
) (Expression, error) {
	twiceOdd, err := multiplyExpressions(
		ConstantExpression(blsfr.NewElement(2)),
		spreadOdd,
	)
	if err != nil {
		return Expression{}, err
	}
	return left.Subtract(spreadEven.Add(twiceOdd)), nil
}

func configureSHA512Decompose13x412(
	builder *ConstraintSystemBuilder,
	selector CircuitSelector,
	advice []CircuitColumn,
) error {
	values, err := querySHA512Advice(builder, advice, []sha512AdviceQuery{
		{0, -1}, {0, 0}, {0, 1}, {0, 2}, {0, 3}, {4, -1},
	})
	if err != nil {
		return err
	}
	combined, err := sha512Pow2(
		[]uint8{51, 38, 25, 12, 0},
		values[:5],
	)
	if err != nil {
		return err
	}
	return createSHA512Gate(
		builder,
		selector,
		"13x4-12 decomposition",
		combined.Subtract(values[5]),
	)
}

func configureSHA512Decompose13125613132(
	builder *ConstraintSystemBuilder,
	selector CircuitSelector,
	advice []CircuitColumn,
) error {
	return configureSHA512PlainSpreadDecomposition(
		builder,
		selector,
		advice,
		[]uint8{51, 39, 34, 28, 15, 2, 0},
		"13_12_5_6_13_13_2",
	)
}

func configureSHA512Decompose131013104131(
	builder *ConstraintSystemBuilder,
	selector CircuitSelector,
	advice []CircuitColumn,
) error {
	return configureSHA512PlainSpreadDecomposition(
		builder,
		selector,
		advice,
		[]uint8{51, 41, 28, 18, 14, 1, 0},
		"13_10_13_10_4_13_1",
	)
}

func configureSHA512PlainSpreadDecomposition(
	builder *ConstraintSystemBuilder,
	selector CircuitSelector,
	advice []CircuitColumn,
	exponents []uint8,
	name string,
) error {
	values, err := querySHA512Advice(builder, advice, []sha512AdviceQuery{
		{0, -1},
		{2, -1},
		{0, 0},
		{2, 0},
		{0, 1},
		{2, 1},
		{0, 2},
		{1, -1},
		{3, -1},
		{1, 0},
		{3, 0},
		{1, 1},
		{3, 1},
		{1, 2},
		{4, -1},
		{4, 0},
	})
	if err != nil {
		return err
	}
	plain, err := sha512Pow2(exponents, values[:7])
	if err != nil {
		return err
	}
	spread, err := sha512Pow4(exponents, values[7:14])
	if err != nil {
		return err
	}
	return builder.CreateSelectedGate(selector, []CircuitConstraint{
		{
			Name:       name + " decomposition plain",
			Expression: plain.Subtract(values[14]),
		},
		{
			Name:       name + " decomposition sprdd",
			Expression: spread.Subtract(values[15]),
		},
	})
}

func configureSHA512Decompose313x3311151(
	builder *ConstraintSystemBuilder,
	selector CircuitSelector,
	advice []CircuitColumn,
) error {
	values, err := querySHA512Advice(builder, advice, []sha512AdviceQuery{
		{0, -1},
		{2, -1},
		{0, 0},
		{2, 0},
		{0, 1},
		{2, 1},
		{7, -1},
		{7, 0},
		{0, 2},
		{7, 1},
		{4, -1},
	})
	if err != nil {
		return err
	}
	plain, err := sha512Pow2(
		[]uint8{61, 48, 35, 22, 19, 8, 7, 6, 1, 0},
		values[:10],
	)
	if err != nil {
		return err
	}
	one := ConstantExpression(scalarOne())
	checkIndices := []int{6, 7, 9}
	checks := make([]Expression, len(checkIndices))
	for index, valueIndex := range checkIndices {
		value := values[valueIndex]
		checks[index], err = multiplyExpressions(value, value.Subtract(one))
		if err != nil {
			return err
		}
	}
	return builder.CreateSelectedGate(selector, []CircuitConstraint{
		{
			Name:       "q_3_13x3_3_11_1_1_5_1 decomposition ",
			Expression: plain.Subtract(values[10]),
		},
		{Name: "W.1a 1-bit check", Expression: checks[0]},
		{Name: "W.1b 1-bit check", Expression: checks[1]},
		{Name: "W.1c 1-bit check", Expression: checks[2]},
	})
}

func configureSHA512AddMod64(
	builder *ConstraintSystemBuilder,
	selector CircuitSelector,
	advice []CircuitColumn,
) error {
	values, err := querySHA512Advice(builder, advice, []sha512AdviceQuery{
		{5, -1},
		{6, -1},
		{5, 0},
		{6, 0},
		{4, 1},
		{5, 1},
		{6, 1},
		{2, 2},
		{4, -1},
	})
	if err != nil {
		return err
	}
	carry, err := multiplyExpressions(
		values[7],
		ConstantExpression(sha512PowerOfTwo(64)),
	)
	if err != nil {
		return err
	}
	lhs := sumExpressions(values[:7]...)
	rhs := values[8].Add(carry)
	return createSHA512Gate(
		builder,
		selector,
		"add_mod_2_64",
		lhs.Subtract(rhs),
	)
}

func querySHA512Advice(
	builder *ConstraintSystemBuilder,
	advice []CircuitColumn,
	queries []sha512AdviceQuery,
) ([]Expression, error) {
	values := make([]Expression, len(queries))
	for index, query := range queries {
		if query.column < 0 || query.column >= len(advice) {
			return nil, constraintSystemError("invalid SHA-512 advice column")
		}
		var err error
		values[index], err = builder.QueryAdvice(
			advice[query.column],
			query.rotation,
		)
		if err != nil {
			return nil, err
		}
	}
	return values, nil
}

func sha512Pow2(
	exponents []uint8,
	terms []Expression,
) (Expression, error) {
	if len(exponents) != len(terms) {
		return Expression{}, constraintSystemError(
			"SHA-512 inner-product length mismatch",
		)
	}
	result := ConstantExpression(blsfr.Element{})
	for index, exponent := range exponents {
		if exponent >= 128 {
			return Expression{}, constraintSystemError(fmt.Sprintf(
				"SHA-512 exponent %d exceeds uint128",
				exponent,
			))
		}
		term, err := multiplyExpressions(
			ConstantExpression(sha512PowerOfTwo(exponent)),
			terms[index],
		)
		if err != nil {
			return Expression{}, err
		}
		result = result.Add(term)
	}
	return result, nil
}

func sha512Pow4(
	exponents []uint8,
	terms []Expression,
) (Expression, error) {
	powers := make([]uint8, len(exponents))
	for index, exponent := range exponents {
		if exponent > 63 {
			return Expression{}, constraintSystemError(fmt.Sprintf(
				"SHA-512 base-four exponent %d exceeds uint128",
				exponent,
			))
		}
		powers[index] = 2 * exponent
	}
	return sha512Pow2(powers, terms)
}

func sha512PowerOfTwo(exponent uint8) blsfr.Element {
	var integer big.Int
	integer.SetUint64(1)
	integer.Lsh(&integer, uint(exponent))
	var result blsfr.Element
	result.SetBigInt(&integer)
	return result
}

func selectExpressions(values []Expression, indices ...int) []Expression {
	result := make([]Expression, len(indices))
	for index, valueIndex := range indices {
		result[index] = values[valueIndex]
	}
	return result
}

func createSHA512Gate(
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
