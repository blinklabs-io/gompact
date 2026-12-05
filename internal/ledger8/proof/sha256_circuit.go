// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"fmt"

	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

const (
	sha256AdviceColumnCount = 8
	sha256FixedColumnCount  = 2
)

type sha256AdviceQuery struct {
	column   int
	rotation int32
}

func configureSHA256(
	builder *ConstraintSystemBuilder,
	adviceColumns []CircuitColumn,
	fixedColumns []CircuitColumn,
) error {
	if len(adviceColumns) < sha256AdviceColumnCount {
		return constraintSystemError("SHA-256 requires eight advice columns")
	}
	if len(fixedColumns) < sha256FixedColumnCount {
		return constraintSystemError("SHA-256 requires two fixed columns")
	}
	sharedAdvice := adviceColumns[:sha256AdviceColumnCount]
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
	if err := configureSHA256Lookups(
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
		configureSHA256Maj,
		configureSHA256HalfCh,
		configureSHA256BigSigma0,
		configureSHA256BigSigma1,
		configureSHA256SmallSigma0,
		configureSHA256SmallSigma1,
		configureSHA256Decompose111110,
		configureSHA256Decompose109112,
		configureSHA256Decompose712256,
		configureSHA256Decompose121737343,
		configureSHA256AddMod32,
	}
	for index, configure := range gateConfigurations {
		if err := configure(builder, selectors[index], advice); err != nil {
			return err
		}
	}
	return nil
}

func configureSHA256Lookups(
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

func configureSHA256Maj(
	builder *ConstraintSystemBuilder,
	selector CircuitSelector,
	advice []CircuitColumn,
) error {
	values, err := querySHA256Advice(builder, advice, []sha256AdviceQuery{
		{5, -1},
		{6, -1},
		{5, 0},
		{1, -1},
		{1, 0},
		{1, 1},
		{3, -1},
		{3, 0},
		{3, 1},
	})
	if err != nil {
		return err
	}
	spreadEven, err := sha256Pow4(
		[]uint8{21, 10, 0},
		[]Expression{values[6], values[7], values[8]},
	)
	if err != nil {
		return err
	}
	spreadOdd, err := sha256Pow4(
		[]uint8{21, 10, 0},
		[]Expression{values[3], values[4], values[5]},
	)
	if err != nil {
		return err
	}
	twiceOdd, err := multiplyExpressions(
		ConstantExpression(blsfr.NewElement(2)),
		spreadOdd,
	)
	if err != nil {
		return err
	}
	identity := sumExpressions(values[0], values[1], values[2]).Subtract(
		spreadEven.Add(twiceOdd),
	)
	return builder.CreateSelectedGate(selector, []CircuitConstraint{{
		Name:       "Maj",
		Expression: identity,
	}})
}

func configureSHA256HalfCh(
	builder *ConstraintSystemBuilder,
	selector CircuitSelector,
	advice []CircuitColumn,
) error {
	values, err := querySHA256Advice(builder, advice, []sha256AdviceQuery{
		{5, -1},
		{6, -1},
		{1, -1},
		{1, 0},
		{1, 1},
		{3, -1},
		{3, 0},
		{3, 1},
		{4, 0},
		{5, 0},
		{6, 0},
	})
	if err != nil {
		return err
	}
	spreadEven, err := sha256Pow4(
		[]uint8{21, 10, 0},
		[]Expression{values[5], values[6], values[7]},
	)
	if err != nil {
		return err
	}
	spreadOdd, err := sha256Pow4(
		[]uint8{21, 10, 0},
		[]Expression{values[2], values[3], values[4]},
	)
	if err != nil {
		return err
	}
	twiceOdd, err := multiplyExpressions(
		ConstantExpression(blsfr.NewElement(2)),
		spreadOdd,
	)
	if err != nil {
		return err
	}
	return builder.CreateSelectedGate(selector, []CircuitConstraint{
		{
			Name: "Half-Ch spreadded",
			Expression: values[0].Add(values[1]).Subtract(
				spreadEven.Add(twiceOdd),
			),
		},
		{
			Name:       "Half Ch sum (2 terms)",
			Expression: values[8].Add(values[9]).Subtract(values[10]),
		},
	})
}

func configureSHA256BigSigma0(
	builder *ConstraintSystemBuilder,
	selector CircuitSelector,
	advice []CircuitColumn,
) error {
	values, err := querySHA256Advice(builder, advice, []sha256AdviceQuery{
		{5, -1},
		{6, -1},
		{5, 0},
		{6, 0},
		{1, -1},
		{1, 0},
		{1, 1},
		{3, -1},
		{3, 0},
		{3, 1},
	})
	if err != nil {
		return err
	}
	first, err := sha256Pow4(
		[]uint8{30, 20, 11, 0},
		[]Expression{values[3], values[0], values[1], values[2]},
	)
	if err != nil {
		return err
	}
	second, err := sha256Pow4(
		[]uint8{21, 19, 9, 0},
		[]Expression{values[2], values[3], values[0], values[1]},
	)
	if err != nil {
		return err
	}
	third, err := sha256Pow4(
		[]uint8{23, 12, 10, 0},
		[]Expression{values[1], values[2], values[3], values[0]},
	)
	if err != nil {
		return err
	}
	spreadEven, err := sha256Pow4(
		[]uint8{21, 10, 0},
		[]Expression{values[4], values[5], values[6]},
	)
	if err != nil {
		return err
	}
	spreadOdd, err := sha256Pow4(
		[]uint8{21, 10, 0},
		[]Expression{values[7], values[8], values[9]},
	)
	if err != nil {
		return err
	}
	twiceOdd, err := multiplyExpressions(
		ConstantExpression(blsfr.NewElement(2)),
		spreadOdd,
	)
	if err != nil {
		return err
	}
	identity := sumExpressions(first, second, third).Subtract(
		spreadEven.Add(twiceOdd),
	)
	return createSHA256Gate(builder, selector, "Sigma_0", identity)
}

func configureSHA256BigSigma1(
	builder *ConstraintSystemBuilder,
	selector CircuitSelector,
	advice []CircuitColumn,
) error {
	values, err := querySHA256Advice(builder, advice, []sha256AdviceQuery{
		{5, -1},
		{6, -1},
		{5, 0},
		{6, 0},
		{5, 1},
		{1, -1},
		{1, 0},
		{1, 1},
		{3, -1},
		{3, 0},
		{3, 1},
	})
	if err != nil {
		return err
	}
	first, err := sha256Pow4(
		[]uint8{26, 19, 7, 5, 0},
		[]Expression{values[4], values[0], values[1], values[2], values[3]},
	)
	if err != nil {
		return err
	}
	second, err := sha256Pow4(
		[]uint8{27, 21, 14, 2, 0},
		[]Expression{values[3], values[4], values[0], values[1], values[2]},
	)
	if err != nil {
		return err
	}
	third, err := sha256Pow4(
		[]uint8{20, 18, 13, 7, 0},
		[]Expression{values[1], values[2], values[3], values[4], values[0]},
	)
	if err != nil {
		return err
	}
	spreadEven, err := sha256Pow4(
		[]uint8{21, 10, 0},
		[]Expression{values[5], values[6], values[7]},
	)
	if err != nil {
		return err
	}
	spreadOdd, err := sha256Pow4(
		[]uint8{21, 10, 0},
		[]Expression{values[8], values[9], values[10]},
	)
	if err != nil {
		return err
	}
	twiceOdd, err := multiplyExpressions(
		ConstantExpression(blsfr.NewElement(2)),
		spreadOdd,
	)
	if err != nil {
		return err
	}
	identity := sumExpressions(first, second, third).Subtract(
		spreadEven.Add(twiceOdd),
	)
	return createSHA256Gate(builder, selector, "Sigma_1", identity)
}

func configureSHA256SmallSigma0(
	builder *ConstraintSystemBuilder,
	selector CircuitSelector,
	advice []CircuitColumn,
) error {
	values, err := querySHA256SigmaWord(builder, advice)
	if err != nil {
		return err
	}
	first, err := sha256Pow4(
		[]uint8{17, 16, 15, 14, 7, 4, 0},
		[]Expression{
			values[0],
			values[1],
			values[2],
			values[3],
			values[4],
			values[5],
			values[6],
		},
	)
	if err != nil {
		return err
	}
	second, err := sha256Pow4(
		[]uint8{28, 25, 13, 12, 11, 10, 3, 0},
		[]Expression{
			values[6],
			values[7],
			values[0],
			values[1],
			values[2],
			values[3],
			values[4],
			values[5],
		},
	)
	if err != nil {
		return err
	}
	third, err := sha256Pow4(
		[]uint8{31, 24, 21, 17, 14, 2, 1, 0},
		[]Expression{
			values[3],
			values[4],
			values[5],
			values[6],
			values[7],
			values[0],
			values[1],
			values[2],
		},
	)
	if err != nil {
		return err
	}
	identity, err := sha256SigmaIdentity(first, second, third, values[8:])
	if err != nil {
		return err
	}
	return createSHA256Gate(builder, selector, "sigma_0", identity)
}

func configureSHA256SmallSigma1(
	builder *ConstraintSystemBuilder,
	selector CircuitSelector,
	advice []CircuitColumn,
) error {
	values, err := querySHA256SigmaWord(builder, advice)
	if err != nil {
		return err
	}
	first, err := sha256Pow4(
		[]uint8{10, 9, 8, 7, 0},
		[]Expression{values[0], values[1], values[2], values[3], values[4]},
	)
	if err != nil {
		return err
	}
	second, err := sha256Pow4(
		[]uint8{25, 22, 18, 15, 3, 2, 1, 0},
		[]Expression{
			values[4],
			values[5],
			values[6],
			values[7],
			values[0],
			values[1],
			values[2],
			values[3],
		},
	)
	if err != nil {
		return err
	}
	third, err := sha256Pow4(
		[]uint8{31, 30, 23, 20, 16, 13, 1, 0},
		[]Expression{
			values[2],
			values[3],
			values[4],
			values[5],
			values[6],
			values[7],
			values[0],
			values[1],
		},
	)
	if err != nil {
		return err
	}
	identity, err := sha256SigmaIdentity(first, second, third, values[8:])
	if err != nil {
		return err
	}
	return createSHA256Gate(builder, selector, "sigma_1", identity)
}

func querySHA256SigmaWord(
	builder *ConstraintSystemBuilder,
	advice []CircuitColumn,
) ([]Expression, error) {
	return querySHA256Advice(builder, advice, []sha256AdviceQuery{
		{5, -1},
		{6, -1},
		{4, 0},
		{5, 0},
		{6, 0},
		{4, 1},
		{5, 1},
		{6, 1},
		{1, -1},
		{1, 0},
		{1, 1},
		{3, -1},
		{3, 0},
		{3, 1},
	})
}

func sha256SigmaIdentity(
	first Expression,
	second Expression,
	third Expression,
	spreadValues []Expression,
) (Expression, error) {
	spreadEven, err := sha256Pow4(
		[]uint8{21, 10, 0},
		spreadValues[:3],
	)
	if err != nil {
		return Expression{}, err
	}
	spreadOdd, err := sha256Pow4(
		[]uint8{21, 10, 0},
		spreadValues[3:],
	)
	if err != nil {
		return Expression{}, err
	}
	twiceOdd, err := multiplyExpressions(
		ConstantExpression(blsfr.NewElement(2)),
		spreadOdd,
	)
	if err != nil {
		return Expression{}, err
	}
	return sumExpressions(first, second, third).Subtract(
		spreadEven.Add(twiceOdd),
	), nil
}

func configureSHA256Decompose111110(
	builder *ConstraintSystemBuilder,
	selector CircuitSelector,
	advice []CircuitColumn,
) error {
	values, err := querySHA256Advice(builder, advice, []sha256AdviceQuery{
		{0, -1}, {0, 0}, {0, 1}, {4, -1},
	})
	if err != nil {
		return err
	}
	combined, err := sha256Pow2(
		[]uint8{21, 10, 0},
		values[:3],
	)
	if err != nil {
		return err
	}
	return createSHA256Gate(
		builder,
		selector,
		"11-11-10 decomposition",
		combined.Subtract(values[3]),
	)
}

func configureSHA256Decompose109112(
	builder *ConstraintSystemBuilder,
	selector CircuitSelector,
	advice []CircuitColumn,
) error {
	values, err := querySHA256Advice(builder, advice, []sha256AdviceQuery{
		{0, -1},
		{2, -1},
		{0, 0},
		{2, 0},
		{1, -1},
		{3, -1},
		{1, 0},
		{3, 0},
		{4, -1},
		{4, 0},
	})
	if err != nil {
		return err
	}
	plain, err := sha256Pow2(
		[]uint8{22, 13, 2, 0},
		values[:4],
	)
	if err != nil {
		return err
	}
	spread, err := sha256Pow4(
		[]uint8{22, 13, 2, 0},
		values[4:8],
	)
	if err != nil {
		return err
	}
	return builder.CreateSelectedGate(selector, []CircuitConstraint{
		{
			Name:       "10_9_11_2 decomposition plain",
			Expression: plain.Subtract(values[8]),
		},
		{
			Name:       "10_9_11_2 decomposition sprdd",
			Expression: spread.Subtract(values[9]),
		},
	})
}

func configureSHA256Decompose712256(
	builder *ConstraintSystemBuilder,
	selector CircuitSelector,
	advice []CircuitColumn,
) error {
	values, err := querySHA256Advice(builder, advice, []sha256AdviceQuery{
		{0, -1},
		{2, -1},
		{0, 0},
		{2, 0},
		{0, 1},
		{1, -1},
		{3, -1},
		{1, 0},
		{3, 0},
		{1, 1},
		{4, -1},
		{4, 0},
	})
	if err != nil {
		return err
	}
	plain, err := sha256Pow2(
		[]uint8{25, 13, 11, 6, 0},
		values[:5],
	)
	if err != nil {
		return err
	}
	spread, err := sha256Pow4(
		[]uint8{25, 13, 11, 6, 0},
		values[5:10],
	)
	if err != nil {
		return err
	}
	return builder.CreateSelectedGate(selector, []CircuitConstraint{
		{
			Name:       "7_12_2_5_6 decomposition plain",
			Expression: plain.Subtract(values[10]),
		},
		{
			Name:       "7_12_2_5_6 decomposition sprdd",
			Expression: spread.Subtract(values[11]),
		},
	})
}

func configureSHA256Decompose121737343(
	builder *ConstraintSystemBuilder,
	selector CircuitSelector,
	advice []CircuitColumn,
) error {
	values, err := querySHA256Advice(builder, advice, []sha256AdviceQuery{
		{0, -1},
		{2, -1},
		{0, 0},
		{2, 0},
		{0, 1},
		{7, -1},
		{7, 0},
		{7, 1},
		{4, -1},
	})
	if err != nil {
		return err
	}
	plain, err := sha256Pow2(
		[]uint8{20, 19, 18, 17, 10, 7, 3, 0},
		[]Expression{
			values[0],
			values[5],
			values[6],
			values[7],
			values[1],
			values[2],
			values[3],
			values[4],
		},
	)
	if err != nil {
		return err
	}
	one := ConstantExpression(scalarOne())
	checks := make([]Expression, 3)
	for index, value := range values[5:8] {
		checks[index], err = multiplyExpressions(value, value.Subtract(one))
		if err != nil {
			return err
		}
	}
	return builder.CreateSelectedGate(selector, []CircuitConstraint{
		{
			Name:       "12_1x3_7_3_4_3 decomposition ",
			Expression: plain.Subtract(values[8]),
		},
		{Name: "W.1a 1-bit check", Expression: checks[0]},
		{Name: "W.1b 1-bit check", Expression: checks[1]},
		{Name: "W.1c 1-bit check", Expression: checks[2]},
	})
}

func configureSHA256AddMod32(
	builder *ConstraintSystemBuilder,
	selector CircuitSelector,
	advice []CircuitColumn,
) error {
	values, err := querySHA256Advice(builder, advice, []sha256AdviceQuery{
		{5, -1},
		{6, -1},
		{5, 0},
		{6, 0},
		{4, 1},
		{5, 1},
		{6, 1},
		{2, 1},
		{4, -1},
	})
	if err != nil {
		return err
	}
	carry, err := multiplyExpressions(
		values[7],
		ConstantExpression(blsfr.NewElement(1<<32)),
	)
	if err != nil {
		return err
	}
	lhs := sumExpressions(values[:7]...)
	rhs := values[8].Add(carry)
	return createSHA256Gate(
		builder,
		selector,
		"add_mod_2_32",
		lhs.Subtract(rhs),
	)
}

func querySHA256Advice(
	builder *ConstraintSystemBuilder,
	advice []CircuitColumn,
	queries []sha256AdviceQuery,
) ([]Expression, error) {
	values := make([]Expression, len(queries))
	for index, query := range queries {
		if query.column < 0 || query.column >= len(advice) {
			return nil, constraintSystemError("invalid SHA-256 advice column")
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

func sha256Pow2(
	exponents []uint8,
	terms []Expression,
) (Expression, error) {
	if len(exponents) != len(terms) {
		return Expression{}, constraintSystemError(
			"SHA-256 inner-product length mismatch",
		)
	}
	result := ConstantExpression(blsfr.Element{})
	for index, exponent := range exponents {
		if exponent >= 64 {
			return Expression{}, constraintSystemError(fmt.Sprintf(
				"SHA-256 exponent %d exceeds uint64",
				exponent,
			))
		}
		term, err := multiplyExpressions(
			ConstantExpression(blsfr.NewElement(uint64(1)<<exponent)),
			terms[index],
		)
		if err != nil {
			return Expression{}, err
		}
		result = result.Add(term)
	}
	return result, nil
}

func sha256Pow4(
	exponents []uint8,
	terms []Expression,
) (Expression, error) {
	powers := make([]uint8, len(exponents))
	for index, exponent := range exponents {
		if exponent > 31 {
			return Expression{}, constraintSystemError(fmt.Sprintf(
				"SHA-256 base-four exponent %d exceeds uint64",
				exponent,
			))
		}
		powers[index] = 2 * exponent
	}
	return sha256Pow2(powers, terms)
}

func sumExpressions(expressions ...Expression) Expression {
	result := ConstantExpression(blsfr.Element{})
	for _, expression := range expressions {
		result = result.Add(expression)
	}
	return result
}

func createSHA256Gate(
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
