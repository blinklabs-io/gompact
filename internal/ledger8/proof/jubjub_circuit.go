// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"fmt"

	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

const jubjubAdviceColumnCount = 9

func configureJubjub(
	builder *ConstraintSystemBuilder,
	adviceColumns []CircuitColumn,
) error {
	if len(adviceColumns) < jubjubAdviceColumnCount {
		return constraintSystemError("Jubjub requires nine advice columns")
	}
	for _, column := range adviceColumns[:7] {
		if err := builder.EnableEquality(column); err != nil {
			return err
		}
	}

	d, err := jubjubD()
	if err != nil {
		return err
	}
	qDouble := builder.SimpleSelector()
	qConditionalAdd := builder.SimpleSelector()
	qMembership := builder.SimpleSelector()
	if err := configureJubjubDouble(
		builder,
		qDouble,
		adviceColumns,
		d,
	); err != nil {
		return err
	}
	if err := configureJubjubConditionalAdd(
		builder,
		qConditionalAdd,
		adviceColumns,
		d,
	); err != nil {
		return err
	}
	return configureJubjubMembership(
		builder,
		qMembership,
		adviceColumns,
		d,
	)
}

func configureJubjubDouble(
	builder *ConstraintSystemBuilder,
	selector CircuitSelector,
	columns []CircuitColumn,
	d blsfr.Element,
) error {
	xp, err := builder.QueryAdvice(columns[5], 0)
	if err != nil {
		return err
	}
	yp, err := builder.QueryAdvice(columns[6], 0)
	if err != nil {
		return err
	}
	xq, err := builder.QueryAdvice(columns[0], 1)
	if err != nil {
		return err
	}
	yq, err := builder.QueryAdvice(columns[1], 1)
	if err != nil {
		return err
	}
	xpSquared, err := builder.QueryAdvice(columns[7], 0)
	if err != nil {
		return err
	}

	xpYP, err := multiplyExpressions(xp, yp)
	if err != nil {
		return err
	}
	ypSquared, err := multiplyExpressions(yp, yp)
	if err != nil {
		return err
	}
	dXPXPYPYP, err := multiplyExpressions(
		ConstantExpression(d),
		xpSquared,
		ypSquared,
	)
	if err != nil {
		return err
	}
	one := ConstantExpression(scalarOne())
	leftX, err := multiplyExpressions(xq, one.Add(dXPXPYPYP))
	if err != nil {
		return err
	}
	leftY, err := multiplyExpressions(yq, one.Subtract(dXPXPYPYP))
	if err != nil {
		return err
	}
	xpTimesXP, err := multiplyExpressions(xp, xp)
	if err != nil {
		return err
	}
	constraints := []CircuitConstraint{
		{Expression: leftX.Subtract(xpYP.Add(xpYP))},
		{Expression: leftY.Subtract(ypSquared.Add(xpSquared))},
		{Expression: xpTimesXP.Subtract(xpSquared)},
	}
	return builder.CreateSelectedGate(selector, constraints)
}

func configureJubjubConditionalAdd(
	builder *ConstraintSystemBuilder,
	selector CircuitSelector,
	columns []CircuitColumn,
	d blsfr.Element,
) error {
	values, err := queryColumns(builder, columns[:7], 0)
	if err != nil {
		return err
	}
	xq, yq := values[0], values[1]
	xs, ys := values[2], values[3]
	b, xr, yr := values[4], values[5], values[6]
	coordinateProduct, err := builder.QueryAdvice(columns[8], 0)
	if err != nil {
		return err
	}

	xqXS, err := multiplyExpressions(xq, xs)
	if err != nil {
		return err
	}
	yqYS, err := multiplyExpressions(yq, ys)
	if err != nil {
		return err
	}
	xqYS, err := multiplyExpressions(xq, ys)
	if err != nil {
		return err
	}
	xsYQ, err := multiplyExpressions(xs, yq)
	if err != nil {
		return err
	}
	bDProduct, err := multiplyExpressions(
		b,
		ConstantExpression(d),
		coordinateProduct,
	)
	if err != nil {
		return err
	}
	one := ConstantExpression(scalarOne())
	leftX, err := multiplyExpressions(xr, one.Add(bDProduct))
	if err != nil {
		return err
	}
	xNumerator, err := multiplyExpressions(
		b,
		xqYS.Add(xsYQ).Subtract(xq),
	)
	if err != nil {
		return err
	}
	leftY, err := multiplyExpressions(yr, one.Subtract(bDProduct))
	if err != nil {
		return err
	}
	yNumerator, err := multiplyExpressions(
		b,
		yqYS.Add(xqXS).Subtract(yq),
	)
	if err != nil {
		return err
	}
	recomputedProduct, err := multiplyExpressions(xq, yq, xs, ys)
	if err != nil {
		return err
	}
	constraints := []CircuitConstraint{
		{Expression: leftX.Subtract(xq.Add(xNumerator))},
		{Expression: leftY.Subtract(yq.Add(yNumerator))},
		{Expression: coordinateProduct.Subtract(recomputedProduct)},
	}
	return builder.CreateSelectedGate(selector, constraints)
}

func configureJubjubMembership(
	builder *ConstraintSystemBuilder,
	selector CircuitSelector,
	columns []CircuitColumn,
	d blsfr.Element,
) error {
	x, err := builder.QueryAdvice(columns[0], 0)
	if err != nil {
		return err
	}
	y, err := builder.QueryAdvice(columns[1], 0)
	if err != nil {
		return err
	}
	xSquared, err := multiplyExpressions(x, x)
	if err != nil {
		return err
	}
	ySquared, err := multiplyExpressions(y, y)
	if err != nil {
		return err
	}
	dX2Y2, err := multiplyExpressions(
		ConstantExpression(d),
		xSquared,
		ySquared,
	)
	if err != nil {
		return err
	}
	identity := ySquared.Subtract(xSquared).Subtract(
		ConstantExpression(scalarOne()).Add(dX2Y2),
	)
	return builder.CreateSelectedGate(
		selector,
		[]CircuitConstraint{{Expression: identity}},
	)
}

func jubjubD() (blsfr.Element, error) {
	var value blsfr.Element
	if _, err := value.SetString(
		"0x2a9318e74bfa2b48f5fd9207e6bd7fd4" +
			"292d7f6d37579d2601065fd6d6343eb1",
	); err != nil {
		return blsfr.Element{}, fmt.Errorf(
			"%w: parse Jubjub d: %w",
			ErrInvalidConstraintSystem,
			err,
		)
	}
	return value, nil
}

func scalarOne() blsfr.Element {
	var one blsfr.Element
	one.SetOne()
	return one
}
