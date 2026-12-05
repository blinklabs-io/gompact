// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"math/big"

	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

type foreignECCGate uint8

const (
	foreignECCOnCurve foreignECCGate = iota
	foreignECCSlope
	foreignECCTangent
	foreignECCLambdaSquared
)

func foreignECCColumnCount(params foreignFieldParams) int {
	return params.limbs + max(params.limbs, 2+len(params.moduli)) + 1
}

func configureForeignECC(
	builder *ConstraintSystemBuilder,
	field foreignFieldConfig,
	advice []CircuitColumn,
	params foreignFieldParams,
) error {
	if len(advice) < foreignECCColumnCount(params) {
		return constraintSystemError(
			"foreign curve has insufficient advice columns",
		)
	}
	conditionIndex := len(field.x) + len(field.v) + 1
	condition := advice[conditionIndex]
	if err := builder.EnableEquality(condition); err != nil {
		return err
	}
	if err := configureForeignECCOnCurve(
		builder,
		field,
		condition,
		params,
	); err != nil {
		return err
	}
	if err := configureForeignECCSlope(
		builder,
		field,
		condition,
		params,
	); err != nil {
		return err
	}
	if err := configureForeignECCTangent(
		builder,
		field,
		condition,
		params,
	); err != nil {
		return err
	}
	if err := configureForeignECCLambdaSquared(
		builder,
		field,
		condition,
		params,
	); err != nil {
		return err
	}
	return configureForeignECCMultiSelect(builder, field, advice)
}

func configureForeignECCOnCurve(
	builder *ConstraintSystemBuilder,
	field foreignFieldConfig,
	conditionColumn CircuitColumn,
	params foreignFieldParams,
) error {
	bounds := foreignECCBounds(params, foreignECCOnCurve)
	selector := builder.SimpleSelector()
	condition, err := builder.QueryAdvice(conditionColumn, 1)
	if err != nil {
		return err
	}
	xs, err := queryForeignAdvice(builder, field.x, 0)
	if err != nil {
		return err
	}
	ys, err := queryForeignAdvice(builder, field.x, 1)
	if err != nil {
		return err
	}
	zs, err := queryForeignAdvice(builder, field.z, 0)
	if err != nil {
		return err
	}
	u, err := builder.QueryAdvice(field.u, 1)
	if err != nil {
		return err
	}
	vs, err := queryForeignAdvice(builder, field.v[:len(bounds.values)], 1)
	if err != nil {
		return err
	}
	xzs, err := foreignPairwiseProducts(xs, zs)
	if err != nil {
		return err
	}
	ySquares, err := foreignPairwiseProducts(ys, ys)
	if err != nil {
		return err
	}
	return createForeignECCGate(
		builder,
		selector,
		condition,
		u,
		vs,
		bounds,
		params,
		func(base, double []*big.Int) (Expression, error) {
			sumY, sumErr := foreignSumExpressions(base, ys)
			if sumErr != nil {
				return Expression{}, sumErr
			}
			twiceY, sumErr := multiplyExpressions(
				foreignConstant(big.NewInt(2)),
				sumY,
			)
			if sumErr != nil {
				return Expression{}, sumErr
			}
			sumY2, sumErr := foreignSumExpressions(double, ySquares)
			if sumErr != nil {
				return Expression{}, sumErr
			}
			sumXZ, sumErr := foreignSumExpressions(double, xzs)
			if sumErr != nil {
				return Expression{}, sumErr
			}
			sumZ, sumErr := foreignSumExpressions(base, zs)
			if sumErr != nil {
				return Expression{}, sumErr
			}
			sumX, sumErr := foreignSumExpressions(base, xs)
			if sumErr != nil {
				return Expression{}, sumErr
			}
			return twiceY.Add(sumY2).Subtract(
				sumXZ.Add(sumZ).Add(sumX).Add(foreignConstant(params.curveB)),
			), nil
		},
	)
}

func configureForeignECCSlope(
	builder *ConstraintSystemBuilder,
	field foreignFieldConfig,
	conditionColumn CircuitColumn,
	params foreignFieldParams,
) error {
	bounds := foreignECCBounds(params, foreignECCSlope)
	selector := builder.SimpleSelector()
	condition, err := builder.QueryAdvice(conditionColumn, 1)
	if err != nil {
		return err
	}
	pxs, err := queryForeignAdvice(builder, field.x, -1)
	if err != nil {
		return err
	}
	pys, err := queryForeignAdvice(builder, field.x, 0)
	if err != nil {
		return err
	}
	qxs, err := queryForeignAdvice(builder, field.z, -1)
	if err != nil {
		return err
	}
	qys, err := queryForeignAdvice(builder, field.z, 0)
	if err != nil {
		return err
	}
	lambdas, err := queryForeignAdvice(builder, field.x, 1)
	if err != nil {
		return err
	}
	u, err := builder.QueryAdvice(field.u, 1)
	if err != nil {
		return err
	}
	vs, err := queryForeignAdvice(builder, field.v[:len(bounds.values)], 1)
	if err != nil {
		return err
	}
	lambdaPX, err := foreignPairwiseProducts(lambdas, pxs)
	if err != nil {
		return err
	}
	lambdaQX, err := foreignPairwiseProducts(lambdas, qxs)
	if err != nil {
		return err
	}
	return createForeignECCGate(
		builder,
		selector,
		condition,
		u,
		vs,
		bounds,
		params,
		func(base, double []*big.Int) (Expression, error) {
			sumQY, sumErr := foreignSumExpressions(base, qys)
			if sumErr != nil {
				return Expression{}, sumErr
			}
			signedQY, sumErr := multiplyExpressions(condition, sumQY)
			if sumErr != nil {
				return Expression{}, sumErr
			}
			sumPY, sumErr := foreignSumExpressions(base, pys)
			if sumErr != nil {
				return Expression{}, sumErr
			}
			sumQX, sumErr := foreignSumExpressions(base, qxs)
			if sumErr != nil {
				return Expression{}, sumErr
			}
			sumPX, sumErr := foreignSumExpressions(base, pxs)
			if sumErr != nil {
				return Expression{}, sumErr
			}
			sumLQX, sumErr := foreignSumExpressions(double, lambdaQX)
			if sumErr != nil {
				return Expression{}, sumErr
			}
			sumLPX, sumErr := foreignSumExpressions(double, lambdaPX)
			if sumErr != nil {
				return Expression{}, sumErr
			}
			return condition.Subtract(foreignConstant(big.NewInt(1))).
				Add(signedQY).
				Subtract(sumPY).
				Subtract(sumQX).
				Add(sumPX).
				Subtract(sumLQX).
				Add(sumLPX), nil
		},
	)
}

func configureForeignECCTangent(
	builder *ConstraintSystemBuilder,
	field foreignFieldConfig,
	conditionColumn CircuitColumn,
	params foreignFieldParams,
) error {
	bounds := foreignECCBounds(params, foreignECCTangent)
	selector := builder.SimpleSelector()
	condition, err := builder.QueryAdvice(conditionColumn, 1)
	if err != nil {
		return err
	}
	pxs, err := queryForeignAdvice(builder, field.x, 0)
	if err != nil {
		return err
	}
	pys, err := queryForeignAdvice(builder, field.z, 0)
	if err != nil {
		return err
	}
	lambdas, err := queryForeignAdvice(builder, field.x, 1)
	if err != nil {
		return err
	}
	u, err := builder.QueryAdvice(field.u, 1)
	if err != nil {
		return err
	}
	vs, err := queryForeignAdvice(builder, field.v[:len(bounds.values)], 1)
	if err != nil {
		return err
	}
	pxSquares, err := foreignPairwiseProducts(pxs, pxs)
	if err != nil {
		return err
	}
	lambdaPY, err := foreignPairwiseProducts(lambdas, pys)
	if err != nil {
		return err
	}
	return createForeignECCGate(
		builder,
		selector,
		condition,
		u,
		vs,
		bounds,
		params,
		func(base, double []*big.Int) (Expression, error) {
			sumPX, sumErr := foreignSumExpressions(base, pxs)
			if sumErr != nil {
				return Expression{}, sumErr
			}
			twicePX, sumErr := multiplyExpressions(
				foreignConstant(big.NewInt(2)),
				sumPX,
			)
			if sumErr != nil {
				return Expression{}, sumErr
			}
			sumPX2, sumErr := foreignSumExpressions(double, pxSquares)
			if sumErr != nil {
				return Expression{}, sumErr
			}
			left, sumErr := multiplyExpressions(
				foreignConstant(big.NewInt(3)),
				twicePX.Add(sumPX2),
			)
			if sumErr != nil {
				return Expression{}, sumErr
			}
			sumPY, sumErr := foreignSumExpressions(base, pys)
			if sumErr != nil {
				return Expression{}, sumErr
			}
			sumLambda, sumErr := foreignSumExpressions(base, lambdas)
			if sumErr != nil {
				return Expression{}, sumErr
			}
			sumLambdaPY, sumErr := foreignSumExpressions(double, lambdaPY)
			if sumErr != nil {
				return Expression{}, sumErr
			}
			right, sumErr := multiplyExpressions(
				foreignConstant(big.NewInt(2)),
				sumPY.Add(sumLambda).Add(sumLambdaPY),
			)
			if sumErr != nil {
				return Expression{}, sumErr
			}
			return left.Add(foreignConstant(big.NewInt(1))).Subtract(right), nil
		},
	)
}

func configureForeignECCLambdaSquared(
	builder *ConstraintSystemBuilder,
	field foreignFieldConfig,
	conditionColumn CircuitColumn,
	params foreignFieldParams,
) error {
	bounds := foreignECCBounds(params, foreignECCLambdaSquared)
	selector := builder.SimpleSelector()
	condition, err := builder.QueryAdvice(conditionColumn, 1)
	if err != nil {
		return err
	}
	pxs, err := queryForeignAdvice(builder, field.x, -1)
	if err != nil {
		return err
	}
	qxs, err := queryForeignAdvice(builder, field.x, 0)
	if err != nil {
		return err
	}
	rxs, err := queryForeignAdvice(builder, field.z, 0)
	if err != nil {
		return err
	}
	lambdas, err := queryForeignAdvice(builder, field.x, 1)
	if err != nil {
		return err
	}
	u, err := builder.QueryAdvice(field.u, 1)
	if err != nil {
		return err
	}
	vs, err := queryForeignAdvice(builder, field.v[:len(bounds.values)], 1)
	if err != nil {
		return err
	}
	lambdaSquares, err := foreignPairwiseProducts(lambdas, lambdas)
	if err != nil {
		return err
	}
	return createForeignECCGate(
		builder,
		selector,
		condition,
		u,
		vs,
		bounds,
		params,
		func(base, double []*big.Int) (Expression, error) {
			sumPX, sumErr := foreignSumExpressions(base, pxs)
			if sumErr != nil {
				return Expression{}, sumErr
			}
			sumQX, sumErr := foreignSumExpressions(base, qxs)
			if sumErr != nil {
				return Expression{}, sumErr
			}
			sumRX, sumErr := foreignSumExpressions(base, rxs)
			if sumErr != nil {
				return Expression{}, sumErr
			}
			sumLambda, sumErr := foreignSumExpressions(base, lambdas)
			if sumErr != nil {
				return Expression{}, sumErr
			}
			twiceLambda, sumErr := multiplyExpressions(
				foreignConstant(big.NewInt(2)),
				sumLambda,
			)
			if sumErr != nil {
				return Expression{}, sumErr
			}
			sumLambda2, sumErr := foreignSumExpressions(double, lambdaSquares)
			if sumErr != nil {
				return Expression{}, sumErr
			}
			return foreignConstant(big.NewInt(2)).
				Add(sumPX).
				Add(sumQX).
				Add(sumRX).
				Subtract(twiceLambda).
				Subtract(sumLambda2), nil
		},
	)
}

func createForeignECCGate(
	builder *ConstraintSystemBuilder,
	selector CircuitSelector,
	condition Expression,
	u Expression,
	vs []Expression,
	bounds foreignIdentityBounds,
	params foreignFieldParams,
	core func([]*big.Int, []*big.Int) (Expression, error),
) error {
	constraints := make([]CircuitConstraint, 0, len(bounds.values)+1)
	for index, bound := range bounds.values {
		modulus := params.moduli[index]
		identity, err := core(
			foreignBasePowers(params, modulus),
			foreignDoubleBasePowers(params, modulus),
		)
		if err != nil {
			return err
		}
		uTerm, err := multiplyExpressions(
			u,
			foreignConstant(foreignUnsignedRemainder(params.modulus, modulus)),
		)
		if err != nil {
			return err
		}
		kTerm := foreignConstant(foreignUnsignedRemainder(
			foreignMultiply(bounds.kMinimum, params.modulus),
			modulus,
		))
		vTerm, err := multiplyExpressions(
			vs[index].Add(foreignConstant(bound.minimum)),
			foreignConstant(modulus),
		)
		if err != nil {
			return err
		}
		inner := identity.Subtract(uTerm).Subtract(kTerm).Subtract(vTerm)
		selected, err := multiplyExpressions(condition, inner)
		if err != nil {
			return err
		}
		constraints = append(
			constraints,
			CircuitConstraint{Expression: selected},
		)
	}
	identity, err := core(
		foreignBasePowers(params, params.modulus),
		foreignDoubleBasePowers(params, params.modulus),
	)
	if err != nil {
		return err
	}
	quotient, err := multiplyExpressions(
		u.Add(foreignConstant(bounds.kMinimum)),
		foreignConstant(params.modulus),
	)
	if err != nil {
		return err
	}
	selected, err := multiplyExpressions(condition, identity.Subtract(quotient))
	if err != nil {
		return err
	}
	constraints = append(constraints, CircuitConstraint{Expression: selected})
	return builder.CreateSelectedGate(selector, constraints)
}

func configureForeignECCMultiSelect(
	builder *ConstraintSystemBuilder,
	field foreignFieldConfig,
	advice []CircuitColumn,
) error {
	selector := builder.ComplexSelector()
	indexColumn := advice[len(advice)-1]
	if err := builder.EnableEquality(indexColumn); err != nil {
		return err
	}
	tagColumn := builder.FixedColumn()
	selected, err := builder.QuerySelector(selector)
	if err != nil {
		return err
	}
	notSelected := ConstantExpression(blsfr.NewElement(1)).Subtract(selected)
	columns := make([]CircuitColumn, 0, 1+len(field.x)+len(field.z))
	columns = append(columns, indexColumn)
	columns = append(columns, field.x...)
	columns = append(columns, field.z...)
	pairs := make([]CircuitLookup, 0, len(columns)+1)
	for _, column := range columns {
		value, queryErr := builder.QueryAdvice(column, 0)
		if queryErr != nil {
			return queryErr
		}
		table, multiplyErr := multiplyExpressions(notSelected, value)
		if multiplyErr != nil {
			return multiplyErr
		}
		pairs = append(pairs, CircuitLookup{Input: value, Table: table})
	}
	tag, err := builder.QueryFixed(tagColumn, 0)
	if err != nil {
		return err
	}
	tagTable, err := multiplyExpressions(notSelected, tag)
	if err != nil {
		return err
	}
	pairs = append(pairs, CircuitLookup{Input: tag, Table: tagTable})
	return builder.LookupAny(pairs)
}

func foreignECCBounds(
	params foreignFieldParams,
	gate foreignECCGate,
) foreignIdentityBounds {
	base := foreignPowerOfTwo(params.logBase)
	limbMaximum := foreignSubtract(base, big.NewInt(1))
	limbs := foreignRepeated(limbMaximum, params.limbs)
	limbsSquared := foreignRepeated(
		foreignMultiply(limbMaximum, limbMaximum),
		params.limbs*params.limbs,
	)
	compute := func(modulus *big.Int) [2]*big.Int {
		basePowers := foreignBasePowers(params, modulus)
		doublePowers := foreignDoubleBasePowers(params, modulus)
		linear := foreignSumBigInts(basePowers, limbs)
		quadratic := foreignSumBigInts(doublePowers, limbsSquared)
		switch gate {
		case foreignECCOnCurve:
			curveB := foreignUnsignedRemainder(params.curveB, modulus)
			return [2]*big.Int{
				foreignNegate(foreignAdd(quadratic, linear, linear, curveB)),
				foreignAdd(foreignMultiply(big.NewInt(2), linear), quadratic),
			}
		case foreignECCSlope:
			return [2]*big.Int{
				foreignNegate(foreignAdd(
					big.NewInt(2),
					linear,
					linear,
					linear,
					quadratic,
				)),
				foreignAdd(linear, linear, quadratic),
			}
		case foreignECCTangent:
			return [2]*big.Int{
				foreignAdd(
					foreignNegate(foreignMultiply(
						big.NewInt(2),
						foreignAdd(linear, linear, quadratic),
					)),
					big.NewInt(1),
				),
				foreignAdd(
					foreignMultiply(
						big.NewInt(3),
						foreignAdd(linear, linear, quadratic),
					),
					big.NewInt(1),
				),
			}
		case foreignECCLambdaSquared:
			return [2]*big.Int{
				foreignSubtract(
					big.NewInt(2),
					foreignAdd(
						foreignMultiply(big.NewInt(2), linear),
						quadratic,
					),
				),
				foreignAdd(big.NewInt(2), linear, linear, linear),
			}
		default:
			panic("unknown foreign ECC gate")
		}
	}
	expression := compute(params.modulus)
	auxiliary := make([][2]*big.Int, len(params.moduli))
	for index, modulus := range params.moduli {
		auxiliary[index] = compute(modulus)
	}
	return foreignComputeIdentityBounds(params, expression, auxiliary)
}
