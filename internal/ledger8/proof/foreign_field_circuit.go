// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"math/big"

	blsfp "github.com/consensys/gnark-crypto/ecc/bls12-381/fp"
	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	secpfp "github.com/consensys/gnark-crypto/ecc/secp256k1/fp"
	secpfr "github.com/consensys/gnark-crypto/ecc/secp256k1/fr"
)

type foreignFieldParams struct {
	modulus *big.Int
	logBase uint
	limbs   int
	moduli  []*big.Int
	curveB  *big.Int
}

type foreignAuxiliaryBound struct {
	minimum *big.Int
	maximum *big.Int
}

type foreignIdentityBounds struct {
	kMinimum *big.Int
	uMaximum *big.Int
	values   []foreignAuxiliaryBound
}

type foreignFieldConfig struct {
	x []CircuitColumn
	z []CircuitColumn
	u CircuitColumn
	v []CircuitColumn
}

func secp256k1BaseParams() foreignFieldParams {
	return foreignFieldParams{
		modulus: secpfp.Modulus(),
		logBase: 64,
		limbs:   4,
		moduli:  []*big.Int{foreignPowerOfTwo(128)},
		curveB:  big.NewInt(7),
	}
}

func secp256k1ScalarParams() foreignFieldParams {
	return foreignFieldParams{
		modulus: secpfr.Modulus(),
		logBase: 64,
		limbs:   4,
		moduli: []*big.Int{
			foreignPowerOfTwo(118),
			foreignSubtract(foreignPowerOfTwo(118), big.NewInt(1)),
		},
	}
}

func bls12381BaseParams() foreignFieldParams {
	return foreignFieldParams{
		modulus: blsfp.Modulus(),
		logBase: 56,
		limbs:   7,
		moduli: []*big.Int{
			foreignPowerOfTwo(134),
			foreignSubtract(foreignPowerOfTwo(134), big.NewInt(1)),
		},
		curveB: big.NewInt(4),
	}
}

func foreignFieldColumnCount(params foreignFieldParams) int {
	return params.limbs + max(params.limbs, 1+len(params.moduli))
}

func configureForeignField(
	builder *ConstraintSystemBuilder,
	advice []CircuitColumn,
	params foreignFieldParams,
) (foreignFieldConfig, error) {
	columnCount := foreignFieldColumnCount(params)
	if len(advice) < columnCount {
		return foreignFieldConfig{}, constraintSystemError(
			"foreign field has insufficient advice columns",
		)
	}
	config := foreignFieldConfig{
		x: advice[:params.limbs],
		z: advice[params.limbs : 2*params.limbs],
	}
	config.u = advice[params.limbs]
	config.v = advice[params.limbs+1 : params.limbs+1+len(params.moduli)]
	for _, column := range append(
		append([]CircuitColumn(nil), config.x...),
		config.z...,
	) {
		if err := builder.EnableEquality(column); err != nil {
			return foreignFieldConfig{}, err
		}
	}
	if err := configureForeignMultiplication(builder, config, params); err != nil {
		return foreignFieldConfig{}, err
	}
	if err := configureForeignNormalization(builder, config, params); err != nil {
		return foreignFieldConfig{}, err
	}
	return config, nil
}

func configureForeignMultiplication(
	builder *ConstraintSystemBuilder,
	config foreignFieldConfig,
	params foreignFieldParams,
) error {
	bounds := foreignMultiplicationBounds(params)
	selector := builder.SimpleSelector()
	xs, err := queryForeignAdvice(builder, config.x, 0)
	if err != nil {
		return err
	}
	ys, err := queryForeignAdvice(builder, config.x, 1)
	if err != nil {
		return err
	}
	zs, err := queryForeignAdvice(builder, config.z, 0)
	if err != nil {
		return err
	}
	u, err := builder.QueryAdvice(config.u, 1)
	if err != nil {
		return err
	}
	vs, err := queryForeignAdvice(
		builder,
		config.v[:len(bounds.values)],
		1,
	)
	if err != nil {
		return err
	}
	xys, err := foreignPairwiseProducts(xs, ys)
	if err != nil {
		return err
	}
	basePowers := foreignBasePowers(params, params.modulus)
	doublePowers := foreignDoubleBasePowers(params, params.modulus)
	nativeIdentity, err := foreignMultiplicationIdentity(
		xs,
		ys,
		zs,
		xys,
		u,
		basePowers,
		doublePowers,
		params.modulus,
		bounds.kMinimum,
		Expression{},
		nil,
	)
	if err != nil {
		return err
	}
	constraints := make([]CircuitConstraint, 0, len(bounds.values)+1)
	for index, bound := range bounds.values {
		modulus := params.moduli[index]
		identity, identityErr := foreignMultiplicationIdentity(
			xs,
			ys,
			zs,
			xys,
			u,
			foreignBasePowers(params, modulus),
			foreignDoubleBasePowers(params, modulus),
			params.modulus,
			bounds.kMinimum,
			vs[index],
			&foreignModulusIdentity{
				modulus: modulus,
				minimum: bound.minimum,
			},
		)
		if identityErr != nil {
			return identityErr
		}
		constraints = append(
			constraints,
			CircuitConstraint{Expression: identity},
		)
	}
	constraints = append(
		constraints,
		CircuitConstraint{Expression: nativeIdentity},
	)
	return builder.CreateSelectedGate(selector, constraints)
}

type foreignModulusIdentity struct {
	modulus *big.Int
	minimum *big.Int
}

func foreignMultiplicationIdentity(
	xs []Expression,
	ys []Expression,
	zs []Expression,
	xys []Expression,
	u Expression,
	basePowers []*big.Int,
	doublePowers []*big.Int,
	emulatedModulus *big.Int,
	kMinimum *big.Int,
	v Expression,
	auxiliary *foreignModulusIdentity,
) (Expression, error) {
	identity, err := foreignSumExpressions(doublePowers, xys)
	if err != nil {
		return Expression{}, err
	}
	sumX, err := foreignSumExpressions(basePowers, xs)
	if err != nil {
		return Expression{}, err
	}
	sumY, err := foreignSumExpressions(basePowers, ys)
	if err != nil {
		return Expression{}, err
	}
	sumZ, err := foreignSumExpressions(basePowers, zs)
	if err != nil {
		return Expression{}, err
	}
	identity = identity.Add(sumX).Add(sumY).Subtract(sumZ)
	if auxiliary == nil {
		quotient, multiplyErr := multiplyExpressions(
			u.Add(foreignConstant(kMinimum)),
			foreignConstant(emulatedModulus),
		)
		if multiplyErr != nil {
			return Expression{}, multiplyErr
		}
		return identity.Subtract(quotient), nil
	}
	uTerm, err := multiplyExpressions(
		u,
		foreignConstant(foreignUnsignedRemainder(
			emulatedModulus,
			auxiliary.modulus,
		)),
	)
	if err != nil {
		return Expression{}, err
	}
	kTerm := foreignConstant(foreignUnsignedRemainder(
		foreignMultiply(kMinimum, emulatedModulus),
		auxiliary.modulus,
	))
	vTerm, err := multiplyExpressions(
		v.Add(foreignConstant(auxiliary.minimum)),
		foreignConstant(auxiliary.modulus),
	)
	if err != nil {
		return Expression{}, err
	}
	return identity.Subtract(uTerm).Subtract(kTerm).Subtract(vTerm), nil
}

func configureForeignNormalization(
	builder *ConstraintSystemBuilder,
	config foreignFieldConfig,
	params foreignFieldParams,
) error {
	bounds := foreignNormalizationBounds(params)
	selector := builder.SimpleSelector()
	xs, err := queryForeignAdvice(builder, config.x, 0)
	if err != nil {
		return err
	}
	zs, err := queryForeignAdvice(builder, config.z, 0)
	if err != nil {
		return err
	}
	u, err := builder.QueryAdvice(config.u, 1)
	if err != nil {
		return err
	}
	vs, err := queryForeignAdvice(
		builder,
		config.v[:len(bounds.values)],
		1,
	)
	if err != nil {
		return err
	}
	shift := foreignPowerOfTwo(2 * params.logBase)
	shifted := make([]Expression, len(xs))
	for index := range xs {
		shifted[index] = xs[index].Add(foreignConstant(shift))
	}
	basePowers := foreignBasePowers(params, params.modulus)
	shifts := make([]*big.Int, params.limbs)
	for index := range shifts {
		shifts[index] = shift
	}
	sumShifts := foreignSumBigInts(basePowers, shifts)
	nativeIdentity, err := foreignNormalizationIdentity(
		shifted,
		zs,
		u,
		basePowers,
		sumShifts,
		params.modulus,
		bounds.kMinimum,
		Expression{},
		nil,
	)
	if err != nil {
		return err
	}
	constraints := make([]CircuitConstraint, 0, len(bounds.values)+1)
	for index, bound := range bounds.values {
		modulus := params.moduli[index]
		identity, identityErr := foreignNormalizationIdentity(
			shifted,
			zs,
			u,
			foreignBasePowers(params, modulus),
			foreignUnsignedRemainder(sumShifts, modulus),
			params.modulus,
			bounds.kMinimum,
			vs[index],
			&foreignModulusIdentity{
				modulus: modulus,
				minimum: bound.minimum,
			},
		)
		if identityErr != nil {
			return identityErr
		}
		constraints = append(
			constraints,
			CircuitConstraint{Expression: identity},
		)
	}
	constraints = append(
		constraints,
		CircuitConstraint{Expression: nativeIdentity},
	)
	return builder.CreateSelectedGate(selector, constraints)
}

func foreignNormalizationIdentity(
	shifted []Expression,
	zs []Expression,
	u Expression,
	basePowers []*big.Int,
	sumShifts *big.Int,
	emulatedModulus *big.Int,
	kMinimum *big.Int,
	v Expression,
	auxiliary *foreignModulusIdentity,
) (Expression, error) {
	identity, err := foreignSumExpressions(basePowers, shifted)
	if err != nil {
		return Expression{}, err
	}
	sumZ, err := foreignSumExpressions(basePowers, zs)
	if err != nil {
		return Expression{}, err
	}
	identity = identity.Subtract(sumZ).Subtract(foreignConstant(sumShifts))
	if auxiliary == nil {
		quotient, multiplyErr := multiplyExpressions(
			u.Add(foreignConstant(kMinimum)),
			foreignConstant(emulatedModulus),
		)
		if multiplyErr != nil {
			return Expression{}, multiplyErr
		}
		return identity.Subtract(quotient), nil
	}
	uTerm, err := multiplyExpressions(
		u,
		foreignConstant(foreignUnsignedRemainder(
			emulatedModulus,
			auxiliary.modulus,
		)),
	)
	if err != nil {
		return Expression{}, err
	}
	kTerm := foreignConstant(foreignUnsignedRemainder(
		foreignMultiply(kMinimum, emulatedModulus),
		auxiliary.modulus,
	))
	vTerm, err := multiplyExpressions(
		v.Add(foreignConstant(auxiliary.minimum)),
		foreignConstant(auxiliary.modulus),
	)
	if err != nil {
		return Expression{}, err
	}
	return identity.Subtract(uTerm).Subtract(kTerm).Subtract(vTerm), nil
}

func foreignMultiplicationBounds(
	params foreignFieldParams,
) foreignIdentityBounds {
	base := foreignPowerOfTwo(params.logBase)
	limbMax := foreignSubtract(base, big.NewInt(1))
	limbsMax := foreignRepeated(limbMax, params.limbs)
	limbsMaxSquared := foreignRepeated(
		foreignMultiply(limbMax, limbMax),
		params.limbs*params.limbs,
	)
	basePowers := foreignBasePowers(params, params.modulus)
	doublePowers := foreignDoubleBasePowers(params, params.modulus)
	maxXY := foreignSumBigInts(doublePowers, limbsMaxSquared)
	maxZ := foreignSumBigInts(basePowers, limbsMax)
	expressionBounds := [2]*big.Int{
		foreignNegate(maxZ),
		foreignAdd(maxXY, maxZ, maxZ),
	}
	auxiliaryBounds := make([][2]*big.Int, len(params.moduli))
	for index, modulus := range params.moduli {
		baseModulo := foreignBasePowers(params, modulus)
		doubleModulo := foreignDoubleBasePowers(params, modulus)
		maxXYModulo := foreignSumBigInts(doubleModulo, limbsMaxSquared)
		maxZModulo := foreignSumBigInts(baseModulo, limbsMax)
		auxiliaryBounds[index] = [2]*big.Int{
			foreignNegate(maxZModulo),
			foreignAdd(maxXYModulo, maxZModulo, maxZModulo),
		}
	}
	return foreignComputeIdentityBounds(
		params,
		expressionBounds,
		auxiliaryBounds,
	)
}

func foreignNormalizationBounds(
	params foreignFieldParams,
) foreignIdentityBounds {
	base := foreignPowerOfTwo(params.logBase)
	maxLimb := foreignPowerOfTwo(2 * params.logBase)
	basePowers := foreignBasePowers(params, params.modulus)
	shifts := foreignRepeated(maxLimb, params.limbs)
	sumShifts := foreignSumBigInts(basePowers, shifts)
	zMax := foreignRepeated(foreignSubtract(base, big.NewInt(1)), params.limbs)
	maxZ := foreignSumBigInts(basePowers, zMax)
	expressionBounds := [2]*big.Int{
		foreignSubtract(foreignNegate(maxZ), sumShifts),
		sumShifts,
	}
	auxiliaryBounds := make([][2]*big.Int, len(params.moduli))
	for index, modulus := range params.moduli {
		baseModulo := foreignBasePowers(params, modulus)
		sumShiftModulo := foreignSumBigInts(baseModulo, shifts)
		maxZModulo := foreignSumBigInts(baseModulo, zMax)
		shiftRemainder := foreignUnsignedRemainder(sumShifts, modulus)
		auxiliaryBounds[index] = [2]*big.Int{
			foreignSubtract(foreignNegate(maxZModulo), shiftRemainder),
			foreignSubtract(
				foreignMultiply(big.NewInt(2), sumShiftModulo),
				shiftRemainder,
			),
		}
	}
	return foreignComputeIdentityBounds(
		params,
		expressionBounds,
		auxiliaryBounds,
	)
}

func foreignComputeIdentityBounds(
	params foreignFieldParams,
	expression [2]*big.Int,
	auxiliary [][2]*big.Int,
) foreignIdentityBounds {
	kMinimum := foreignCeilDiv(expression[0], params.modulus)
	kMaximum := foreignFloorDiv(expression[1], params.modulus)
	uMaximum := foreignNextPowerOfTwo(
		foreignAdd(foreignSubtract(kMaximum, kMinimum), big.NewInt(1)),
	)
	lower := foreignSubtract(
		expression[0],
		foreignMultiply(foreignAdd(uMaximum, kMinimum), params.modulus),
	)
	upper := foreignSubtract(
		expression[1],
		foreignMultiply(kMinimum, params.modulus),
	)
	lcm := new(big.Int).Set(blsfr.Modulus())
	necessary := 0
	for necessary < len(params.moduli) {
		if lcm.Cmp(foreignNegate(lower)) > 0 && lcm.Cmp(upper) > 0 {
			break
		}
		lcm = foreignLCM(lcm, params.moduli[necessary])
		necessary++
	}
	values := make([]foreignAuxiliaryBound, necessary)
	for index := range necessary {
		modulus := params.moduli[index]
		kRemainder := foreignUnsignedRemainder(
			foreignMultiply(kMinimum, params.modulus),
			modulus,
		)
		minimumNumerator := foreignSubtract(
			foreignSubtract(
				auxiliary[index][0],
				foreignMultiply(
					uMaximum,
					foreignUnsignedRemainder(params.modulus, modulus),
				),
			),
			kRemainder,
		)
		minimum := foreignCeilDiv(minimumNumerator, modulus)
		maximum := foreignFloorDiv(
			foreignSubtract(auxiliary[index][1], kRemainder),
			modulus,
		)
		values[index] = foreignAuxiliaryBound{
			minimum: minimum,
			maximum: foreignNextPowerOfTwo(
				foreignAdd(foreignSubtract(maximum, minimum), big.NewInt(1)),
			),
		}
	}
	return foreignIdentityBounds{
		kMinimum: kMinimum,
		uMaximum: uMaximum,
		values:   values,
	}
}

func queryForeignAdvice(
	builder *ConstraintSystemBuilder,
	columns []CircuitColumn,
	rotation int32,
) ([]Expression, error) {
	values := make([]Expression, len(columns))
	for index, column := range columns {
		var err error
		values[index], err = builder.QueryAdvice(column, rotation)
		if err != nil {
			return nil, err
		}
	}
	return values, nil
}

func foreignPairwiseProducts(
	left []Expression,
	right []Expression,
) ([]Expression, error) {
	products := make([]Expression, 0, len(left)*len(right))
	for _, leftValue := range left {
		for _, rightValue := range right {
			product, err := multiplyExpressions(leftValue, rightValue)
			if err != nil {
				return nil, err
			}
			products = append(products, product)
		}
	}
	return products, nil
}

func foreignSumExpressions(
	coefficients []*big.Int,
	values []Expression,
) (Expression, error) {
	if len(coefficients) != len(values) {
		return Expression{}, constraintSystemError(
			"foreign expression coefficient count mismatch",
		)
	}
	result := ConstantExpression(blsfr.Element{})
	for index := range values {
		term, err := multiplyExpressions(
			foreignConstant(coefficients[index]),
			values[index],
		)
		if err != nil {
			return Expression{}, err
		}
		result = result.Add(term)
	}
	return result, nil
}

func foreignConstant(value *big.Int) Expression {
	var scalar blsfr.Element
	scalar.SetBigInt(value)
	return ConstantExpression(scalar)
}

func foreignBasePowers(
	params foreignFieldParams,
	modulus *big.Int,
) []*big.Int {
	result := make([]*big.Int, params.limbs)
	for index := range result {
		power := new(big.Int).Exp(
			big.NewInt(2),
			new(big.Int).SetUint64(uint64(params.logBase*uint(index))),
			params.modulus,
		)
		result[index] = foreignUnsignedRemainder(power, modulus)
	}
	return result
}

func foreignDoubleBasePowers(
	params foreignFieldParams,
	modulus *big.Int,
) []*big.Int {
	result := make([]*big.Int, 0, params.limbs*params.limbs)
	for left := range params.limbs {
		for right := range params.limbs {
			exponent := params.logBase * uint(left+right)
			power := new(big.Int).Exp(
				big.NewInt(2),
				new(big.Int).SetUint64(uint64(exponent)),
				params.modulus,
			)
			result = append(
				result,
				foreignUnsignedRemainder(power, modulus),
			)
		}
	}
	return result
}

func foreignSumBigInts(coefficients []*big.Int, values []*big.Int) *big.Int {
	result := new(big.Int)
	for index := range coefficients {
		result.Add(result, foreignMultiply(coefficients[index], values[index]))
	}
	return result
}

func foreignRepeated(value *big.Int, count int) []*big.Int {
	result := make([]*big.Int, count)
	for index := range result {
		result[index] = value
	}
	return result
}

func foreignPowerOfTwo(exponent uint) *big.Int {
	return new(big.Int).Lsh(big.NewInt(1), exponent)
}

func foreignAdd(values ...*big.Int) *big.Int {
	result := new(big.Int)
	for _, value := range values {
		result.Add(result, value)
	}
	return result
}

func foreignSubtract(left *big.Int, right *big.Int) *big.Int {
	return new(big.Int).Sub(left, right)
}

func foreignMultiply(left *big.Int, right *big.Int) *big.Int {
	return new(big.Int).Mul(left, right)
}

func foreignNegate(value *big.Int) *big.Int {
	return new(big.Int).Neg(value)
}

func foreignUnsignedRemainder(value *big.Int, modulus *big.Int) *big.Int {
	return new(big.Int).Mod(value, modulus)
}

func foreignFloorDiv(numerator *big.Int, denominator *big.Int) *big.Int {
	quotient, remainder := new(big.Int), new(big.Int)
	quotient.QuoRem(numerator, denominator, remainder)
	if remainder.Sign() != 0 && numerator.Sign() != denominator.Sign() {
		quotient.Sub(quotient, big.NewInt(1))
	}
	return quotient
}

func foreignCeilDiv(numerator *big.Int, denominator *big.Int) *big.Int {
	quotient, remainder := new(big.Int), new(big.Int)
	quotient.QuoRem(numerator, denominator, remainder)
	if remainder.Sign() != 0 && numerator.Sign() == denominator.Sign() {
		quotient.Add(quotient, big.NewInt(1))
	}
	return quotient
}

func foreignNextPowerOfTwo(value *big.Int) *big.Int {
	return foreignPowerOfTwo(
		uint(foreignSubtract(value, big.NewInt(1)).BitLen()),
	)
}

func foreignLCM(left *big.Int, right *big.Int) *big.Int {
	gcd := new(big.Int).GCD(nil, nil, left, right)
	return new(big.Int).Div(foreignMultiply(left, right), gcd)
}
