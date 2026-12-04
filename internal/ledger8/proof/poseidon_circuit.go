// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	ledgercrypto "github.com/blinklabs-io/gompact/internal/ledger8/crypto"
	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

const (
	poseidonWidth             = 3
	poseidonPartialRoundSkips = 5
	poseidonAdviceColumnCount = poseidonWidth + poseidonPartialRoundSkips
	poseidonFixedColumnCount  = poseidonAdviceColumnCount
	poseidonIdentityCount     = poseidonAdviceColumnCount + 1
)

type poseidonRoundIdentity struct {
	coefficients [poseidonAdviceColumnCount]blsfr.Element
}

func configurePoseidon(
	builder *ConstraintSystemBuilder,
	adviceColumns []CircuitColumn,
	fixedColumns []CircuitColumn,
) error {
	if len(adviceColumns) < poseidonAdviceColumnCount {
		return constraintSystemError("Poseidon requires eight advice columns")
	}
	if len(fixedColumns) < poseidonFixedColumnCount {
		return constraintSystemError("Poseidon requires eight fixed columns")
	}
	registerColumns := adviceColumns[:poseidonAdviceColumnCount]
	constantColumns := fixedColumns[:poseidonFixedColumnCount]
	qFullRound := builder.SimpleSelector()
	qPartialRound := builder.ComplexSelector()
	for _, column := range registerColumns[:poseidonWidth] {
		if err := builder.EnableEquality(column); err != nil {
			return err
		}
	}
	if err := configurePoseidonFullRound(
		builder,
		qFullRound,
		registerColumns,
		constantColumns,
	); err != nil {
		return err
	}
	return configurePoseidonPartialRound(
		builder,
		qPartialRound,
		registerColumns,
		constantColumns,
	)
}

func configurePoseidonFullRound(
	builder *ConstraintSystemBuilder,
	selector CircuitSelector,
	registerColumns []CircuitColumn,
	constantColumns []CircuitColumn,
) error {
	inputs := make([]Expression, poseidonWidth)
	hints := make([]Expression, poseidonWidth)
	for index := range poseidonWidth {
		var err error
		inputs[index], err = builder.QueryAdvice(registerColumns[index], 0)
		if err != nil {
			return err
		}
		hints[index], err = builder.QueryAdvice(
			registerColumns[index+poseidonWidth],
			0,
		)
		if err != nil {
			return err
		}
	}
	outputs, err := queryColumns(
		builder,
		registerColumns[:poseidonWidth],
		1,
	)
	if err != nil {
		return err
	}
	constants, err := queryColumns(
		builder,
		constantColumns[:poseidonWidth],
		0,
	)
	if err != nil {
		return err
	}

	constraints := make([]CircuitConstraint, 0, poseidonWidth*2)
	sboxedInputs := make([]Expression, poseidonWidth)
	for index := range poseidonWidth {
		square, multiplyErr := multiplyExpressions(inputs[index], inputs[index])
		if multiplyErr != nil {
			return multiplyErr
		}
		cube, multiplyErr := multiplyExpressions(inputs[index], square)
		if multiplyErr != nil {
			return multiplyErr
		}
		constraints = append(constraints, CircuitConstraint{
			Expression: cube.Subtract(hints[index]),
		})
		sboxedInputs[index], multiplyErr = multiplyExpressions(
			square,
			hints[index],
		)
		if multiplyErr != nil {
			return multiplyErr
		}
	}
	mds := ledgercrypto.PoseidonMDSMatrix()
	for row := range poseidonWidth {
		identity := constants[row].Subtract(outputs[row])
		for column := range poseidonWidth {
			term, multiplyErr := multiplyExpressions(
				ConstantExpression(mds[row][column]),
				sboxedInputs[column],
			)
			if multiplyErr != nil {
				return multiplyErr
			}
			identity = identity.Add(term)
		}
		constraints = append(constraints, CircuitConstraint{
			Expression: identity,
		})
	}
	return builder.CreateSelectedGate(selector, constraints)
}

func configurePoseidonPartialRound(
	builder *ConstraintSystemBuilder,
	selector CircuitSelector,
	registerColumns []CircuitColumn,
	constantColumns []CircuitColumn,
) error {
	inputs, err := queryColumns(builder, registerColumns, 0)
	if err != nil {
		return err
	}
	constants, err := queryColumns(builder, constantColumns, 0)
	if err != nil {
		return err
	}
	outputs, err := queryColumns(
		builder,
		registerColumns[:poseidonWidth],
		1,
	)
	if err != nil {
		return err
	}
	identities := generatePoseidonRoundIdentities(
		ledgercrypto.PoseidonMDSMatrix(),
	)
	identityExpressions := make([]Expression, len(identities))
	for index, identity := range identities {
		identityExpressions[index], err = poseidonIdentityExpression(
			identity,
			inputs,
		)
		if err != nil {
			return err
		}
	}

	constraints := make(
		[]CircuitConstraint,
		0,
		poseidonAdviceColumnCount,
	)
	for index := range poseidonWidth - 1 {
		constraints = append(constraints, CircuitConstraint{
			Expression: constants[index].
				Subtract(outputs[index]).
				Add(identityExpressions[index]),
		})
	}
	for index := poseidonWidth - 1; index <
		poseidonWidth+poseidonPartialRoundSkips-1; index++ {
		constraints = append(constraints, CircuitConstraint{
			Expression: constants[index].
				Subtract(inputs[index+1]).
				Add(identityExpressions[index]),
		})
	}
	last := poseidonAdviceColumnCount - 1
	constraints = append(constraints, CircuitConstraint{
		Expression: constants[last].
			Subtract(outputs[poseidonWidth-1]).
			Add(identityExpressions[last]),
	})
	return builder.CreateAdditiveGate(selector, constraints)
}

func generatePoseidonRoundIdentities(
	mds [poseidonWidth][poseidonWidth]blsfr.Element,
) [poseidonAdviceColumnCount]poseidonRoundIdentity {
	var identities [poseidonIdentityCount]poseidonRoundIdentity
	one := scalarOne()
	for index := range poseidonWidth {
		identities[index].coefficients[index] = one
	}
	for round := 0; round <= poseidonPartialRoundSkips; round++ {
		current := [poseidonWidth]poseidonRoundIdentity{
			identities[0],
			identities[1],
			{},
		}
		current[poseidonWidth-1].coefficients[poseidonWidth-1+round] = one
		for row := range poseidonWidth - 1 {
			identities[row] = poseidonLinearCombination(current, mds[row])
		}
		identities[poseidonWidth+round] = poseidonLinearCombination(
			current,
			mds[poseidonWidth-1],
		)
	}

	var result [poseidonAdviceColumnCount]poseidonRoundIdentity
	result[0] = identities[0]
	result[1] = identities[1]
	copy(result[poseidonWidth-1:], identities[poseidonWidth:])
	return result
}

func poseidonLinearCombination(
	identities [poseidonWidth]poseidonRoundIdentity,
	coefficients [poseidonWidth]blsfr.Element,
) poseidonRoundIdentity {
	var result poseidonRoundIdentity
	for identityIndex, identity := range identities {
		coefficient := &coefficients[identityIndex]
		for variableIndex := range identity.coefficients {
			var term blsfr.Element
			term.Mul(&identity.coefficients[variableIndex], coefficient)
			result.coefficients[variableIndex].Add(
				&result.coefficients[variableIndex],
				&term,
			)
		}
	}
	return result
}

func poseidonIdentityExpression(
	identity poseidonRoundIdentity,
	variables []Expression,
) (Expression, error) {
	result := ConstantExpression(blsfr.Element{})
	for index, coefficient := range identity.coefficients {
		if coefficient.IsZero() {
			continue
		}
		variable := variables[index]
		if index >= poseidonWidth-1 {
			var err error
			variable, err = poseidonSBoxExpression(variable)
			if err != nil {
				return Expression{}, err
			}
		}
		term, err := multiplyExpressions(
			ConstantExpression(coefficient),
			variable,
		)
		if err != nil {
			return Expression{}, err
		}
		result = result.Add(term)
	}
	return result, nil
}

func poseidonSBoxExpression(value Expression) (Expression, error) {
	square, err := multiplyExpressions(value, value)
	if err != nil {
		return Expression{}, err
	}
	fourth, err := multiplyExpressions(square, square)
	if err != nil {
		return Expression{}, err
	}
	return multiplyExpressions(value, fourth)
}
