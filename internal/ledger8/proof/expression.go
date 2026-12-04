// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"errors"
	"fmt"
	"math"

	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

var ErrInvalidConstraintExpression = errors.New("invalid constraint expression")

type expressionOp uint8

const (
	expressionConstant expressionOp = iota
	expressionFixed
	expressionAdvice
	expressionInstance
	expressionChallenge
	expressionSelector
	expressionNegate
	expressionAdd
	expressionMultiply
	expressionScale
)

type expressionInstruction struct {
	op     expressionOp
	index  uint32
	scalar blsfr.Element
}

// Expression is an immutable, evaluated-once constraint expression compiled
// into a postfix instruction sequence.
type Expression struct {
	instructions []expressionInstruction
	degree       uint32
}

// ExpressionValues supplies the query and challenge evaluations referenced by
// an Expression.
type ExpressionValues struct {
	Fixed      []blsfr.Element
	Advice     []blsfr.Element
	Instance   []blsfr.Element
	Challenges []blsfr.Element
}

// ConstantExpression returns a scalar constant expression.
func ConstantExpression(value blsfr.Element) Expression {
	return newLeafExpression(expressionConstant, 0, value, 0)
}

// FixedExpression returns a fixed-column query by evaluation index.
func FixedExpression(index uint32) Expression {
	return newLeafExpression(expressionFixed, index, blsfr.Element{}, 1)
}

// AdviceExpression returns an advice-column query by evaluation index.
func AdviceExpression(index uint32) Expression {
	return newLeafExpression(expressionAdvice, index, blsfr.Element{}, 1)
}

// InstanceExpression returns an instance-column query by evaluation index.
func InstanceExpression(index uint32) Expression {
	return newLeafExpression(expressionInstance, index, blsfr.Element{}, 1)
}

// ChallengeExpression returns a transcript challenge by index.
func ChallengeExpression(index uint32) Expression {
	return newLeafExpression(expressionChallenge, index, blsfr.Element{}, 0)
}

// Degree returns the polynomial degree of the expression.
func (e Expression) Degree() uint32 {
	return e.degree
}

// Negated returns -e.
func (e Expression) Negated() Expression {
	return e.unary(expressionNegate, blsfr.Element{})
}

// Add returns e + other.
func (e Expression) Add(other Expression) Expression {
	if e.isConstant(0) {
		return cloneExpression(other)
	}
	if other.isConstant(0) {
		return cloneExpression(e)
	}
	degree := max(e.degree, other.degree)
	return e.binary(other, expressionAdd, degree)
}

// Subtract returns e - other.
func (e Expression) Subtract(other Expression) Expression {
	if e.isConstant(0) {
		return other.Negated()
	}
	if other.isConstant(0) {
		return cloneExpression(e)
	}
	return e.binary(other.Negated(), expressionAdd, max(e.degree, other.degree))
}

// Multiply returns e * other.
func (e Expression) Multiply(other Expression) (Expression, error) {
	if e.isConstant(0) || other.isConstant(0) {
		return ConstantExpression(blsfr.Element{}), nil
	}
	if e.isConstant(1) {
		return cloneExpression(other), nil
	}
	if other.isConstant(1) {
		return cloneExpression(e), nil
	}
	if math.MaxUint32-e.degree < other.degree {
		return Expression{}, fmt.Errorf(
			"%w: polynomial degree overflow",
			ErrInvalidConstraintExpression,
		)
	}
	return e.binary(other, expressionMultiply, e.degree+other.degree), nil
}

func (e Expression) isConstant(value uint64) bool {
	if len(e.instructions) != 1 || e.instructions[0].op != expressionConstant {
		return false
	}
	var expected blsfr.Element
	expected.SetUint64(value)
	return e.instructions[0].scalar.Equal(&expected)
}

// Scale returns scalar * e without increasing its polynomial degree.
func (e Expression) Scale(scalar blsfr.Element) Expression {
	return e.unary(expressionScale, scalar)
}

// Evaluate computes the expression from its indexed input values.
func (e Expression) Evaluate(values ExpressionValues) (blsfr.Element, error) {
	stack := make([]blsfr.Element, 0, len(e.instructions))
	for instructionIndex, instruction := range e.instructions {
		switch instruction.op {
		case expressionConstant:
			stack = append(stack, instruction.scalar)
		case expressionFixed:
			value, err := expressionValue(values.Fixed, instruction.index, "fixed")
			if err != nil {
				return blsfr.Element{}, err
			}
			stack = append(stack, value)
		case expressionAdvice:
			value, err := expressionValue(values.Advice, instruction.index, "advice")
			if err != nil {
				return blsfr.Element{}, err
			}
			stack = append(stack, value)
		case expressionInstance:
			value, err := expressionValue(values.Instance, instruction.index, "instance")
			if err != nil {
				return blsfr.Element{}, err
			}
			stack = append(stack, value)
		case expressionChallenge:
			value, err := expressionValue(
				values.Challenges,
				instruction.index,
				"challenge",
			)
			if err != nil {
				return blsfr.Element{}, err
			}
			stack = append(stack, value)
		case expressionSelector:
			return blsfr.Element{}, fmt.Errorf(
				"%w: unconverted selector at instruction %d",
				ErrInvalidConstraintExpression,
				instructionIndex,
			)
		case expressionNegate, expressionScale:
			if len(stack) < 1 {
				return blsfr.Element{}, expressionStackError(instructionIndex)
			}
			last := len(stack) - 1
			if instruction.op == expressionNegate {
				stack[last].Neg(&stack[last])
			} else {
				stack[last].Mul(&stack[last], &instruction.scalar)
			}
		case expressionAdd, expressionMultiply:
			if len(stack) < 2 {
				return blsfr.Element{}, expressionStackError(instructionIndex)
			}
			right := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			left := len(stack) - 1
			if instruction.op == expressionAdd {
				stack[left].Add(&stack[left], &right)
			} else {
				stack[left].Mul(&stack[left], &right)
			}
		default:
			return blsfr.Element{}, fmt.Errorf(
				"%w: unknown instruction %d at index %d",
				ErrInvalidConstraintExpression,
				instruction.op,
				instructionIndex,
			)
		}
	}
	if len(stack) != 1 {
		return blsfr.Element{}, fmt.Errorf(
			"%w: evaluation ended with %d values",
			ErrInvalidConstraintExpression,
			len(stack),
		)
	}
	return stack[0], nil
}

func newLeafExpression(
	op expressionOp,
	index uint32,
	scalar blsfr.Element,
	degree uint32,
) Expression {
	return Expression{
		instructions: []expressionInstruction{{
			op:     op,
			index:  index,
			scalar: scalar,
		}},
		degree: degree,
	}
}

func (e Expression) unary(
	op expressionOp,
	scalar blsfr.Element,
) Expression {
	instructions := append([]expressionInstruction(nil), e.instructions...)
	instructions = append(instructions, expressionInstruction{
		op:     op,
		scalar: scalar,
	})
	return Expression{instructions: instructions, degree: e.degree}
}

func (e Expression) binary(
	other Expression,
	op expressionOp,
	degree uint32,
) Expression {
	instructions := make(
		[]expressionInstruction,
		0,
		len(e.instructions)+len(other.instructions)+1,
	)
	instructions = append(instructions, e.instructions...)
	instructions = append(instructions, other.instructions...)
	instructions = append(instructions, expressionInstruction{op: op})
	return Expression{instructions: instructions, degree: degree}
}

func expressionValue(
	values []blsfr.Element,
	index uint32,
	kind string,
) (blsfr.Element, error) {
	if uint64(index) >= uint64(len(values)) { // #nosec G115 -- widening conversions
		return blsfr.Element{}, fmt.Errorf(
			"%w: %s index %d exceeds %d values",
			ErrInvalidConstraintExpression,
			kind,
			index,
			len(values),
		)
	}
	return values[index], nil
}

func expressionStackError(instructionIndex int) error {
	return fmt.Errorf(
		"%w: stack underflow at instruction %d",
		ErrInvalidConstraintExpression,
		instructionIndex,
	)
}
