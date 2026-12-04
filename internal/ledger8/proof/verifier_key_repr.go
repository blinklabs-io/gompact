// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

var ErrInvalidVerifierKeyRepresentation = errors.New(
	"invalid ledger-8 verifier key representation",
)

var verifierKeyPersonalization = [16]byte{
	'H', 'a', 'l', 'o', '2', '-', 'V', 'e',
	'r', 'i', 'f', 'y', '-', 'K', 'e', 'y',
}

// VerifierKeyRepresentation returns the field element mixed into each proof
// for this immutable verification plan.
func (plan VerificationPlan) VerifierKeyRepresentation() (blsfr.Element, error) {
	if !plan.valid {
		return blsfr.Element{}, fmt.Errorf(
			"%w: uninitialized verification plan",
			ErrInvalidVerifierKeyRepresentation,
		)
	}
	return plan.vkRepr, nil
}

func deriveVerifierKeyRepresentation(
	key VerifierKey,
	metadata CircuitMetadata,
	domain EvaluationDomain,
) (blsfr.Element, error) {
	pinnedCS, err := formatPinnedConstraintSystem(metadata)
	if err != nil {
		return blsfr.Element{}, err
	}

	commitmentCount := len(key.FixedCommitments) + len(key.PermutationCommitments)
	buffer := make(
		[]byte,
		0,
		10+bls12381.SizeOfG1AffineUncompressed*commitmentCount,
	)
	buffer = append(buffer, verifierKeyVersion, key.K)
	buffer = appendUint32LE(
		buffer,
		uint32(len(key.FixedCommitments)),
	) // #nosec G115 -- validated by key decoding
	buffer = appendRawCommitments(buffer, key.FixedCommitments)
	buffer = appendUint32LE(
		buffer,
		uint32(len(key.PermutationCommitments)), // #nosec G115 -- validated by key decoding
	)
	buffer = appendRawCommitments(buffer, key.PermutationCommitments)
	buffer = append(buffer, formatPinnedDomain(domain)...)
	buffer = append(buffer, pinnedCS...)

	digest := blake2bPersonalizedSum512(buffer, verifierKeyPersonalization)
	reverse(digest[:])
	var representation blsfr.Element
	representation.SetBytes(digest[:])
	return representation, nil
}

func appendUint32LE(buffer []byte, value uint32) []byte {
	var encoded [4]byte
	binary.LittleEndian.PutUint32(encoded[:], value)
	return append(buffer, encoded[:]...)
}

func appendRawCommitments(
	buffer []byte,
	commitments []bls12381.G1Affine,
) []byte {
	for index := range commitments {
		encoded := commitments[index].RawBytes()
		buffer = append(buffer, encoded[:]...)
	}
	return buffer
}

func formatPinnedDomain(domain EvaluationDomain) string {
	return fmt.Sprintf(
		"PinnedEvaluationDomain { k: %d, extended_k: %d, omega: %s }",
		domain.k,
		domain.extendedK,
		formatScalarDebug(domain.omega),
	)
}

func formatPinnedConstraintSystem(metadata CircuitMetadata) (string, error) {
	var result strings.Builder
	result.WriteString("PinnedConstraintSystem { num_fixed_columns: ")
	result.WriteString(strconv.Itoa(metadata.FixedColumns))
	result.WriteString(", num_advice_columns: ")
	result.WriteString(strconv.Itoa(len(metadata.AdvicePhases)))
	result.WriteString(", num_instance_columns: ")
	result.WriteString(strconv.Itoa(metadata.InstanceColumns))
	result.WriteString(", num_selectors: 0")
	if len(metadata.ChallengePhases) > 0 {
		result.WriteString(", num_challenges: ")
		result.WriteString(strconv.Itoa(len(metadata.ChallengePhases)))
		result.WriteString(", advice_column_phase: ")
		result.WriteString(formatPhases(metadata.AdvicePhases))
		result.WriteString(", challenge_phase: ")
		result.WriteString(formatPhases(metadata.ChallengePhases))
	}

	result.WriteString(", gates: ")
	gates, err := formatExpressions(metadata.GateExpressions, metadata)
	if err != nil {
		return "", err
	}
	result.WriteString(gates)
	result.WriteString(", advice_queries: ")
	adviceQueries, err := formatAdviceQueries(
		metadata.AdviceQueries,
		metadata.AdvicePhases,
	)
	if err != nil {
		return "", err
	}
	result.WriteString(adviceQueries)
	result.WriteString(", instance_queries: ")
	result.WriteString(formatInstanceQueries(metadata.InstanceQueries))
	result.WriteString(", fixed_queries: ")
	result.WriteString(formatPolynomialQueries(metadata.FixedQueries, "Fixed"))
	result.WriteString(", permutation: Argument { columns: ")
	permutation, err := formatPermutationColumns(metadata)
	if err != nil {
		return "", err
	}
	result.WriteString(permutation)
	result.WriteString(" }, lookups: [")
	for index, lookup := range metadata.LookupArguments {
		if index > 0 {
			result.WriteString(", ")
		}
		input, err := formatExpressions(lookup.Input, metadata)
		if err != nil {
			return "", err
		}
		table, err := formatExpressions(lookup.Table, metadata)
		if err != nil {
			return "", err
		}
		result.WriteString("Argument { input_expressions: ")
		result.WriteString(input)
		result.WriteString(", table_expressions: ")
		result.WriteString(table)
		result.WriteString(" }")
	}
	result.WriteString("], trashcans: [")
	for index, trash := range metadata.TrashArguments {
		if index > 0 {
			result.WriteString(", ")
		}
		selector, err := formatExpression(trash.Selector, metadata)
		if err != nil {
			return "", err
		}
		constraints, err := formatExpressions(trash.Constraints, metadata)
		if err != nil {
			return "", err
		}
		result.WriteString("Argument { name: ")
		result.WriteString(strconv.Quote(trash.Name))
		result.WriteString(", selector: ")
		result.WriteString(selector)
		result.WriteString(", constraint_expressions: ")
		result.WriteString(constraints)
		result.WriteString(" }")
	}
	result.WriteString("], constants: [")
	for index, column := range metadata.Constants {
		if index > 0 {
			result.WriteString(", ")
		}
		result.WriteString(formatColumn(column, "Fixed"))
	}
	result.WriteString("], minimum_degree: ")
	if metadata.MinimumDegree == 0 && !metadata.HasMinimumDegree {
		result.WriteString("None")
	} else {
		result.WriteString("Some(")
		result.WriteString(strconv.Itoa(metadata.MinimumDegree))
		result.WriteByte(')')
	}
	result.WriteString(" }")
	return result.String(), nil
}

func formatPhases(phases []uint8) string {
	var result strings.Builder
	result.WriteByte('[')
	for index, phase := range phases {
		if index > 0 {
			result.WriteString(", ")
		}
		result.WriteString("Phase(")
		result.WriteString(strconv.FormatUint(uint64(phase), 10))
		result.WriteByte(')')
	}
	result.WriteByte(']')
	return result.String()
}

func formatPolynomialQueries(queries []PolynomialQuery, kind string) string {
	var result strings.Builder
	result.WriteByte('[')
	for index, query := range queries {
		if index > 0 {
			result.WriteString(", ")
		}
		result.WriteByte('(')
		result.WriteString(formatColumn(query.Column, kind))
		result.WriteString(", Rotation(")
		result.WriteString(strconv.FormatInt(int64(query.Rotation), 10))
		result.WriteString("))")
	}
	result.WriteByte(']')
	return result.String()
}

func formatAdviceQueries(
	queries []PolynomialQuery,
	phases []uint8,
) (string, error) {
	var result strings.Builder
	result.WriteByte('[')
	for index, query := range queries {
		if query.Column < 0 || query.Column >= len(phases) {
			return "", verifierKeyRepresentationError("invalid advice query column")
		}
		if index > 0 {
			result.WriteString(", ")
		}
		result.WriteByte('(')
		result.WriteString(formatAdviceColumn(query.Column, phases[query.Column]))
		result.WriteString(", Rotation(")
		result.WriteString(strconv.FormatInt(int64(query.Rotation), 10))
		result.WriteString("))")
	}
	result.WriteByte(']')
	return result.String(), nil
}

func formatInstanceQueries(queries []InstanceQuery) string {
	var result strings.Builder
	result.WriteByte('[')
	for index, query := range queries {
		if index > 0 {
			result.WriteString(", ")
		}
		result.WriteByte('(')
		result.WriteString(formatColumn(query.Column, "Instance"))
		result.WriteString(", Rotation(")
		result.WriteString(strconv.FormatInt(int64(query.Rotation), 10))
		result.WriteString("))")
	}
	result.WriteByte(']')
	return result.String()
}

func formatPermutationColumns(metadata CircuitMetadata) (string, error) {
	var result strings.Builder
	result.WriteByte('[')
	for index, column := range metadata.PermutationColumns {
		if index > 0 {
			result.WriteString(", ")
		}
		var queryColumn int
		var kind string
		switch column.Kind {
		case AdviceColumn:
			kind = "Advice"
			if column.Evaluation < 0 || column.Evaluation >= len(metadata.AdviceQueries) {
				return "", verifierKeyRepresentationError("invalid advice permutation column")
			}
			queryColumn = metadata.AdviceQueries[column.Evaluation].Column
		case FixedColumn:
			kind = "Fixed"
			if column.Evaluation < 0 || column.Evaluation >= len(metadata.FixedQueries) {
				return "", verifierKeyRepresentationError("invalid fixed permutation column")
			}
			queryColumn = metadata.FixedQueries[column.Evaluation].Column
		case InstanceColumn:
			kind = "Instance"
			if column.Evaluation < 0 || column.Evaluation >= len(metadata.InstanceQueries) {
				return "", verifierKeyRepresentationError("invalid instance permutation column")
			}
			queryColumn = metadata.InstanceQueries[column.Evaluation].Column
		default:
			return "", verifierKeyRepresentationError("unknown permutation column kind")
		}
		if column.Kind == AdviceColumn {
			if queryColumn < 0 || queryColumn >= len(metadata.AdvicePhases) {
				return "", verifierKeyRepresentationError("invalid advice permutation column")
			}
			result.WriteString(formatAdviceColumn(
				queryColumn,
				metadata.AdvicePhases[queryColumn],
			))
		} else {
			result.WriteString(formatColumn(queryColumn, kind))
		}
	}
	result.WriteByte(']')
	return result.String(), nil
}

func formatColumn(index int, kind string) string {
	return fmt.Sprintf(
		"Column { index: %d, column_type: %s }",
		index,
		kind,
	)
}

func formatAdviceColumn(index int, phase uint8) string {
	if phase == 0 {
		return formatColumn(index, "Advice")
	}
	return fmt.Sprintf(
		"Column { index: %d, column_type: Advice { phase: Phase(%d) } }",
		index,
		phase,
	)
}

func formatExpressions(
	expressions []Expression,
	metadata CircuitMetadata,
) (string, error) {
	var result strings.Builder
	result.WriteByte('[')
	for index, expression := range expressions {
		if index > 0 {
			result.WriteString(", ")
		}
		formatted, err := formatExpression(expression, metadata)
		if err != nil {
			return "", err
		}
		result.WriteString(formatted)
	}
	result.WriteByte(']')
	return result.String(), nil
}

func formatExpression(
	expression Expression,
	metadata CircuitMetadata,
) (string, error) {
	stack := make([]string, 0, len(expression.instructions))
	for _, instruction := range expression.instructions {
		switch instruction.op {
		case expressionConstant:
			stack = append(stack, "Constant("+formatScalarDebug(instruction.scalar)+")")
		case expressionFixed:
			query, err := expressionPolynomialQuery(metadata.FixedQueries, instruction.index)
			if err != nil {
				return "", err
			}
			stack = append(stack, formatQueryExpression("Fixed", instruction.index, query))
		case expressionAdvice:
			query, err := expressionPolynomialQuery(metadata.AdviceQueries, instruction.index)
			if err != nil {
				return "", err
			}
			if query.Column < 0 || query.Column >= len(metadata.AdvicePhases) {
				return "", verifierKeyRepresentationError("invalid advice column")
			}
			stack = append(stack, formatAdviceQueryExpression(
				instruction.index,
				query,
				metadata.AdvicePhases[query.Column],
			))
		case expressionInstance:
			query, err := expressionInstanceQuery(metadata.InstanceQueries, instruction.index)
			if err != nil {
				return "", err
			}
			stack = append(stack, formatQueryExpression(
				"Instance",
				instruction.index,
				PolynomialQuery(query),
			))
		case expressionChallenge:
			if uint64(instruction.index) >= uint64(len(metadata.ChallengePhases)) {
				return "", verifierKeyRepresentationError("invalid challenge index")
			}
			stack = append(stack, fmt.Sprintf(
				"Challenge(Challenge { index: %d, phase: Phase(%d) })",
				instruction.index,
				metadata.ChallengePhases[instruction.index],
			))
		case expressionNegate:
			if len(stack) < 1 {
				return "", verifierKeyRepresentationError("expression stack underflow")
			}
			last := len(stack) - 1
			stack[last] = "Negated(" + stack[last] + ")"
		case expressionScale:
			if len(stack) < 1 {
				return "", verifierKeyRepresentationError("expression stack underflow")
			}
			last := len(stack) - 1
			stack[last] = "Scaled(" + stack[last] + ", " +
				formatScalarDebug(instruction.scalar) + ")"
		case expressionAdd, expressionMultiply:
			if len(stack) < 2 {
				return "", verifierKeyRepresentationError("expression stack underflow")
			}
			right := stack[len(stack)-1]
			left := stack[len(stack)-2]
			stack = stack[:len(stack)-2]
			name := "Sum"
			if instruction.op == expressionMultiply {
				name = "Product"
			}
			stack = append(stack, name+"("+left+", "+right+")")
		default:
			return "", verifierKeyRepresentationError("unknown expression instruction")
		}
	}
	if len(stack) != 1 {
		return "", verifierKeyRepresentationError("invalid expression stack")
	}
	return stack[0], nil
}

func expressionPolynomialQuery(
	queries []PolynomialQuery,
	index uint32,
) (PolynomialQuery, error) {
	if uint64(index) >= uint64(len(queries)) {
		return PolynomialQuery{}, verifierKeyRepresentationError("invalid polynomial query index")
	}
	return queries[index], nil
}

func expressionInstanceQuery(
	queries []InstanceQuery,
	index uint32,
) (InstanceQuery, error) {
	if uint64(index) >= uint64(len(queries)) {
		return InstanceQuery{}, verifierKeyRepresentationError("invalid instance query index")
	}
	return queries[index], nil
}

func formatQueryExpression(
	kind string,
	queryIndex uint32,
	query PolynomialQuery,
) string {
	return fmt.Sprintf(
		"%s { query_index: %d, column_index: %d, rotation: Rotation(%d) }",
		kind,
		queryIndex,
		query.Column,
		query.Rotation,
	)
}

func formatAdviceQueryExpression(
	queryIndex uint32,
	query PolynomialQuery,
	phase uint8,
) string {
	if phase == 0 {
		return formatQueryExpression("Advice", queryIndex, query)
	}
	return fmt.Sprintf(
		"Advice { query_index: %d, column_index: %d, rotation: Rotation(%d), phase: Phase(%d) }",
		queryIndex,
		query.Column,
		query.Rotation,
		phase,
	)
}

func formatScalarDebug(value blsfr.Element) string {
	encoded := value.Bytes()
	return "Fq(0x" + hex.EncodeToString(encoded[:]) + ")"
}

func verifierKeyRepresentationError(message string) error {
	return fmt.Errorf("%w: %s", ErrInvalidVerifierKeyRepresentation, message)
}
