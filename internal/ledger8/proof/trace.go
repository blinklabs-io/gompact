// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"bytes"
	"errors"
	"fmt"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

var ErrInvalidProofTrace = errors.New("invalid ledger-8 proof trace")

// InstanceQuery identifies an instance column and domain rotation in the proof
// trace.
type InstanceQuery struct {
	Column   int
	Rotation int32
}

// ProofShapeConfig describes the circuit-dependent counts needed to decode a
// proof. NewProofShape validates and snapshots its slices.
type ProofShapeConfig struct {
	Degree             int
	AdvicePhases       []uint8
	ChallengePhases    []uint8
	InstanceColumns    int
	InstanceQueries    []InstanceQuery
	AdviceQueries      int
	FixedQueries       int
	PermutationColumns int
	Lookups            int
	TrashArguments     int
	QuotientPolyDegree int
}

// ProofShape is an immutable decoding plan derived from a configured circuit.
type ProofShape struct {
	valid              bool
	advicePhases       []uint8
	challengePhases    []uint8
	instanceColumns    int
	instanceQueries    []InstanceQuery
	adviceQueries      int
	fixedQueries       int
	permutationColumns int
	lookups            int
	trashArguments     int
	quotientDegree     int
	permutationSets    int
	maxPhase           uint8
}

// NewProofShape validates and snapshots a proof decoding plan.
func NewProofShape(config ProofShapeConfig) (ProofShape, error) {
	if config.Degree < 3 {
		return ProofShape{}, fmt.Errorf(
			"%w: constraint-system degree %d is below 3",
			ErrInvalidProofTrace,
			config.Degree,
		)
	}
	if config.QuotientPolyDegree != config.Degree-1 {
		return ProofShape{}, fmt.Errorf(
			"%w: quotient degree %d does not match constraint degree %d",
			ErrInvalidProofTrace,
			config.QuotientPolyDegree,
			config.Degree,
		)
	}
	counts := []struct {
		name  string
		value int
	}{
		{name: "instance columns", value: config.InstanceColumns},
		{name: "advice queries", value: config.AdviceQueries},
		{name: "fixed queries", value: config.FixedQueries},
		{name: "permutation columns", value: config.PermutationColumns},
		{name: "lookups", value: config.Lookups},
		{name: "trash arguments", value: config.TrashArguments},
	}
	for _, count := range counts {
		if count.value < 0 {
			return ProofShape{}, fmt.Errorf(
				"%w: negative %s count %d",
				ErrInvalidProofTrace,
				count.name,
				count.value,
			)
		}
	}
	for index, query := range config.InstanceQueries {
		if query.Column < 0 || query.Column >= config.InstanceColumns {
			return ProofShape{}, fmt.Errorf(
				"%w: instance query %d uses column %d of %d",
				ErrInvalidProofTrace,
				index,
				query.Column,
				config.InstanceColumns,
			)
		}
	}

	var maxPhase uint8
	for _, phase := range config.AdvicePhases {
		maxPhase = max(maxPhase, phase)
	}
	for index, phase := range config.ChallengePhases {
		if phase > maxPhase {
			return ProofShape{}, fmt.Errorf(
				"%w: challenge %d uses unavailable phase %d",
				ErrInvalidProofTrace,
				index,
				phase,
			)
		}
	}
	chunkSize := config.Degree - 2
	permutationSets := 0
	if config.PermutationColumns > 0 {
		permutationSets = (config.PermutationColumns + chunkSize - 1) / chunkSize
	}

	return ProofShape{
		valid:              true,
		advicePhases:       append([]uint8(nil), config.AdvicePhases...),
		challengePhases:    append([]uint8(nil), config.ChallengePhases...),
		instanceColumns:    config.InstanceColumns,
		instanceQueries:    append([]InstanceQuery(nil), config.InstanceQueries...),
		adviceQueries:      config.AdviceQueries,
		fixedQueries:       config.FixedQueries,
		permutationColumns: config.PermutationColumns,
		lookups:            config.Lookups,
		trashArguments:     config.TrashArguments,
		quotientDegree:     config.QuotientPolyDegree,
		permutationSets:    permutationSets,
		maxPhase:           maxPhase,
	}, nil
}

// ProofInputs contains the committed and ordinary instance columns for one
// proof. ParseProofTrace borrows these slices only for the duration of the call.
type ProofInputs struct {
	Committed []bls12381.G1Affine
	Values    [][]blsfr.Element
}

// LookupTrace contains one lookup argument's commitments and evaluations.
type LookupTrace struct {
	PermutedInputCommitment bls12381.G1Affine
	PermutedTableCommitment bls12381.G1Affine
	ProductCommitment       bls12381.G1Affine
	ProductEvaluation       blsfr.Element
	ProductNextEvaluation   blsfr.Element
	PermutedInputEvaluation blsfr.Element
	PermutedInputInverse    blsfr.Element
	PermutedTableEvaluation blsfr.Element
}

// PermutationTrace contains one permutation product set.
type PermutationTrace struct {
	ProductCommitment     bls12381.G1Affine
	ProductEvaluation     blsfr.Element
	ProductNextEvaluation blsfr.Element
	ProductLastEvaluation blsfr.Element
	HasLastEvaluation     bool
}

// TrashTrace contains one trash argument's commitment and evaluation.
type TrashTrace struct {
	Commitment bls12381.G1Affine
	Evaluation blsfr.Element
}

// VanishingTrace contains the random and quotient polynomial data.
type VanishingTrace struct {
	RandomCommitment    bls12381.G1Affine
	QuotientCommitments []bls12381.G1Affine
	RandomEvaluation    blsfr.Element
}

// ProofTrace contains all proof-supplied verifier data before the final
// multi-opening proof. Ordinary instance evaluations are computed separately.
type ProofTrace struct {
	AdviceCommitments   [][]bls12381.G1Affine
	Challenges          []blsfr.Element
	Theta               blsfr.Element
	Beta                blsfr.Element
	Gamma               blsfr.Element
	TrashChallenge      blsfr.Element
	Y                   blsfr.Element
	X                   blsfr.Element
	Lookups             [][]LookupTrace
	Permutations        [][]PermutationTrace
	Trash               [][]TrashTrace
	Vanishing           VanishingTrace
	InstanceEvaluations [][]blsfr.Element
	InstanceClaimed     [][]bool
	AdviceEvaluations   [][]blsfr.Element
	FixedEvaluations    []blsfr.Element
	PermutationValues   []blsfr.Element
}

// ParseProofTrace decodes the shape-dependent proof data and returns a
// transcript positioned at the final multi-opening proof. proof is snapshotted
// because the returned transcript retains unread bytes.
func ParseProofTrace(
	shape ProofShape,
	vkRepresentation blsfr.Element,
	inputs []ProofInputs,
	proof []byte,
) (ProofTrace, *Transcript, error) {
	if !shape.valid {
		return ProofTrace{}, nil, fmt.Errorf(
			"%w: uninitialized proof shape",
			ErrInvalidProofTrace,
		)
	}
	if len(inputs) == 0 {
		return ProofTrace{}, nil, fmt.Errorf(
			"%w: no proof inputs",
			ErrInvalidProofTrace,
		)
	}
	committedColumns := len(inputs[0].Committed)
	for index, input := range inputs {
		if len(input.Committed) != committedColumns ||
			len(input.Committed)+len(input.Values) != shape.instanceColumns {
			return ProofTrace{}, nil, fmt.Errorf(
				"%w: proof %d has %d committed and %d ordinary instance columns",
				ErrInvalidProofTrace,
				index,
				len(input.Committed),
				len(input.Values),
			)
		}
	}

	transcript := NewTranscript(bytes.Clone(proof))
	transcript.CommonScalar(&vkRepresentation)
	for _, input := range inputs {
		for index := range input.Committed {
			transcript.CommonPoint(&input.Committed[index])
		}
	}
	for _, input := range inputs {
		for _, column := range input.Values {
			var length blsfr.Element
			length.SetUint64(uint64(len(column))) // #nosec G115 -- slice length is nonnegative
			transcript.CommonScalar(&length)
			for index := range column {
				transcript.CommonScalar(&column[index])
			}
		}
	}

	trace := ProofTrace{
		AdviceCommitments:   make([][]bls12381.G1Affine, len(inputs)),
		Challenges:          make([]blsfr.Element, len(shape.challengePhases)),
		Lookups:             make([][]LookupTrace, len(inputs)),
		Permutations:        make([][]PermutationTrace, len(inputs)),
		Trash:               make([][]TrashTrace, len(inputs)),
		InstanceEvaluations: make([][]blsfr.Element, len(inputs)),
		InstanceClaimed:     make([][]bool, len(inputs)),
		AdviceEvaluations:   make([][]blsfr.Element, len(inputs)),
	}
	for proofIndex := range inputs {
		trace.AdviceCommitments[proofIndex] = make(
			[]bls12381.G1Affine,
			len(shape.advicePhases),
		)
	}
	for phase := uint8(0); ; phase++ {
		for proofIndex := range inputs {
			for column, columnPhase := range shape.advicePhases {
				if columnPhase != phase {
					continue
				}
				point, err := tracePoint(transcript, "advice commitment")
				if err != nil {
					return ProofTrace{}, nil, err
				}
				trace.AdviceCommitments[proofIndex][column] = point
			}
		}
		for index, challengePhase := range shape.challengePhases {
			if challengePhase == phase {
				trace.Challenges[index] = transcript.SqueezeChallenge()
			}
		}
		if phase == shape.maxPhase {
			break
		}
	}

	trace.Theta = transcript.SqueezeChallenge()
	for proofIndex := range inputs {
		trace.Lookups[proofIndex] = make([]LookupTrace, shape.lookups)
		for lookupIndex := range trace.Lookups[proofIndex] {
			lookup := &trace.Lookups[proofIndex][lookupIndex]
			var err error
			lookup.PermutedInputCommitment, err = tracePoint(transcript, "lookup input commitment")
			if err != nil {
				return ProofTrace{}, nil, err
			}
			lookup.PermutedTableCommitment, err = tracePoint(transcript, "lookup table commitment")
			if err != nil {
				return ProofTrace{}, nil, err
			}
		}
	}
	trace.Beta = transcript.SqueezeChallenge()
	trace.Gamma = transcript.SqueezeChallenge()

	for proofIndex := range inputs {
		trace.Permutations[proofIndex] = make(
			[]PermutationTrace,
			shape.permutationSets,
		)
		for setIndex := range trace.Permutations[proofIndex] {
			point, err := tracePoint(transcript, "permutation product commitment")
			if err != nil {
				return ProofTrace{}, nil, err
			}
			trace.Permutations[proofIndex][setIndex].ProductCommitment = point
		}
	}
	for proofIndex := range inputs {
		for lookupIndex := range trace.Lookups[proofIndex] {
			point, err := tracePoint(transcript, "lookup product commitment")
			if err != nil {
				return ProofTrace{}, nil, err
			}
			trace.Lookups[proofIndex][lookupIndex].ProductCommitment = point
		}
	}
	trace.TrashChallenge = transcript.SqueezeChallenge()
	for proofIndex := range inputs {
		trace.Trash[proofIndex] = make([]TrashTrace, shape.trashArguments)
		for trashIndex := range trace.Trash[proofIndex] {
			point, err := tracePoint(transcript, "trash commitment")
			if err != nil {
				return ProofTrace{}, nil, err
			}
			trace.Trash[proofIndex][trashIndex].Commitment = point
		}
	}
	var err error
	trace.Vanishing.RandomCommitment, err = tracePoint(transcript, "random polynomial commitment")
	if err != nil {
		return ProofTrace{}, nil, err
	}
	trace.Y = transcript.SqueezeChallenge()
	trace.Vanishing.QuotientCommitments, err = tracePoints(
		transcript,
		shape.quotientDegree,
		"quotient commitment",
	)
	if err != nil {
		return ProofTrace{}, nil, err
	}
	trace.X = transcript.SqueezeChallenge()

	for proofIndex := range inputs {
		trace.InstanceEvaluations[proofIndex] = make(
			[]blsfr.Element,
			len(shape.instanceQueries),
		)
		trace.InstanceClaimed[proofIndex] = make([]bool, len(shape.instanceQueries))
		for queryIndex, query := range shape.instanceQueries {
			if query.Column >= committedColumns {
				continue
			}
			value, readErr := traceScalar(transcript, "committed instance evaluation")
			if readErr != nil {
				return ProofTrace{}, nil, readErr
			}
			trace.InstanceEvaluations[proofIndex][queryIndex] = value
			trace.InstanceClaimed[proofIndex][queryIndex] = true
		}
	}
	for proofIndex := range inputs {
		trace.AdviceEvaluations[proofIndex], err = traceScalars(
			transcript,
			shape.adviceQueries,
			"advice evaluation",
		)
		if err != nil {
			return ProofTrace{}, nil, err
		}
	}
	trace.FixedEvaluations, err = traceScalars(
		transcript,
		shape.fixedQueries,
		"fixed evaluation",
	)
	if err != nil {
		return ProofTrace{}, nil, err
	}
	trace.Vanishing.RandomEvaluation, err = traceScalar(
		transcript,
		"random polynomial evaluation",
	)
	if err != nil {
		return ProofTrace{}, nil, err
	}
	trace.PermutationValues, err = traceScalars(
		transcript,
		shape.permutationColumns,
		"permutation evaluation",
	)
	if err != nil {
		return ProofTrace{}, nil, err
	}
	for proofIndex := range inputs {
		for setIndex := range trace.Permutations[proofIndex] {
			set := &trace.Permutations[proofIndex][setIndex]
			set.ProductEvaluation, err = traceScalar(transcript, "permutation product evaluation")
			if err != nil {
				return ProofTrace{}, nil, err
			}
			set.ProductNextEvaluation, err = traceScalar(transcript, "permutation next evaluation")
			if err != nil {
				return ProofTrace{}, nil, err
			}
			if setIndex+1 < len(trace.Permutations[proofIndex]) {
				set.ProductLastEvaluation, err = traceScalar(transcript, "permutation last evaluation")
				if err != nil {
					return ProofTrace{}, nil, err
				}
				set.HasLastEvaluation = true
			}
		}
		for lookupIndex := range trace.Lookups[proofIndex] {
			lookup := &trace.Lookups[proofIndex][lookupIndex]
			lookup.ProductEvaluation, err = traceScalar(transcript, "lookup product evaluation")
			if err != nil {
				return ProofTrace{}, nil, err
			}
			lookup.ProductNextEvaluation, err = traceScalar(transcript, "lookup next evaluation")
			if err != nil {
				return ProofTrace{}, nil, err
			}
			lookup.PermutedInputEvaluation, err = traceScalar(transcript, "lookup input evaluation")
			if err != nil {
				return ProofTrace{}, nil, err
			}
			lookup.PermutedInputInverse, err = traceScalar(transcript, "lookup inverse evaluation")
			if err != nil {
				return ProofTrace{}, nil, err
			}
			lookup.PermutedTableEvaluation, err = traceScalar(transcript, "lookup table evaluation")
			if err != nil {
				return ProofTrace{}, nil, err
			}
		}
		for trashIndex := range trace.Trash[proofIndex] {
			trace.Trash[proofIndex][trashIndex].Evaluation, err = traceScalar(
				transcript,
				"trash evaluation",
			)
			if err != nil {
				return ProofTrace{}, nil, err
			}
		}
	}
	return trace, transcript, nil
}

func tracePoints(
	transcript *Transcript,
	count int,
	kind string,
) ([]bls12381.G1Affine, error) {
	points := make([]bls12381.G1Affine, count)
	for index := range points {
		point, err := tracePoint(transcript, kind)
		if err != nil {
			return nil, fmt.Errorf("%s %d: %w", kind, index, err)
		}
		points[index] = point
	}
	return points, nil
}

func tracePoint(transcript *Transcript, kind string) (bls12381.G1Affine, error) {
	point, err := transcript.ReadPoint()
	if err != nil {
		return bls12381.G1Affine{}, fmt.Errorf(
			"%w: read %s: %w",
			ErrInvalidProofTrace,
			kind,
			err,
		)
	}
	return point, nil
}

func traceScalars(
	transcript *Transcript,
	count int,
	kind string,
) ([]blsfr.Element, error) {
	values := make([]blsfr.Element, count)
	for index := range values {
		value, err := traceScalar(transcript, kind)
		if err != nil {
			return nil, fmt.Errorf("%s %d: %w", kind, index, err)
		}
		values[index] = value
	}
	return values, nil
}

func traceScalar(transcript *Transcript, kind string) (blsfr.Element, error) {
	value, err := transcript.ReadScalar()
	if err != nil {
		return blsfr.Element{}, fmt.Errorf(
			"%w: read %s: %w",
			ErrInvalidProofTrace,
			kind,
			err,
		)
	}
	return value, nil
}
