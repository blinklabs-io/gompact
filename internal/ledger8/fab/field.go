// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package fab

import (
	"errors"
	"fmt"
	"math"

	ledgercrypto "github.com/blinklabs-io/gompact/internal/ledger8/crypto"
	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

const fieldStoredBytes = blsfr.Bytes - 1

var ErrInvalidFieldRepresentation = errors.New(
	"invalid FAB field representation",
)

// FieldElements returns the alignment metadata followed by value's padded
// proof-system representation.
func (v AlignedValue) FieldElements() ([]blsfr.Element, error) {
	if !v.IsFieldCanonical() {
		return nil, ErrInvalidFieldRepresentation
	}
	result, err := appendAlignmentFields(nil, v.alignment, 0)
	if err != nil {
		return nil, err
	}
	return appendValueFields(result, v.value.atoms, v.alignment, 0, 0)
}

// ValueFieldElements returns only value's padded proof-system representation.
func (v AlignedValue) ValueFieldElements() ([]blsfr.Element, error) {
	if !v.IsFieldCanonical() {
		return nil, ErrInvalidFieldRepresentation
	}
	return appendValueFields(nil, v.value.atoms, v.alignment, 0, 0)
}

// FieldElements returns the recursive field encoding of the alignment.
func (a Alignment) FieldElements() ([]blsfr.Element, error) {
	return appendAlignmentFields(nil, a, 0)
}

func appendAlignmentFields(
	dst []blsfr.Element,
	alignment Alignment,
	depth uint32,
) ([]blsfr.Element, error) {
	if depth >= recursionLimit {
		return nil, fmt.Errorf(
			"%w: recursion limit exceeded",
			ErrInvalidFieldRepresentation,
		)
	}
	dst = append(dst, blsfr.NewElement(uint64(len(alignment.segments))))
	for _, segment := range alignment.segments {
		if segment.atom != nil {
			switch segment.atom.kind {
			case AlignmentBytes:
				dst = append(dst, blsfr.NewElement(uint64(segment.atom.length)))
			case AlignmentCompress:
				dst = append(dst, negativeField(1))
			case AlignmentField:
				dst = append(dst, negativeField(2))
			default:
				return nil, fmt.Errorf(
					"%w: unknown alignment atom %d",
					ErrInvalidFieldRepresentation,
					segment.atom.kind,
				)
			}
			continue
		}
		dst = append(
			dst,
			negativeField(3),
			blsfr.NewElement(uint64(len(segment.options))),
		)
		for _, option := range segment.options {
			var err error
			dst, err = appendAlignmentFields(dst, option, depth+1)
			if err != nil {
				return nil, err
			}
		}
	}
	return dst, nil
}

func appendValueFields(
	dst []blsfr.Element,
	atoms []Atom,
	alignment Alignment,
	start int,
	depth uint32,
) ([]blsfr.Element, error) {
	if depth >= recursionLimit {
		return nil, fmt.Errorf(
			"%w: recursion limit exceeded",
			ErrInvalidFieldRepresentation,
		)
	}
	index := start
	for _, segment := range alignment.segments {
		if index >= len(atoms) {
			return nil, fmt.Errorf(
				"%w: missing value atom",
				ErrInvalidFieldRepresentation,
			)
		}
		if segment.atom != nil {
			var err error
			dst, err = appendAtomFields(dst, atoms[index], *segment.atom)
			if err != nil {
				return nil, err
			}
			index++
			continue
		}

		choice, ok := atoms[index].Uint64()
		if !ok || len(segment.options) == 0 ||
			choice >= uint64(len(segment.options)) { // #nosec G115 -- nonnegative length
			return nil, fmt.Errorf(
				"%w: invalid option discriminant",
				ErrInvalidFieldRepresentation,
			)
		}
		dst = append(dst, blsfr.NewElement(choice))
		index++
		chosen := segment.options[choice]
		chosenLength := alignmentFieldLength(chosen)
		maximumLength := chosenLength
		for _, option := range segment.options {
			maximumLength = max(maximumLength, alignmentFieldLength(option))
		}
		before := len(dst)
		var err error
		dst, err = appendValueFields(dst, atoms, chosen, index, depth+1)
		if err != nil {
			return nil, err
		}
		consumed, ok := chosen.consume(atoms, index, depth+1)
		if !ok {
			return nil, ErrInvalidFieldRepresentation
		}
		index = consumed
		if len(dst)-before != chosenLength {
			return nil, fmt.Errorf(
				"%w: option length mismatch",
				ErrInvalidFieldRepresentation,
			)
		}
		dst = append(dst, make([]blsfr.Element, maximumLength-chosenLength)...)
	}
	if depth == 0 && index != len(atoms) {
		return nil, fmt.Errorf(
			"%w: %d trailing value atoms",
			ErrInvalidFieldRepresentation,
			len(atoms)-index,
		)
	}
	return dst, nil
}

func appendAtomFields(
	dst []blsfr.Element,
	atom Atom,
	alignment AlignmentAtom,
) ([]blsfr.Element, error) {
	if !alignment.fits(atom) {
		return nil, ErrInvalidFieldRepresentation
	}
	switch alignment.kind {
	case AlignmentCompress:
		if len(atom.data) == 0 {
			return append(dst, blsfr.Element{}), nil
		}
		if uint64(len(atom.data)) > math.MaxUint32 {
			return nil, fmt.Errorf(
				"%w: compressed atom is too large",
				ErrInvalidFieldRepresentation,
			)
		}
		preimage := []blsfr.Element{blsfr.NewElement(uint64(len(atom.data)))}
		preimage = appendByteFields(
			preimage,
			atom.data,
			uint32(len(atom.data)), // #nosec G115 -- bounded above
		)
		return append(dst, ledgercrypto.PoseidonHash(preimage...)), nil
	case AlignmentBytes:
		return appendByteFields(dst, atom.data, alignment.length), nil
	case AlignmentField:
		field, err := ledgercrypto.FieldFromLittleEndian(atom.data)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalidFieldRepresentation, err)
		}
		return append(dst, field), nil
	default:
		return nil, ErrInvalidFieldRepresentation
	}
}

func appendByteFields(
	dst []blsfr.Element,
	data []byte,
	length uint32,
) []blsfr.Element {
	fieldCount := (uint64(length) + fieldStoredBytes - 1) / fieldStoredBytes
	dataFieldCount := (len(data) + fieldStoredBytes - 1) / fieldStoredBytes
	for index := uint64(dataFieldCount); index < fieldCount; index++ {
		dst = append(dst, blsfr.Element{})
	}
	for chunk := dataFieldCount; chunk > 0; chunk-- {
		start := (chunk - 1) * fieldStoredBytes
		end := min(start+fieldStoredBytes, len(data))
		field, err := ledgercrypto.FieldFromLittleEndian(data[start:end])
		if err != nil {
			panic("31-byte FAB chunk must fit the BLS scalar field")
		}
		dst = append(dst, field)
	}
	return dst
}

func alignmentFieldLength(alignment Alignment) int {
	result := 0
	for _, segment := range alignment.segments {
		if segment.atom != nil {
			switch segment.atom.kind {
			case AlignmentBytes:
				result += int( // #nosec G115 -- uint32/31 fits int32
					(uint64(segment.atom.length) + fieldStoredBytes - 1) /
						fieldStoredBytes,
				)
			default:
				result++
			}
			continue
		}
		maximum := 0
		for _, option := range segment.options {
			maximum = max(maximum, alignmentFieldLength(option))
		}
		result += 1 + maximum
	}
	return result
}

func negativeField(value uint64) blsfr.Element {
	var result blsfr.Element
	result.Neg(new(blsfr.Element).SetUint64(value))
	return result
}
