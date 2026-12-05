// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

// Package fab implements Midnight's field-aligned binary value model.
package fab

import (
	"encoding/binary"
	"math"
)

const fieldByteLimit = 64

var blsScalarModulusLE = [...]byte{
	0x01, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
	0xfe, 0x5b, 0xfe, 0xff, 0x02, 0xa4, 0xbd, 0x53,
	0x05, 0xd8, 0xa1, 0x09, 0x08, 0xd8, 0x39, 0x33,
	0x48, 0x7d, 0x9d, 0x29, 0x53, 0xa7, 0xed, 0x73,
}

// Atom is one canonical little-endian component of a field-aligned value.
// Trailing zero bytes are omitted.
type Atom struct {
	data []byte
}

// NewAtom returns a canonical snapshot of data.
func NewAtom(data []byte) Atom {
	if data == nil {
		return Atom{}
	}
	end := len(data)
	for end > 0 && data[end-1] == 0 {
		end--
	}
	if end == 0 {
		return Atom{}
	}
	result := make([]byte, end)
	copy(result, data)
	return Atom{data: result}
}

// Bytes returns an independently mutable snapshot of the atom.
func (a Atom) Bytes() []byte {
	return append([]byte(nil), a.data...)
}

// Equal reports whether two atoms have the same canonical bytes.
func (a Atom) Equal(other Atom) bool {
	if len(a.data) != len(other.data) {
		return false
	}
	for i := range a.data {
		if a.data[i] != other.data[i] {
			return false
		}
	}
	return true
}

// Uint64 decodes the atom as an unsigned little-endian integer.
func (a Atom) Uint64() (uint64, bool) {
	if len(a.data) > 8 {
		return 0, false
	}
	var raw [8]byte
	copy(raw[:], a.data)
	return binary.LittleEndian.Uint64(raw[:]), true
}

// Uint128 decodes the atom as an unsigned little-endian 128-bit integer.
func (a Atom) Uint128() (low uint64, high uint64, ok bool) {
	if len(a.data) > 16 {
		return 0, 0, false
	}
	var raw [16]byte
	copy(raw[:], a.data)
	return binary.LittleEndian.Uint64(raw[:8]),
		binary.LittleEndian.Uint64(raw[8:]),
		true
}

// AtomFromUint64 returns the canonical atom for value.
func AtomFromUint64(value uint64) Atom {
	var raw [8]byte
	binary.LittleEndian.PutUint64(raw[:], value)
	return NewAtom(raw[:])
}

// AtomFromUint128 returns the canonical atom for an unsigned 128-bit integer.
func AtomFromUint128(low uint64, high uint64) Atom {
	var raw [16]byte
	binary.LittleEndian.PutUint64(raw[:8], low)
	binary.LittleEndian.PutUint64(raw[8:], high)
	return NewAtom(raw[:])
}

// Value is an ordered sequence of atoms.
type Value struct {
	atoms []Atom
}

// NewValue snapshots atoms into a new value.
func NewValue(atoms ...Atom) Value {
	result := make([]Atom, len(atoms))
	for i, atom := range atoms {
		result[i] = NewAtom(atom.data)
	}
	return Value{atoms: result}
}

// Atoms returns an independently mutable snapshot of the value's atoms.
func (v Value) Atoms() []Atom {
	result := make([]Atom, len(v.atoms))
	for i, atom := range v.atoms {
		result[i] = NewAtom(atom.data)
	}
	return result
}

// Equal reports whether two values contain the same atoms.
func (v Value) Equal(other Value) bool {
	if len(v.atoms) != len(other.atoms) {
		return false
	}
	for i := range v.atoms {
		if !v.atoms[i].Equal(other.atoms[i]) {
			return false
		}
	}
	return true
}

// AlignmentAtomKind identifies one primitive FAB alignment.
type AlignmentAtomKind uint8

const (
	// AlignmentCompress hashes the atom when converting it to a field
	// representation.
	AlignmentCompress AlignmentAtomKind = iota
	// AlignmentBytes constrains the atom to a fixed maximum byte length.
	AlignmentBytes
	// AlignmentField identifies a native Midnight field element.
	AlignmentField
)

// AlignmentAtom describes one primitive FAB alignment.
type AlignmentAtom struct {
	kind   AlignmentAtomKind
	length uint32
}

// CompressAlignment returns the compressed alignment atom.
func CompressAlignment() AlignmentAtom {
	return AlignmentAtom{kind: AlignmentCompress}
}

// BytesAlignment returns a fixed-length byte alignment atom.
func BytesAlignment(length uint32) AlignmentAtom {
	return AlignmentAtom{kind: AlignmentBytes, length: length}
}

// FieldAlignment returns the native field alignment atom.
func FieldAlignment() AlignmentAtom {
	return AlignmentAtom{kind: AlignmentField}
}

// Kind returns the alignment atom kind.
func (a AlignmentAtom) Kind() AlignmentAtomKind {
	return a.kind
}

// ByteLength returns the configured length of a byte alignment atom.
func (a AlignmentAtom) ByteLength() (uint32, bool) {
	if a.kind != AlignmentBytes {
		return 0, false
	}
	return a.length, true
}

func (a AlignmentAtom) fits(atom Atom) bool {
	switch a.kind {
	case AlignmentCompress:
		return true
	case AlignmentBytes:
		return uint64(len(atom.data)) <= uint64(a.length)
	case AlignmentField:
		return len(atom.data) <= fieldByteLimit
	default:
		return false
	}
}

// AlignmentSegment is either one primitive atom or a disjoint union of
// possible alignments.
type AlignmentSegment struct {
	atom    *AlignmentAtom
	options []Alignment
}

// AtomSegment returns a primitive alignment segment.
func AtomSegment(atom AlignmentAtom) AlignmentSegment {
	copyAtom := atom
	return AlignmentSegment{atom: &copyAtom}
}

// OptionSegment returns a disjoint-union alignment segment.
func OptionSegment(options ...Alignment) AlignmentSegment {
	result := make([]Alignment, len(options))
	for i, option := range options {
		result[i] = NewAlignment(option.segments...)
	}
	return AlignmentSegment{options: result}
}

func cloneSegment(segment AlignmentSegment) AlignmentSegment {
	if segment.atom != nil {
		return AtomSegment(*segment.atom)
	}
	return OptionSegment(segment.options...)
}

// Alignment is an ordered sequence of alignment segments.
type Alignment struct {
	segments []AlignmentSegment
}

// NewAlignment snapshots segments into a new alignment.
func NewAlignment(segments ...AlignmentSegment) Alignment {
	result := make([]AlignmentSegment, len(segments))
	for i, segment := range segments {
		result[i] = cloneSegment(segment)
	}
	return Alignment{segments: result}
}

// Segments returns an independently mutable snapshot of the alignment.
func (a Alignment) Segments() []AlignmentSegment {
	result := make([]AlignmentSegment, len(a.segments))
	for i, segment := range a.segments {
		result[i] = cloneSegment(segment)
	}
	return result
}

// Fits reports whether value has exactly the shape described by the alignment.
func (a Alignment) Fits(value Value) bool {
	consumed, ok := a.consume(value.atoms, 0, 0)
	return ok && consumed == len(value.atoms)
}

func (a Alignment) consume(
	atoms []Atom,
	start int,
	depth uint32,
) (int, bool) {
	if depth >= recursionLimit {
		return start, false
	}
	index := start
	for _, segment := range a.segments {
		if segment.atom != nil {
			if index >= len(atoms) || !segment.atom.fits(atoms[index]) {
				return start, false
			}
			index++
			continue
		}
		if index >= len(atoms) ||
			!BytesAlignment(2).fits(atoms[index]) {
			return start, false
		}
		choice, ok := atoms[index].Uint64()
		if !ok || choice > math.MaxUint16 || int(choice) >= len(segment.options) {
			return start, false
		}
		index++
		var consumed int
		consumed, ok = segment.options[choice].consume(atoms, index, depth+1)
		if !ok {
			return start, false
		}
		index = consumed
	}
	return index, true
}

// AlignedValue couples a FAB value to the alignment that interprets it.
type AlignedValue struct {
	value     Value
	alignment Alignment
}

// NewAlignedValue validates and snapshots a value and its alignment.
func NewAlignedValue(value Value, alignment Alignment) (AlignedValue, bool) {
	value = NewValue(value.atoms...)
	alignment = NewAlignment(alignment.segments...)
	if !alignment.Fits(value) {
		return AlignedValue{}, false
	}
	return AlignedValue{value: value, alignment: alignment}, true
}

// Value returns an independently mutable snapshot of the underlying value.
func (v AlignedValue) Value() Value {
	return NewValue(v.value.atoms...)
}

// Alignment returns an independently mutable snapshot of the alignment.
func (v AlignedValue) Alignment() Alignment {
	return NewAlignment(v.alignment.segments...)
}

// Equal reports whether two aligned values have identical values and
// alignments.
func (v AlignedValue) Equal(other AlignedValue) bool {
	return v.value.Equal(other.value) && v.alignment.equal(other.alignment)
}

// IsFieldCanonical reports whether every field-aligned atom is strictly below
// Midnight's BLS scalar-field modulus.
func (v AlignedValue) IsFieldCanonical() bool {
	consumed, ok := v.alignment.consumeFieldCanonical(v.value.atoms, 0, 0)
	return ok && consumed == len(v.value.atoms)
}

// Uint64 decodes a one-atom aligned value as an unsigned little-endian
// integer. The alignment does not change the integer representation.
func (v AlignedValue) Uint64() (uint64, bool) {
	if len(v.value.atoms) != 1 {
		return 0, false
	}
	return v.value.atoms[0].Uint64()
}

// Bool decodes a one-atom aligned value as a canonical boolean.
func (v AlignedValue) Bool() (bool, bool) {
	value, ok := v.Uint64()
	if !ok || value > 1 {
		return false, false
	}
	return value == 1, true
}

// Uint64Value returns the canonical aligned representation of value.
func Uint64Value(value uint64) AlignedValue {
	result, ok := NewAlignedValue(
		NewValue(AtomFromUint64(value)),
		NewAlignment(AtomSegment(BytesAlignment(8))),
	)
	if !ok {
		panic("uint64 FAB representation must be aligned")
	}
	return result
}

// Uint128Value returns the canonical aligned representation of an unsigned
// 128-bit integer.
func Uint128Value(low uint64, high uint64) AlignedValue {
	result, ok := NewAlignedValue(
		NewValue(AtomFromUint128(low, high)),
		NewAlignment(AtomSegment(BytesAlignment(16))),
	)
	if !ok {
		panic("uint128 FAB representation must be aligned")
	}
	return result
}

// Uint8Value returns the canonical aligned representation of value.
func Uint8Value(value uint8) AlignedValue {
	result, ok := NewAlignedValue(
		NewValue(AtomFromUint64(uint64(value))),
		NewAlignment(AtomSegment(BytesAlignment(1))),
	)
	if !ok {
		panic("uint8 FAB representation must be aligned")
	}
	return result
}

// BoolValue returns the canonical aligned representation of value.
func BoolValue(value bool) AlignedValue {
	if value {
		return Uint8Value(1)
	}
	return Uint8Value(0)
}

// UnitValue returns the empty aligned tuple.
func UnitValue() AlignedValue {
	result, ok := NewAlignedValue(NewValue(), NewAlignment())
	if !ok {
		panic("unit FAB representation must be aligned")
	}
	return result
}

// Concat returns the concatenation of values and their alignments.
func Concat(values ...AlignedValue) AlignedValue {
	atoms := make([]Atom, 0)
	segments := make([]AlignmentSegment, 0)
	for _, value := range values {
		atoms = append(atoms, value.value.Atoms()...)
		segments = append(segments, value.alignment.Segments()...)
	}
	result, ok := NewAlignedValue(
		NewValue(atoms...),
		NewAlignment(segments...),
	)
	if !ok {
		panic("concatenated FAB values must remain aligned")
	}
	return result
}

func (a Alignment) consumeFieldCanonical(
	atoms []Atom,
	start int,
	depth uint32,
) (int, bool) {
	if depth >= recursionLimit {
		return start, false
	}
	index := start
	for _, segment := range a.segments {
		if segment.atom != nil {
			if index >= len(atoms) || !segment.atom.fits(atoms[index]) {
				return start, false
			}
			if segment.atom.kind == AlignmentField &&
				!atomBelowBLSScalarModulus(atoms[index]) {
				return start, false
			}
			index++
			continue
		}
		if index >= len(atoms) || !BytesAlignment(2).fits(atoms[index]) {
			return start, false
		}
		choice, ok := atoms[index].Uint64()
		if !ok || choice > math.MaxUint16 || int(choice) >= len(segment.options) {
			return start, false
		}
		index++
		var consumed int
		consumed, ok = segment.options[choice].consumeFieldCanonical(
			atoms,
			index,
			depth+1,
		)
		if !ok {
			return start, false
		}
		index = consumed
	}
	return index, true
}

func atomBelowBLSScalarModulus(atom Atom) bool {
	if len(atom.data) != len(blsScalarModulusLE) {
		return len(atom.data) < len(blsScalarModulusLE)
	}
	for i := len(atom.data) - 1; i >= 0; i-- {
		if atom.data[i] != blsScalarModulusLE[i] {
			return atom.data[i] < blsScalarModulusLE[i]
		}
	}
	return false
}

func (a Alignment) equal(other Alignment) bool {
	if len(a.segments) != len(other.segments) {
		return false
	}
	for i, segment := range a.segments {
		otherSegment := other.segments[i]
		if (segment.atom == nil) != (otherSegment.atom == nil) {
			return false
		}
		if segment.atom != nil {
			if *segment.atom != *otherSegment.atom {
				return false
			}
			continue
		}
		if len(segment.options) != len(otherSegment.options) {
			return false
		}
		for j := range segment.options {
			if !segment.options[j].equal(otherSegment.options[j]) {
				return false
			}
		}
	}
	return true
}
