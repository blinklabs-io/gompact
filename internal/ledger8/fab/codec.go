// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package fab

import (
	"errors"
	"fmt"
	"io"
)

const (
	globalTag      = "midnight:"
	recursionLimit = 250
	threeByteLimit = 1<<19 - 1
)

var errInvalidEncoding = errors.New("invalid FAB encoding")

type decoder struct {
	data  []byte
	off   int
	depth uint32
}

func (d *decoder) enter() error {
	d.depth++
	if d.depth > recursionLimit {
		return fmt.Errorf("%w: recursion limit exceeded", errInvalidEncoding)
	}
	return nil
}

func (d *decoder) leave() {
	d.depth--
}

func (d *decoder) readByte() (byte, error) {
	if d.off >= len(d.data) {
		return 0, io.ErrUnexpectedEOF
	}
	value := d.data[d.off]
	d.off++
	return value, nil
}

func (d *decoder) readBytes(length uint32) ([]byte, error) {
	if int64(length) > int64(len(d.data)-d.off) {
		return nil, io.ErrUnexpectedEOF
	}
	start := d.off
	d.off += int(length)
	return d.data[start:d.off], nil
}

func (d *decoder) readFlaggedInt() (bool, bool, uint32, error) {
	first, err := d.readByte()
	if err != nil {
		return false, false, 0, err
	}
	x := first&0x80 != 0
	y := first&0x40 != 0
	a := uint32(first & 0x1f)
	if first&0x20 == 0 {
		return x, y, a, nil
	}
	second, err := d.readByte()
	if err != nil {
		return false, false, 0, err
	}
	b := uint32(second & 0x7f)
	if second&0x80 == 0 {
		if b == 0 {
			return false, false, 0, fmt.Errorf(
				"%w: overlong flagged integer",
				errInvalidEncoding,
			)
		}
		return x, y, a | b<<5, nil
	}
	third, err := d.readByte()
	if err != nil {
		return false, false, 0, err
	}
	if third&0x80 != 0 {
		return false, false, 0, fmt.Errorf(
			"%w: reserved flagged integer bit",
			errInvalidEncoding,
		)
	}
	c := uint32(third & 0x7f)
	if c == 0 {
		return false, false, 0, fmt.Errorf(
			"%w: overlong flagged integer",
			errInvalidEncoding,
		)
	}
	return x, y, a | b<<5 | c<<12, nil
}

func appendFlaggedInt(
	dst []byte,
	x bool,
	y bool,
	value uint32,
) ([]byte, error) {
	flags := byte(0)
	if x {
		flags |= 0x80
	}
	if y {
		flags |= 0x40
	}
	switch {
	case value <= 0x1f:
		return append(dst, flags|byte(value)), nil
	case value <= 0xfff:
		return append(
			dst,
			flags|0x20|byte(value&0x1f),
			byte(value>>5),
		), nil
	case value <= threeByteLimit:
		return append(
			dst,
			flags|0x20|byte(value&0x1f),
			0x80|byte(value>>5&0x7f),
			byte(value>>12),
		), nil
	default:
		return nil, fmt.Errorf(
			"%w: integer %d exceeds three-byte limit",
			errInvalidEncoding,
			value,
		)
	}
}

func appendAtom(dst []byte, atom Atom) ([]byte, error) {
	if len(atom.data) > threeByteLimit {
		return nil, fmt.Errorf("%w: atom is too large", errInvalidEncoding)
	}
	if len(atom.data) == 1 && atom.data[0] < 32 {
		return appendFlaggedInt(dst, false, false, uint32(atom.data[0]))
	}
	var err error
	dst, err = appendFlaggedInt(
		dst,
		false,
		true,
		uint32(len(atom.data)), // #nosec G115 -- bounded above by threeByteLimit
	)
	if err != nil {
		return nil, err
	}
	return append(dst, atom.data...), nil
}

func (d *decoder) decodeAtomWithFlags(
	x bool,
	y bool,
	value uint32,
) (Atom, error) {
	if x {
		return Atom{}, fmt.Errorf(
			"%w: atom has the sequence flag",
			errInvalidEncoding,
		)
	}
	if y {
		data, err := d.readBytes(value)
		if err != nil {
			return Atom{}, err
		}
		if len(data) > 0 && data[len(data)-1] == 0 {
			return Atom{}, fmt.Errorf(
				"%w: atom has a trailing zero byte",
				errInvalidEncoding,
			)
		}
		if len(data) == 1 && data[0] < 32 {
			return Atom{}, fmt.Errorf(
				"%w: atom uses an overlong encoding",
				errInvalidEncoding,
			)
		}
		return NewAtom(data), nil
	}
	if value == 0 || value >= 32 {
		return Atom{}, fmt.Errorf(
			"%w: inline atom value %d is out of range",
			errInvalidEncoding,
			value,
		)
	}
	return NewAtom([]byte{byte(value)}), nil
}

func appendValue(dst []byte, value Value) ([]byte, error) {
	if len(value.atoms) == 1 {
		return appendAtom(dst, value.atoms[0])
	}
	if len(value.atoms) > threeByteLimit {
		return nil, fmt.Errorf("%w: value has too many atoms", errInvalidEncoding)
	}
	var err error
	dst, err = appendFlaggedInt(
		dst,
		true,
		false,
		uint32(len(value.atoms)), // #nosec G115 -- bounded above by threeByteLimit
	)
	if err != nil {
		return nil, err
	}
	for _, atom := range value.atoms {
		dst, err = appendAtom(dst, atom)
		if err != nil {
			return nil, err
		}
	}
	return dst, nil
}

func (d *decoder) decodeValue() (Value, error) {
	if err := d.enter(); err != nil {
		return Value{}, err
	}
	defer d.leave()
	x, y, value, err := d.readFlaggedInt()
	if err != nil {
		return Value{}, err
	}
	if !x {
		atom, atomErr := d.decodeAtomWithFlags(x, y, value)
		if atomErr != nil {
			return Value{}, atomErr
		}
		return NewValue(atom), nil
	}
	if y {
		return Value{}, fmt.Errorf(
			"%w: value uses reserved flags",
			errInvalidEncoding,
		)
	}
	if value == 1 {
		return Value{}, fmt.Errorf(
			"%w: singleton value uses sequence encoding",
			errInvalidEncoding,
		)
	}
	if int64(value) > int64(len(d.data)-d.off) {
		return Value{}, io.ErrUnexpectedEOF
	}
	atoms := make([]Atom, 0, min(int(value), 1024))
	for range value {
		x, y, atomValue, readErr := d.readFlaggedInt()
		if readErr != nil {
			return Value{}, readErr
		}
		atom, atomErr := d.decodeAtomWithFlags(x, y, atomValue)
		if atomErr != nil {
			return Value{}, atomErr
		}
		atoms = append(atoms, atom)
	}
	return NewValue(atoms...), nil
}

func appendAlignmentAtom(
	dst []byte,
	atom AlignmentAtom,
) ([]byte, error) {
	switch atom.kind {
	case AlignmentCompress:
		return appendFlaggedInt(dst, false, true, 0)
	case AlignmentBytes:
		return appendFlaggedInt(dst, false, false, atom.length)
	case AlignmentField:
		return appendFlaggedInt(dst, false, true, 1)
	default:
		return nil, fmt.Errorf("%w: unknown alignment atom", errInvalidEncoding)
	}
}

func (d *decoder) decodeAlignmentAtomWithFlags(
	x bool,
	y bool,
	value uint32,
) (AlignmentAtom, error) {
	switch {
	case !x && !y:
		return BytesAlignment(value), nil
	case !x && y && value == 0:
		return CompressAlignment(), nil
	case !x && y && value == 1:
		return FieldAlignment(), nil
	default:
		return AlignmentAtom{}, fmt.Errorf(
			"%w: illegal alignment atom",
			errInvalidEncoding,
		)
	}
}

func appendSegment(dst []byte, segment AlignmentSegment) ([]byte, error) {
	if segment.atom != nil {
		return appendAlignmentAtom(dst, *segment.atom)
	}
	if len(segment.options) > threeByteLimit {
		return nil, fmt.Errorf("%w: too many alignment options", errInvalidEncoding)
	}
	var err error
	dst, err = appendFlaggedInt(
		dst,
		true,
		false,
		uint32(len(segment.options)), // #nosec G115 -- bounded above by threeByteLimit
	)
	if err != nil {
		return nil, err
	}
	for _, option := range segment.options {
		dst, err = appendAlignment(dst, option)
		if err != nil {
			return nil, err
		}
	}
	return dst, nil
}

func (d *decoder) decodeSegmentWithFlags(
	x bool,
	y bool,
	value uint32,
) (AlignmentSegment, error) {
	if !x {
		atom, err := d.decodeAlignmentAtomWithFlags(x, y, value)
		if err != nil {
			return AlignmentSegment{}, err
		}
		return AtomSegment(atom), nil
	}
	if y {
		return AlignmentSegment{}, fmt.Errorf(
			"%w: alignment segment uses reserved flags",
			errInvalidEncoding,
		)
	}
	if int64(value) > int64(len(d.data)-d.off) {
		return AlignmentSegment{}, io.ErrUnexpectedEOF
	}
	options := make([]Alignment, 0, min(int(value), 1024))
	for range value {
		option, err := d.decodeAlignment()
		if err != nil {
			return AlignmentSegment{}, err
		}
		options = append(options, option)
	}
	return OptionSegment(options...), nil
}

func appendAlignment(dst []byte, alignment Alignment) ([]byte, error) {
	if len(alignment.segments) == 1 {
		return appendSegment(dst, alignment.segments[0])
	}
	if len(alignment.segments) > threeByteLimit {
		return nil, fmt.Errorf("%w: alignment has too many segments", errInvalidEncoding)
	}
	var err error
	dst, err = appendFlaggedInt(
		dst,
		true,
		true,
		uint32(len(alignment.segments)), // #nosec G115 -- bounded above by threeByteLimit
	)
	if err != nil {
		return nil, err
	}
	for _, segment := range alignment.segments {
		dst, err = appendSegment(dst, segment)
		if err != nil {
			return nil, err
		}
	}
	return dst, nil
}

func (d *decoder) decodeAlignment() (Alignment, error) {
	if err := d.enter(); err != nil {
		return Alignment{}, err
	}
	defer d.leave()
	x, y, value, err := d.readFlaggedInt()
	if err != nil {
		return Alignment{}, err
	}
	if x && y {
		if value == 1 {
			return Alignment{}, fmt.Errorf(
				"%w: singleton alignment uses sequence encoding",
				errInvalidEncoding,
			)
		}
		if int64(value) > int64(len(d.data)-d.off) {
			return Alignment{}, io.ErrUnexpectedEOF
		}
		segments := make([]AlignmentSegment, 0, min(int(value), 1024))
		for range value {
			x, y, segmentValue, readErr := d.readFlaggedInt()
			if readErr != nil {
				return Alignment{}, readErr
			}
			segment, segmentErr := d.decodeSegmentWithFlags(
				x,
				y,
				segmentValue,
			)
			if segmentErr != nil {
				return Alignment{}, segmentErr
			}
			segments = append(segments, segment)
		}
		return NewAlignment(segments...), nil
	}
	segment, err := d.decodeSegmentWithFlags(x, y, value)
	if err != nil {
		return Alignment{}, err
	}
	return NewAlignment(segment), nil
}

func decodeExact[T any](data []byte, decode func(*decoder) (T, error)) (T, error) {
	d := decoder{data: data}
	value, err := decode(&d)
	if err != nil {
		var zero T
		return zero, err
	}
	if d.off != len(data) {
		var zero T
		return zero, fmt.Errorf(
			"%w: %d trailing bytes",
			errInvalidEncoding,
			len(data)-d.off,
		)
	}
	return value, nil
}

// EncodeValue returns the canonical untagged encoding of value.
func EncodeValue(value Value) ([]byte, error) {
	return appendValue(nil, value)
}

// DecodeValue decodes one canonical untagged value.
func DecodeValue(data []byte) (Value, error) {
	return decodeExact(data, (*decoder).decodeValue)
}

// EncodeAlignment returns the canonical untagged encoding of alignment.
func EncodeAlignment(alignment Alignment) ([]byte, error) {
	return appendAlignment(nil, alignment)
}

// DecodeAlignment decodes one canonical untagged alignment.
func DecodeAlignment(data []byte) (Alignment, error) {
	return decodeExact(data, (*decoder).decodeAlignment)
}

// EncodeAlignedValue returns the canonical untagged encoding of value.
func EncodeAlignedValue(value AlignedValue) ([]byte, error) {
	result, err := appendValue(nil, value.value)
	if err != nil {
		return nil, err
	}
	return appendAlignment(result, value.alignment)
}

// DecodeAlignedValue decodes one canonical untagged aligned value.
func DecodeAlignedValue(data []byte) (AlignedValue, error) {
	value, consumed, err := DecodeAlignedValuePrefix(data)
	if err != nil {
		return AlignedValue{}, err
	}
	if consumed != len(data) {
		return AlignedValue{}, fmt.Errorf(
			"%w: %d trailing bytes",
			errInvalidEncoding,
			len(data)-consumed,
		)
	}
	return value, nil
}

// DecodeAlignedValuePrefix decodes one aligned value and returns the number of
// bytes consumed, leaving any following enclosing-format bytes untouched.
func DecodeAlignedValuePrefix(data []byte) (AlignedValue, int, error) {
	d := decoder{data: data}
	if err := d.enter(); err != nil {
		return AlignedValue{}, 0, err
	}
	defer d.leave()
	value, err := d.decodeValue()
	if err != nil {
		return AlignedValue{}, 0, err
	}
	alignment, err := d.decodeAlignment()
	if err != nil {
		return AlignedValue{}, 0, err
	}
	result, ok := NewAlignedValue(value, alignment)
	if !ok {
		return AlignedValue{}, 0, fmt.Errorf(
			"%w: value does not fit alignment",
			errInvalidEncoding,
		)
	}
	return result, d.off, nil
}

func encodeTagged(tag string, payload []byte) []byte {
	result := make([]byte, 0, len(globalTag)+len(tag)+1+len(payload))
	result = append(result, globalTag...)
	result = append(result, tag...)
	result = append(result, ':')
	return append(result, payload...)
}

func decodeTagged(data []byte, tag string) ([]byte, error) {
	prefix := globalTag + tag + ":"
	if len(data) < len(prefix) || string(data[:len(prefix)]) != prefix {
		return nil, fmt.Errorf(
			"%w: expected tag %q",
			errInvalidEncoding,
			prefix,
		)
	}
	return data[len(prefix):], nil
}

// EncodeTaggedAlignedValue returns the tagged ledger encoding of value.
func EncodeTaggedAlignedValue(value AlignedValue) ([]byte, error) {
	payload, err := EncodeAlignedValue(value)
	if err != nil {
		return nil, err
	}
	return encodeTagged("fab-aligned-value[v1]", payload), nil
}

// DecodeTaggedAlignedValue decodes one tagged ledger aligned value.
func DecodeTaggedAlignedValue(data []byte) (AlignedValue, error) {
	payload, err := decodeTagged(data, "fab-aligned-value[v1]")
	if err != nil {
		return AlignedValue{}, err
	}
	return DecodeAlignedValue(payload)
}
