// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"encoding/binary"
	"fmt"
	"io"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

const (
	scalarSize = blsfr.Bytes
	pointSize  = bls12381.SizeOfG1AffineCompressed
)

func scalarBytes(value *blsfr.Element) [scalarSize]byte {
	encoded := value.Bytes()
	reverse(encoded[:])
	return encoded
}

func readScalar(reader io.Reader) (blsfr.Element, []byte, error) {
	encoded := make([]byte, scalarSize)
	if _, err := io.ReadFull(reader, encoded); err != nil {
		return blsfr.Element{}, nil, fmt.Errorf("read proof scalar: %w", err)
	}

	canonical := append([]byte(nil), encoded...)
	reverse(canonical)
	var value blsfr.Element
	if err := value.SetBytesCanonical(canonical); err != nil {
		return blsfr.Element{}, nil, fmt.Errorf("decode proof scalar: %w", err)
	}
	return value, encoded, nil
}

func pointBytes(value *bls12381.G1Affine) [pointSize]byte {
	return value.Bytes()
}

func readPoint(reader io.Reader) (bls12381.G1Affine, []byte, error) {
	encoded := make([]byte, pointSize)
	if _, err := io.ReadFull(reader, encoded); err != nil {
		return bls12381.G1Affine{}, nil, fmt.Errorf("read proof point: %w", err)
	}

	var value bls12381.G1Affine
	consumed, err := value.SetBytes(encoded)
	if err != nil || consumed != pointSize {
		if err == nil {
			err = fmt.Errorf("consumed %d bytes", consumed)
		}
		return bls12381.G1Affine{}, nil, fmt.Errorf(
			"decode proof point: %w",
			err,
		)
	}
	return value, encoded, nil
}

func uint32Bytes(value uint32) [4]byte {
	var encoded [4]byte
	binary.LittleEndian.PutUint32(encoded[:], value)
	return encoded
}

func readUint32(reader io.Reader) (uint32, []byte, error) {
	var encoded [4]byte
	if _, err := io.ReadFull(reader, encoded[:]); err != nil {
		return 0, nil, fmt.Errorf("read proof uint32: %w", err)
	}
	return binary.LittleEndian.Uint32(encoded[:]), encoded[:], nil
}

func reverse(value []byte) {
	for left, right := 0, len(value)-1; left < right; left, right = left+1, right-1 {
		value[left], value[right] = value[right], value[left]
	}
}
