// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	"github.com/consensys/gnark-crypto/ecc"
	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

var ErrInvalidProofBatch = errors.New("invalid proof batch")

const (
	// Ledger8ParamsSHA256 identifies the public parameters embedded by the
	// ledger-8 transient-crypto crate as bls_midnight_2p14.
	Ledger8ParamsSHA256 = "fc253016885ec830e97808c9ec920bb5cab5c21af590380a6cb5eb0538e2b244"

	ledger8ParamsDegree = 14
	rawG1Size           = bls12381.SizeOfG1AffineUncompressed
	rawG2Size           = bls12381.SizeOfG2AffineUncompressed
	ledger8SG2          = "a4bbe1a24fcc4f988c6ef268d0c1160eac0a0c4f53d80bd7" +
		"4f3d2e4667be27408625a83825354e27c70859883102eb43" +
		"07acb569b3187c0fd1993980aa52a6e9e2080b9697fab96a" +
		"bd5c5f1c3b988256f2d99366f1bbccf13cf0e20702fee18c"
)

// VerifierParams contains the G2 points required by the ledger-8 KZG opening
// check.
type VerifierParams struct {
	g2  bls12381.G2Affine
	sG2 bls12381.G2Affine
}

// Ledger8VerifierParams returns the verifier parameters from the exact
// bls_midnight_2p14 artifact bundled by ledger 8.
func Ledger8VerifierParams() VerifierParams {
	_, _, _, g2 := bls12381.Generators()
	return VerifierParams{
		g2:  g2,
		sG2: mustG2FromHex(ledger8SG2),
	}
}

// ReadVerifierParams extracts verifier parameters from the
// ParamsKZG::write_custom RawBytesUnchecked representation used by ledger 8.
func ReadVerifierParams(reader io.Reader) (VerifierParams, error) {
	var encodedDegree [4]byte
	if _, err := io.ReadFull(reader, encodedDegree[:]); err != nil {
		return VerifierParams{}, fmt.Errorf("read KZG degree: %w", err)
	}
	degree := binary.LittleEndian.Uint32(encodedDegree[:])
	if degree > ledger8ParamsDegree {
		return VerifierParams{}, fmt.Errorf(
			"KZG degree %d exceeds ledger-8 maximum %d",
			degree,
			ledger8ParamsDegree,
		)
	}

	pointCount := int64(2) * (int64(1) << degree)
	if _, err := io.CopyN(io.Discard, reader, pointCount*rawG1Size); err != nil {
		return VerifierParams{}, fmt.Errorf("skip KZG G1 parameters: %w", err)
	}

	g2, err := readRawG2(reader)
	if err != nil {
		return VerifierParams{}, fmt.Errorf("read KZG G2 generator: %w", err)
	}
	sG2, err := readRawG2(reader)
	if err != nil {
		return VerifierParams{}, fmt.Errorf("read KZG tau commitment: %w", err)
	}

	var extra [1]byte
	if _, err := io.ReadFull(reader, extra[:]); err == nil {
		return VerifierParams{}, errors.New(
			"KZG parameters contain trailing bytes",
		)
	} else if err != io.EOF {
		return VerifierParams{}, fmt.Errorf("check KZG parameter boundary: %w", err)
	}
	return VerifierParams{g2: g2, sG2: sG2}, nil
}

// MSM accumulates scalar multiples of G1 points.
type MSM struct {
	scalars []blsfr.Element
	bases   []bls12381.G1Affine
}

// AppendTerm adds scalar * base to the accumulator.
func (m *MSM) AppendTerm(scalar blsfr.Element, base bls12381.G1Affine) {
	m.scalars = append(m.scalars, scalar)
	m.bases = append(m.bases, base)
}

// Add appends all terms from other.
func (m *MSM) Add(other *MSM) {
	m.scalars = append(m.scalars, other.scalars...)
	m.bases = append(m.bases, other.bases...)
}

// Scale multiplies every accumulated scalar by factor.
func (m *MSM) Scale(factor *blsfr.Element) {
	for index := range m.scalars {
		m.scalars[index].Mul(&m.scalars[index], factor)
	}
}

func (m *MSM) evaluate() (bls12381.G1Affine, error) {
	if len(m.scalars) != len(m.bases) {
		return bls12381.G1Affine{}, fmt.Errorf(
			"KZG MSM has %d scalars and %d bases",
			len(m.scalars),
			len(m.bases),
		)
	}
	if len(m.scalars) == 0 {
		return bls12381.G1Affine{}, nil
	}
	if len(m.scalars) == 1 && m.scalars[0].IsOne() {
		return m.bases[0], nil
	}

	var result bls12381.G1Affine
	if _, err := result.MultiExp(m.bases, m.scalars, ecc.MultiExpConfig{}); err != nil {
		return bls12381.G1Affine{}, fmt.Errorf("evaluate KZG MSM: %w", err)
	}
	return result, nil
}

func (m *MSM) clone() MSM {
	return MSM{
		scalars: append([]blsfr.Element(nil), m.scalars...),
		bases:   append([]bls12381.G1Affine(nil), m.bases...),
	}
}

// DualMSM is the two-channel accumulator produced by the KZG multi-opening
// verifier.
type DualMSM struct {
	Left  MSM
	Right MSM
}

// Scale multiplies both accumulator channels by factor.
func (m *DualMSM) Scale(factor *blsfr.Element) {
	m.Left.Scale(factor)
	m.Right.Scale(factor)
}

// Add appends both channels from other.
func (m *DualMSM) Add(other *DualMSM) {
	m.Left.Add(&other.Left)
	m.Right.Add(&other.Right)
}

// Check performs the final KZG pairing equation.
func (m *DualMSM) Check(params *VerifierParams) (bool, error) {
	if params == nil {
		return false, fmt.Errorf(
			"%w: nil verifier parameters",
			ErrInvalidProofBatch,
		)
	}
	left, err := m.Left.evaluate()
	if err != nil {
		return false, err
	}
	right, err := m.Right.evaluate()
	if err != nil {
		return false, err
	}

	var negativeG2 bls12381.G2Affine
	negativeG2.Neg(&params.g2)
	valid, err := bls12381.PairingCheck(
		[]bls12381.G1Affine{left, right},
		[]bls12381.G2Affine{params.sG2, negativeG2},
	)
	if err != nil {
		return false, fmt.Errorf("check KZG pairing: %w", err)
	}
	return valid, nil
}

// BatchCheck combines prepared proof accumulators using the ledger-8 batch
// challenge and performs one final pairing check. Each summary is the next
// challenge squeezed from its fully consumed proof transcript.
func BatchCheck(
	accumulators []DualMSM,
	summaries []blsfr.Element,
	params *VerifierParams,
) (bool, error) {
	if len(accumulators) == 0 || len(accumulators) != len(summaries) {
		return false, fmt.Errorf(
			"%w: %d accumulators and %d summaries",
			ErrInvalidProofBatch,
			len(accumulators),
			len(summaries),
		)
	}

	batchTranscript := NewTranscript(nil)
	for index := range summaries {
		batchTranscript.CommonScalar(&summaries[index])
	}
	challenge := batchTranscript.SqueezeChallenge()
	combined := DualMSM{
		Left:  accumulators[0].Left.clone(),
		Right: accumulators[0].Right.clone(),
	}
	for index := 1; index < len(accumulators); index++ {
		combined.Scale(&challenge)
		combined.Add(&accumulators[index])
	}
	return combined.Check(params)
}

func readRawG2(reader io.Reader) (bls12381.G2Affine, error) {
	encoded := make([]byte, rawG2Size)
	if _, err := io.ReadFull(reader, encoded); err != nil {
		return bls12381.G2Affine{}, err
	}
	var point bls12381.G2Affine
	consumed, err := point.SetBytes(encoded)
	if err != nil {
		return bls12381.G2Affine{}, err
	}
	if consumed != len(encoded) {
		return bls12381.G2Affine{}, fmt.Errorf(
			"decoded %d of %d G2 bytes",
			consumed,
			len(encoded),
		)
	}
	return point, nil
}

func mustG2FromHex(value string) bls12381.G2Affine {
	encoded, err := hex.DecodeString(value)
	if err != nil {
		panic(fmt.Sprintf("decode embedded G2 point: %v", err))
	}
	var point bls12381.G2Affine
	if _, err := point.SetBytes(encoded); err != nil {
		panic(fmt.Sprintf("parse embedded G2 point: %v", err))
	}
	return point
}
