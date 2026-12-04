// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"encoding/hex"
	"errors"
	"math/big"
	"testing"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

const (
	multiopenProof = "986c083fcd55e80642e279c79d958e66d938b4bee68f9e64" +
		"ab3bb79923828f3498b4ce8ede1ddd576b6e59b0b189e373" +
		"a1e9f9c8036f45b77959bde4ba741f261aef6fbee0377662" +
		"fb068d7bfb2756b1dab61f3f8e47529c81815098d4d012a8" +
		"96033f4e083928f37f18f233cb11add10698214554f4453f" +
		"566802a4ae61405d6861b32ba5675c774bfa07f089f36a36" +
		"163d5c29c0414954e8bc9ac11eefe497472494c72106387c" +
		"275a53f48edc7b234d2862a977ad7bc0f23344f8364921b9" +
		"4df20e203bff20a70e934514fbeab003f4cde2a73b39e294" +
		"68a5f4b757dee7c2180924241ccac7f4601490a894480b1e" +
		"b28adc8406400402b79978a32849143e75bb8c1dcf3cf1f5" +
		"3a9eab8b6b2f242a8cf9f3dbcffbd834e13afd7940337b90" +
		"8b99d2edc3631a94b52cd722f5012d2a6b3700a6ac09e91" +
		"018622c315dc8025917d9c3f2ee043206ebfdc8a548e4d09" +
		"c2b518b721d83c06ed8fe52e22f9c8f55a9847b5ca6b0b" +
		"b44a53d096344df4b7314e4999bb35fa95b9feb188539e3d" +
		"32d85d1d50ae38b8ddf569d6bfcec87998fc66356b5286a1" +
		"83b67b7b9d0381cba68849c6519e3da7ca859c0ecd271f28" +
		"b7b0afda5cdca3ba41b173d44227bb84d989bd8cc84d33a5" +
		"e888ded24ca94807fb7"
	multiopenSG2 = "a8aa0328cdf7fbaf20c14f38c35b1c8e4695ed1d79d52423" +
		"01eba71ea42028a5c2c04d2597a8a45510c41d66dfeed177" +
		"0c687ec347430f4764e164344ec541b2141c4b6b2c4ce776" +
		"a0e861e3be91572c9e54b1aa080451f281747530b3edfa50"
)

func TestPrepareOpeningRustVector(t *testing.T) {
	if valid := verifyMultiopenVector(t, false); !valid {
		t.Fatal("ledger-8 multi-opening verifier rejected the Rust proof")
	}
	if valid := verifyMultiopenVector(t, true); valid {
		t.Fatal("ledger-8 multi-opening verifier accepted a changed evaluation")
	}
}

func TestPrepareOpeningRejectsDuplicateQuery(t *testing.T) {
	_, _, generator, _ := bls12381.Generators()
	commitment := NewCommitment(generator)
	var point, evaluation blsfr.Element
	point.SetUint64(2)
	evaluation.SetUint64(3)
	query := NewVerifierQuery(point, commitment, evaluation)
	_, err := PrepareOpening(
		[]VerifierQuery{query, query},
		NewTranscript(nil),
	)
	if !errors.Is(err, ErrDuplicateQuery) {
		t.Fatalf("PrepareOpening() error = %v, want ErrDuplicateQuery", err)
	}
}

func TestLagrangeInterpolate(t *testing.T) {
	points := []blsfr.Element{{}, {}}
	points[0].SetUint64(2)
	points[1].SetUint64(5)
	evaluations := []blsfr.Element{{}, {}}
	evaluations[0].SetUint64(13)
	evaluations[1].SetUint64(22)
	coefficients, err := lagrangeInterpolate(points, evaluations)
	if err != nil {
		t.Fatalf("lagrangeInterpolate() error = %v", err)
	}
	var seven, three blsfr.Element
	seven.SetUint64(7)
	three.SetUint64(3)
	if !coefficients[0].Equal(&seven) || !coefficients[1].Equal(&three) {
		t.Fatal("interpolation did not recover 3x + 7")
	}
}

func TestChoppedCommitmentTerms(t *testing.T) {
	_, _, generator, _ := bls12381.Generators()
	var double bls12381.G1Affine
	double.ScalarMultiplication(&generator, big.NewInt(2))
	commitment, err := NewChoppedCommitment(
		[]bls12381.G1Affine{generator, double},
		3,
	)
	if err != nil {
		t.Fatalf("NewChoppedCommitment() error = %v", err)
	}
	var point blsfr.Element
	point.SetUint64(2)
	terms, err := commitment.terms(&point)
	if err != nil {
		t.Fatalf("terms() error = %v", err)
	}
	var msm MSM
	for _, term := range terms {
		msm.AppendTerm(term.scalar, term.point)
	}
	result, err := msm.evaluate()
	if err != nil {
		t.Fatalf("evaluate() error = %v", err)
	}
	var expected bls12381.G1Affine
	expected.ScalarMultiplication(&generator, big.NewInt(9))
	if !result.Equal(&expected) {
		t.Fatal("chopped commitment terms did not use x^(n-1)")
	}
}

func verifyMultiopenVector(t *testing.T, changeEvaluation bool) bool {
	t.Helper()
	proofBytes, err := hex.DecodeString(multiopenProof)
	if err != nil {
		t.Fatalf("decode proof: %v", err)
	}
	transcript := NewTranscript(proofBytes)
	a, err := transcript.ReadPoint()
	if err != nil {
		t.Fatalf("read commitment a: %v", err)
	}
	b, err := transcript.ReadPoint()
	if err != nil {
		t.Fatalf("read commitment b: %v", err)
	}
	c, err := transcript.ReadPoint()
	if err != nil {
		t.Fatalf("read commitment c: %v", err)
	}
	x := transcript.SqueezeChallenge()
	y := transcript.SqueezeChallenge()
	avx, err := transcript.ReadScalar()
	if err != nil {
		t.Fatalf("read a(x): %v", err)
	}
	avy, err := transcript.ReadScalar()
	if err != nil {
		t.Fatalf("read a(y): %v", err)
	}
	bvx, err := transcript.ReadScalar()
	if err != nil {
		t.Fatalf("read b(x): %v", err)
	}
	cvy, err := transcript.ReadScalar()
	if err != nil {
		t.Fatalf("read c(y): %v", err)
	}
	if changeEvaluation {
		bvx = avx
	}
	aCommitment := NewCommitment(a)
	bCommitment := NewCommitment(b)
	cCommitment := NewCommitment(c)
	queries := []VerifierQuery{
		NewVerifierQuery(x, aCommitment, avx),
		NewVerifierQuery(y, aCommitment, avy),
		NewVerifierQuery(x, bCommitment, bvx),
		NewVerifierQuery(y, cCommitment, cvy),
	}
	accumulator, err := PrepareOpening(queries, transcript)
	if err != nil {
		t.Fatalf("PrepareOpening() error = %v", err)
	}
	if err := transcript.AssertEmpty(); err != nil {
		t.Fatalf("AssertEmpty() error = %v", err)
	}
	_, _, _, g2 := bls12381.Generators()
	params := VerifierParams{g2: g2, sG2: mustG2FromHex(multiopenSG2)}
	valid, err := accumulator.Check(&params)
	if err != nil {
		t.Fatalf("Check() error = %v", err)
	}
	return valid
}
