// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"encoding/hex"
	"errors"
	"testing"

	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

func TestEvaluationDomainRustVector(t *testing.T) {
	domain, err := NewEvaluationDomain(5, 4)
	if err != nil {
		t.Fatalf("construct domain: %v", err)
	}
	if domain.Size() != 16 || domain.K() != 4 || domain.ExtendedK() != 6 ||
		domain.QuotientPolynomialDegree() != 4 {
		t.Fatalf(
			"unexpected domain: n=%d k=%d extended=%d quotient=%d",
			domain.Size(),
			domain.K(),
			domain.ExtendedK(),
			domain.QuotientPolynomialDegree(),
		)
	}
	assertScalarEqual(
		t,
		domain.Root(),
		"cebc4277d861ea53766f0bf212b3be172cc3ce34f80a1cddf97a264091ceb120",
	)

	var x blsfr.Element
	x.SetUint64(42)
	assertScalarEqual(
		t,
		domain.Rotate(x, -3),
		"3f410c5506a95d691c6301527cc54d6871487e3ab19e7da9a3199e7a4c48a524",
	)
	assertScalarEqual(
		t,
		domain.Rotate(x, 3),
		"17cb685e642e4314085fa430c093ef16c6c03b32d93b31062dea5a357ab3f914",
	)

	rotations := []int32{-3, -2, -1, 0, 1, 2, 3}
	evaluations := domain.EvaluateLagrange(x, rotations)
	want := []string{
		"f2c08aea22df694fd44977552533902bd675523422bb2f33ef1c1b65c419db2c",
		"d37fa64024a92fda3a73ddc3d143546d4b1b4d4b3d5f5c9db2a03cccaa940428",
		"6277cf9d0d435751c5978da96951706bbfaab09683c193d5ce7ded7b278be23c",
		"3f961430df6efbff0232ffaf41ac1aff82096b858489d09c789668c71eae3541",
		"b01e6000c7a9d4bb7d4328967a1cf22697751fff3041ef6e919eae08912d192a",
		"48b86a1e4fa829cf2f38ab8391bc4d8623831dab0bbcf0b90ccb5e3cf43f9a09",
		"7051b963c88c30cb6581d42242edf84144b0ffeb9db91206fc397b6798cf8a03",
	}
	for index := range evaluations {
		assertScalarEqual(t, evaluations[index], want[index])
	}
}

func TestEvaluationDomainLagrangePartition(t *testing.T) {
	domain, err := NewEvaluationDomain(3, 5)
	if err != nil {
		t.Fatalf("construct domain: %v", err)
	}
	rotations := make([]int32, domain.Size())
	for index := range rotations {
		rotations[index] = int32(index) // #nosec G115 -- domain is ledger bounded
	}
	var x blsfr.Element
	x.SetUint64(12345)
	evaluations := domain.EvaluateLagrange(x, rotations)
	var sum blsfr.Element
	for index := range evaluations {
		sum.Add(&sum, &evaluations[index])
	}
	if !sum.IsOne() {
		t.Fatalf("Lagrange basis sums to %s, want 1", sum.String())
	}
}

func TestNewEvaluationDomainRejectsInvalidInput(t *testing.T) {
	tests := []struct {
		degree uint32
		k      uint8
	}{
		{degree: 0, k: 4},
		{degree: 1, k: 4},
		{degree: 3, k: scalarTwoAdicity + 1},
		{degree: ^uint32(0), k: scalarTwoAdicity},
	}
	for _, test := range tests {
		_, err := NewEvaluationDomain(test.degree, test.k)
		if !errors.Is(err, ErrInvalidEvaluationDomain) {
			t.Fatalf(
				"NewEvaluationDomain(%d, %d) error = %v",
				test.degree,
				test.k,
				err,
			)
		}
	}
}

func assertScalarEqual(t *testing.T, got blsfr.Element, wantHex string) {
	t.Helper()
	wantBytes, err := hex.DecodeString(wantHex)
	if err != nil {
		t.Fatalf("decode scalar: %v", err)
	}
	reverse(wantBytes)
	var want blsfr.Element
	if err := want.SetBytesCanonical(wantBytes); err != nil {
		t.Fatalf("parse scalar: %v", err)
	}
	if !got.Equal(&want) {
		t.Fatalf("scalar = %s, want %s", got.String(), want.String())
	}
}
