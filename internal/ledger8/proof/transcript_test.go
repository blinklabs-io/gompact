// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"testing"

	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

func TestTranscriptChallengeVectors(t *testing.T) {
	// These values were generated with CircuitTranscript<blake2b_simd::State>
	// from midnight-proofs 0.7.1 and midnight-curves 0.2.0.
	tests := []struct {
		name     string
		prepare  func(*Transcript)
		expected string
	}{
		{
			name:     "empty",
			prepare:  func(*Transcript) {},
			expected: "86a871cbf8fa08b1a40b01d93d0979ed6d6da83f0a88f4b5b455b59f8462ce0a",
		},
		{
			name: "common values",
			prepare: func(transcript *Transcript) {
				transcript.CommonUint32(0x01020304)
				var one blsfr.Element
				one.SetOne()
				transcript.CommonScalar(&one)
				_, _, generator, _ := bls12381.Generators()
				transcript.CommonPoint(&generator)
			},
			expected: "1877fa83722154c3139ec11042438932daa0c23fd87f3fbb399d2412e0158540",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			transcript := NewTranscript(nil)
			test.prepare(transcript)
			challenge := transcript.SqueezeChallenge()
			encoded := scalarBytes(&challenge)
			if got := hex.EncodeToString(encoded[:]); got != test.expected {
				t.Fatalf("challenge = %s, want %s", got, test.expected)
			}
		})
	}
}

func TestTranscriptChainsChallenges(t *testing.T) {
	transcript := NewTranscript(nil)
	_ = transcript.SqueezeChallenge()
	second := transcript.SqueezeChallenge()
	encoded := scalarBytes(&second)
	want := "42fe0ebc951975defaa2735eb2b3bc7dd5824ce069796b289f1fba7cdb2ae357"
	if got := hex.EncodeToString(encoded[:]); got != want {
		t.Fatalf("second challenge = %s, want %s", got, want)
	}
}

func TestTranscriptReadValues(t *testing.T) {
	var scalar blsfr.Element
	scalar.SetUint64(42)
	_, _, point, _ := bls12381.Generators()

	uintEncoded := uint32Bytes(0x01020304)
	scalarEncoded := scalarBytes(&scalar)
	pointEncoded := pointBytes(&point)
	proofBytes := append([]byte{}, uintEncoded[:]...)
	proofBytes = append(proofBytes, scalarEncoded[:]...)
	proofBytes = append(proofBytes, pointEncoded[:]...)

	transcript := NewTranscript(proofBytes)
	integer, err := transcript.ReadUint32()
	if err != nil {
		t.Fatalf("ReadUint32() error = %v", err)
	}
	if integer != 0x01020304 {
		t.Fatalf("ReadUint32() = %x, want 01020304", integer)
	}
	readScalar, err := transcript.ReadScalar()
	if err != nil {
		t.Fatalf("ReadScalar() error = %v", err)
	}
	if !readScalar.Equal(&scalar) {
		t.Fatal("ReadScalar() returned a different scalar")
	}
	readPoint, err := transcript.ReadPoint()
	if err != nil {
		t.Fatalf("ReadPoint() error = %v", err)
	}
	if !readPoint.Equal(&point) {
		t.Fatal("ReadPoint() returned a different point")
	}
	if err := transcript.AssertEmpty(); err != nil {
		t.Fatalf("AssertEmpty() error = %v", err)
	}

	challenge := transcript.SqueezeChallenge()
	common := NewTranscript(nil)
	common.CommonUint32(integer)
	common.CommonScalar(&scalar)
	common.CommonPoint(&point)
	want := common.SqueezeChallenge()
	if !challenge.Equal(&want) {
		t.Fatal("read and common values produced different challenges")
	}
}

func TestTranscriptRejectsInvalidEncodings(t *testing.T) {
	scalarModulus := []byte{
		0x01, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff,
		0xfe, 0x5b, 0xfe, 0xff, 0x02, 0xa4, 0xbd, 0x53,
		0x05, 0xd8, 0xa1, 0x09, 0x08, 0xd8, 0x39, 0x33,
		0x48, 0x7d, 0x9d, 0x29, 0x53, 0xa7, 0xed, 0x73,
	}
	tests := []struct {
		name  string
		proof []byte
		read  func(*Transcript) error
	}{
		{
			name:  "short uint32",
			proof: []byte{1, 2, 3},
			read: func(transcript *Transcript) error {
				_, err := transcript.ReadUint32()
				return err
			},
		},
		{
			name:  "non-canonical scalar",
			proof: scalarModulus,
			read: func(transcript *Transcript) error {
				_, err := transcript.ReadScalar()
				return err
			},
		},
		{
			name:  "invalid point",
			proof: bytes.Repeat([]byte{0xff}, pointSize),
			read: func(transcript *Transcript) error {
				_, err := transcript.ReadPoint()
				return err
			},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := test.read(NewTranscript(test.proof)); err == nil {
				t.Fatal("read accepted an invalid encoding")
			}
		})
	}
}

func TestTranscriptRejectsTrailingBytes(t *testing.T) {
	transcript := NewTranscript([]byte{1})
	if err := transcript.AssertEmpty(); err == nil {
		t.Fatal("AssertEmpty() accepted trailing bytes")
	}

	short := NewTranscript(nil)
	if _, err := short.ReadPoint(); !errors.Is(err, io.EOF) {
		t.Fatalf("ReadPoint() error = %v, want io.EOF", err)
	}
}
