// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
)

const rustVerifierKeyHeader = "010000000000000000000000000000010800000000030411000000"

const rustVerifierKeyPermutationCommitments = "b5b0ad63f4f9ff10cc0fac620048f8bc6386b85ba5526819a7f02cf1166e1699" +
	"419c08b30a8e4e80f3d1110d32a32df5b54f5917d812ae5d31d1b189b9807bf0" +
	"a334b1b1841f6fa759a65df08417873454574a591eb90d23563295f1234d3e2f8" +
	"da13b92acd82a2058c0489c8a1f4f5eb4078d742092f973ad0c9b93805d013b88" +
	"f4d225842c154d13cdb7a64f3fd8d0b4cdc2c049585812630d274730892e160ed" +
	"0707b9273172339bc80732a8ba9a9cb7c4869d9036725d4fa8c7e93550d5cb9d" +
	"341d456f47ec242f9615e6f08189a378d130055f2cb9ae302899e90818d3ebb927" +
	"cb2ca532792efc1d4ed8045fcbcad9976080f3f33c9c41ac7ed41fe24a92d58a9" +
	"5dfd584210e381b5b5f86943ca4a6cfd7c7bbe5c1be1f1ceb8493c9e7480986f" +
	"7215a9b5e4bc69608acaeb755cc0ed4dd7bd88976da07e9c47756f1c9b90ef494" +
	"c5cc3031ac6c9b5570fe5c45d8c6b8be655266939e1b8876ecc9ac344dea6ed48" +
	"b207bb7697935cb916438ee2dbf6d4dde6e2d8b0f8a78753830fad87"

func TestDecodeVerifierKeyRustVector(t *testing.T) {
	infinity := "c0" + strings.Repeat("00", pointSize-1)
	encoded, err := hex.DecodeString(
		rustVerifierKeyHeader +
			strings.Repeat(infinity, 17) +
			rustVerifierKeyPermutationCommitments,
	)
	if err != nil {
		t.Fatalf("decode fixture: %v", err)
	}
	if sum := sha256.Sum256(encoded); hex.EncodeToString(sum[:]) !=
		"678862d90053383a975944370dfbf8318c80213959ca20e59287c6b5cb74a06b" {
		t.Fatalf("unexpected fixture digest: %x", sum)
	}

	key, err := DecodeVerifierKey(encoded)
	if err != nil {
		t.Fatalf("decode verifier key: %v", err)
	}
	if key.Architecture != (Architecture{Pow2RangeColumns: 1}) {
		t.Fatalf("unexpected architecture: %+v", key.Architecture)
	}
	if key.MaxBitLen != 8 || key.PublicInputs != 0 || key.K != 4 {
		t.Fatalf(
			"unexpected key metadata: max bits %d, inputs %d, k %d",
			key.MaxBitLen,
			key.PublicInputs,
			key.K,
		)
	}
	if len(key.FixedCommitments) != 17 ||
		len(key.PermutationCommitments) != 8 {
		t.Fatalf(
			"unexpected commitment counts: fixed %d, permutation %d",
			len(key.FixedCommitments),
			len(key.PermutationCommitments),
		)
	}
}

func TestDecodeVerifierKeyArchitectureFlags(t *testing.T) {
	encoded, err := hex.DecodeString(
		"01000000010101010101010101010111" +
			"0000000000" +
			"030000000000",
	)
	if err != nil {
		t.Fatalf("decode fixture: %v", err)
	}
	key, err := DecodeVerifierKey(encoded)
	if err != nil {
		t.Fatalf("decode verifier key: %v", err)
	}
	want := Architecture{
		Jubjub:           true,
		Poseidon:         true,
		SHA256:           true,
		SHA512:           true,
		Keccak256:        true,
		SHA3_256:         true,
		Blake2b:          true,
		Secp256k1:        true,
		BLS12381:         true,
		Base64:           true,
		Automaton:        true,
		Pow2RangeColumns: 17,
	}
	if key.Architecture != want {
		t.Fatalf("unexpected architecture: %+v", key.Architecture)
	}
}

func TestDecodeVerifierKeyRejectsInvalidInput(t *testing.T) {
	infinity := "c0" + strings.Repeat("00", pointSize-1)
	valid, err := hex.DecodeString(
		"01000000000000000000000000000001" +
			"0000000000" +
			"030001000000" + infinity,
	)
	if err != nil {
		t.Fatalf("decode fixture: %v", err)
	}

	tests := map[string][]byte{
		"empty":                 nil,
		"oversized key":         make([]byte, maxVerifierKeySize+1),
		"architecture version":  replaceByte(valid, 0, 2),
		"non-canonical boolean": replaceByte(valid, 4, 2),
		"proof-system version":  replaceByte(valid, 21, 2),
		"oversized circuit":     replaceByte(valid, 22, ledger8MaxDegree+1),
		"truncated commitment":  valid[:len(valid)-1],
		"invalid commitment":    replaceByte(valid, 27, 0xff),
		"partial permutation":   append(append([]byte(nil), valid...), 0),
	}
	for name, encoded := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := DecodeVerifierKey(encoded)
			if !errors.Is(err, ErrInvalidVerifierKey) {
				t.Fatalf("expected invalid verifier key, got %v", err)
			}
		})
	}
}

func replaceByte(input []byte, index int, value byte) []byte {
	result := append([]byte(nil), input...)
	result[index] = value
	return result
}
