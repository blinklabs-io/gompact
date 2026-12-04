// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"encoding/hex"
	"errors"
	"testing"

	"golang.org/x/crypto/blake2b"
)

func TestBuildCircuitMetadataJubjubRustVector(t *testing.T) {
	metadata, err := BuildCircuitMetadata(Architecture{
		Jubjub:           true,
		Pow2RangeColumns: 4,
	})
	if err != nil {
		t.Fatalf("build Jubjub circuit metadata: %v", err)
	}
	pinned, err := formatPinnedConstraintSystem(metadata)
	if err != nil {
		t.Fatalf("format Jubjub circuit metadata: %v", err)
	}
	if len(pinned) != 12275 {
		t.Fatalf("pinned metadata length = %d, want 12275", len(pinned))
	}
	digest := blake2b.Sum512([]byte(pinned))
	const wantDigest = "0fab53b4452c7310a4c53fea0566c14a" +
		"dcb938fa604e44ebb3f0d3f990d6aefc" +
		"c5a6edcf29f103e5554089d158cee24b" +
		"888b3e6a3fb3c71dc2c7de27fcafc9f0"
	if got := hex.EncodeToString(digest[:]); got != wantDigest {
		t.Fatalf("pinned metadata digest = %s, want %s", got, wantDigest)
	}
	if len(metadata.AdvicePhases) != 9 {
		t.Fatalf("advice columns = %d, want 9", len(metadata.AdvicePhases))
	}
	if metadata.FixedColumns != 20 {
		t.Fatalf("fixed columns = %d, want 20", metadata.FixedColumns)
	}
	if len(metadata.PermutationColumns) != 10 {
		t.Fatalf(
			"permutation columns = %d, want 10",
			len(metadata.PermutationColumns),
		)
	}
	if len(metadata.GateExpressions) != 12 {
		t.Fatalf(
			"gate expressions = %d, want 12",
			len(metadata.GateExpressions),
		)
	}
}

func TestBuildCircuitMetadataMatchesBaseHelper(t *testing.T) {
	architecture := Architecture{Pow2RangeColumns: 1}
	fromArchitecture, err := BuildCircuitMetadata(architecture)
	if err != nil {
		t.Fatalf("build architecture metadata: %v", err)
	}
	fromBase, err := BuildBaseCircuitMetadata(1)
	if err != nil {
		t.Fatalf("build base metadata: %v", err)
	}
	assertPinnedMetadataEqual(t, fromArchitecture, fromBase)
}

func TestBuildCircuitMetadataRejectsUnsupportedFeatures(t *testing.T) {
	tests := []Architecture{
		{Poseidon: true},
		{SHA256: true},
		{SHA512: true},
		{Keccak256: true},
		{SHA3_256: true},
		{Blake2b: true},
		{Secp256k1: true},
		{BLS12381: true},
		{Base64: true},
		{Automaton: true},
	}
	for index, architecture := range tests {
		architecture.Pow2RangeColumns = 1
		if _, err := BuildCircuitMetadata(architecture); !errors.Is(
			err,
			ErrUnsupportedCircuitArchitecture,
		) {
			t.Fatalf("architecture %d: error = %v", index, err)
		}
	}
}
