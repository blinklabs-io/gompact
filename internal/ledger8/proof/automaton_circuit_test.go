// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"encoding/hex"
	"testing"

	"golang.org/x/crypto/blake2b"
)

func TestBuildCircuitMetadataAutomatonRustVector(t *testing.T) {
	metadata, err := BuildCircuitMetadata(Architecture{
		Automaton:        true,
		Pow2RangeColumns: 4,
	})
	if err != nil {
		t.Fatalf("build Automaton circuit metadata: %v", err)
	}
	pinned, err := formatPinnedConstraintSystem(metadata)
	if err != nil {
		t.Fatalf("format Automaton circuit metadata: %v", err)
	}
	if len(pinned) != 7687 {
		t.Fatalf("pinned metadata length = %d, want 7687", len(pinned))
	}
	digest := blake2b.Sum512([]byte(pinned))
	const wantDigest = "32fac94862bbe6aa36e5981eab4e1d59" +
		"e63de133cfea0ac17c6d08ea91094c6e" +
		"0ec3cdfb3bf7dfdd00ce0e7be2779cbc" +
		"e2898a508e9540648f291639a9d06f16"
	if got := hex.EncodeToString(digest[:]); got != wantDigest {
		t.Fatalf("pinned metadata digest = %s, want %s", got, wantDigest)
	}
	if len(metadata.AdvicePhases) != 5 {
		t.Fatalf("advice columns = %d, want 5", len(metadata.AdvicePhases))
	}
	if metadata.FixedColumns != 22 {
		t.Fatalf("fixed columns = %d, want 22", metadata.FixedColumns)
	}
	if len(metadata.PermutationColumns) != 8 {
		t.Fatalf(
			"permutation columns = %d, want 8",
			len(metadata.PermutationColumns),
		)
	}
	if len(metadata.GateExpressions) != 5 {
		t.Fatalf(
			"gate expressions = %d, want 5",
			len(metadata.GateExpressions),
		)
	}
	if len(metadata.LookupArguments) != 5 {
		t.Fatalf(
			"lookup arguments = %d, want 5",
			len(metadata.LookupArguments),
		)
	}
	blinding, err := circuitBlindingFactors(metadata)
	if err != nil {
		t.Fatalf("compute blinding factors: %v", err)
	}
	if blinding != 5 {
		t.Fatalf("blinding factors = %d, want 5", blinding)
	}
}

func TestBuildCircuitMetadataAutomatonBase64RustVector(t *testing.T) {
	metadata, err := BuildCircuitMetadata(Architecture{
		Base64:           true,
		Automaton:        true,
		Pow2RangeColumns: 4,
	})
	if err != nil {
		t.Fatalf("build Automaton and Base64 circuit metadata: %v", err)
	}
	pinned, err := formatPinnedConstraintSystem(metadata)
	if err != nil {
		t.Fatalf("format Automaton and Base64 circuit metadata: %v", err)
	}
	if len(pinned) != 8760 {
		t.Fatalf("pinned metadata length = %d, want 8760", len(pinned))
	}
	digest := blake2b.Sum512([]byte(pinned))
	const wantDigest = "ac78610cf1e7baac30533fd67edb499d" +
		"c3d7150d4be99f7e54d38d5b63826668" +
		"a2e7184abc06662e547fd6d13e33cb65" +
		"4ff6e9b791e0b5bf1a8869d7ce989dd4"
	if got := hex.EncodeToString(digest[:]); got != wantDigest {
		t.Fatalf("pinned metadata digest = %s, want %s", got, wantDigest)
	}
	if len(metadata.AdvicePhases) != 5 {
		t.Fatalf("advice columns = %d, want 5", len(metadata.AdvicePhases))
	}
	if metadata.FixedColumns != 25 {
		t.Fatalf("fixed columns = %d, want 25", metadata.FixedColumns)
	}
	if len(metadata.PermutationColumns) != 8 {
		t.Fatalf(
			"permutation columns = %d, want 8",
			len(metadata.PermutationColumns),
		)
	}
	if len(metadata.GateExpressions) != 5 {
		t.Fatalf(
			"gate expressions = %d, want 5",
			len(metadata.GateExpressions),
		)
	}
	if len(metadata.LookupArguments) != 6 {
		t.Fatalf(
			"lookup arguments = %d, want 6",
			len(metadata.LookupArguments),
		)
	}
	blinding, err := circuitBlindingFactors(metadata)
	if err != nil {
		t.Fatalf("compute blinding factors: %v", err)
	}
	if blinding != 5 {
		t.Fatalf("blinding factors = %d, want 5", blinding)
	}
}
