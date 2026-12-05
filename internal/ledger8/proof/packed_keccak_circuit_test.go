// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"encoding/hex"
	"testing"

	"golang.org/x/crypto/blake2b"
)

func TestBuildCircuitMetadataPackedKeccakRustVector(t *testing.T) {
	tests := []struct {
		name         string
		architecture Architecture
	}{
		{
			name: "Keccak-256",
			architecture: Architecture{
				Keccak256:        true,
				Pow2RangeColumns: 4,
			},
		},
		{
			name: "SHA3-256",
			architecture: Architecture{
				SHA3_256:         true,
				Pow2RangeColumns: 4,
			},
		},
		{
			name: "Keccak-256 and SHA3-256",
			architecture: Architecture{
				Keccak256:        true,
				SHA3_256:         true,
				Pow2RangeColumns: 4,
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			metadata, err := BuildCircuitMetadata(test.architecture)
			if err != nil {
				t.Fatalf("build packed Keccak circuit metadata: %v", err)
			}
			pinned, err := formatPinnedConstraintSystem(metadata)
			if err != nil {
				t.Fatalf("format packed Keccak circuit metadata: %v", err)
			}
			if len(pinned) != 18515 {
				t.Fatalf(
					"pinned metadata length = %d, want 18515",
					len(pinned),
				)
			}
			digest := blake2b.Sum512([]byte(pinned))
			const wantDigest = "95c237580bfab24fd51425dc64ca6820" +
				"7e970d37900dbc5a0b8319e630088516" +
				"f3551a296b903701221acd40008e6219" +
				"6eefb044f8bbf5edb5167cff832ce97c"
			if got := hex.EncodeToString(digest[:]); got != wantDigest {
				t.Fatalf(
					"pinned metadata digest = %s, want %s",
					got,
					wantDigest,
				)
			}
			if len(metadata.AdvicePhases) != packedKeccakAdviceColumnCount {
				t.Fatalf(
					"advice columns = %d, want %d",
					len(metadata.AdvicePhases),
					packedKeccakAdviceColumnCount,
				)
			}
			if metadata.FixedColumns != 28 {
				t.Fatalf(
					"fixed columns = %d, want 28",
					metadata.FixedColumns,
				)
			}
			if len(metadata.PermutationColumns) != 12 {
				t.Fatalf(
					"permutation columns = %d, want 12",
					len(metadata.PermutationColumns),
				)
			}
			if len(metadata.GateExpressions) != 12 {
				t.Fatalf(
					"gate expressions = %d, want 12",
					len(metadata.GateExpressions),
				)
			}
			if len(metadata.LookupArguments) != 14 {
				t.Fatalf(
					"lookup arguments = %d, want 14",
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
		})
	}
}

func TestBuildCircuitMetadataPackedKeccakPoseidonRustVector(t *testing.T) {
	metadata, err := BuildCircuitMetadata(Architecture{
		Poseidon:         true,
		SHA3_256:         true,
		Pow2RangeColumns: 4,
	})
	if err != nil {
		t.Fatalf("build packed Keccak and Poseidon metadata: %v", err)
	}
	pinned, err := formatPinnedConstraintSystem(metadata)
	if err != nil {
		t.Fatalf("format packed Keccak and Poseidon metadata: %v", err)
	}
	if len(pinned) != 42610 {
		t.Fatalf("pinned metadata length = %d, want 42610", len(pinned))
	}
	digest := blake2b.Sum512([]byte(pinned))
	const wantDigest = "22e5fc13837566bfbb52c8ea83b3b279" +
		"911aacc13d2d792939dc093bcefcd558" +
		"9d9ef06c479743d75fd5d16efe7f096" +
		"1ef20157d621950afd3ff6294b6add310"
	if got := hex.EncodeToString(digest[:]); got != wantDigest {
		t.Fatalf("pinned metadata digest = %s, want %s", got, wantDigest)
	}
	if len(metadata.AdvicePhases) != packedKeccakAdviceColumnCount {
		t.Fatalf(
			"advice columns = %d, want %d",
			len(metadata.AdvicePhases),
			packedKeccakAdviceColumnCount,
		)
	}
	if metadata.FixedColumns != 30 {
		t.Fatalf("fixed columns = %d, want 30", metadata.FixedColumns)
	}
	if len(metadata.PermutationColumns) != 12 {
		t.Fatalf(
			"permutation columns = %d, want 12",
			len(metadata.PermutationColumns),
		)
	}
	if len(metadata.GateExpressions) != 18 {
		t.Fatalf(
			"gate expressions = %d, want 18",
			len(metadata.GateExpressions),
		)
	}
	if len(metadata.LookupArguments) != 14 {
		t.Fatalf(
			"lookup arguments = %d, want 14",
			len(metadata.LookupArguments),
		)
	}
	if len(metadata.TrashArguments) != 1 {
		t.Fatalf(
			"trash arguments = %d, want 1",
			len(metadata.TrashArguments),
		)
	}
	blinding, err := circuitBlindingFactors(metadata)
	if err != nil {
		t.Fatalf("compute blinding factors: %v", err)
	}
	if blinding != 6 {
		t.Fatalf("blinding factors = %d, want 6", blinding)
	}
}
