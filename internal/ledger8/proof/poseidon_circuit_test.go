// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"encoding/hex"
	"testing"

	"golang.org/x/crypto/blake2b"
)

func TestBuildCircuitMetadataPoseidonRustVector(t *testing.T) {
	tests := []struct {
		name         string
		architecture Architecture
		length       int
		digest       string
		advice       int
		fixed        int
		permutation  int
		gates        int
	}{
		{
			name: "Poseidon",
			architecture: Architecture{
				Poseidon:         true,
				Pow2RangeColumns: 4,
			},
			length: 30765,
			digest: "a158904ea1ec94deb2e28d2b12059e0a" +
				"c997a39d1577950724227245f764737f" +
				"8beea23d81ac113262cb8e7936200d67" +
				"087663d196fdd7e002bab90bd23319d6",
			advice:      8,
			fixed:       19,
			permutation: 8,
			gates:       11,
		},
		{
			name: "Jubjub and Poseidon",
			architecture: Architecture{
				Jubjub:           true,
				Poseidon:         true,
				Pow2RangeColumns: 4,
			},
			length: 36370,
			digest: "c05eda6ffbae72a12c148d8a36663b0b" +
				"d44b1361d199a63c0049353afcc4f816" +
				"6d504f7656551f3d4b69650be97bceb9" +
				"08e419fa7c18177bde354b4b061ba668",
			advice:      9,
			fixed:       22,
			permutation: 10,
			gates:       18,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			metadata, err := BuildCircuitMetadata(test.architecture)
			if err != nil {
				t.Fatalf("build Poseidon circuit metadata: %v", err)
			}
			pinned, err := formatPinnedConstraintSystem(metadata)
			if err != nil {
				t.Fatalf("format Poseidon circuit metadata: %v", err)
			}
			if len(pinned) != test.length {
				t.Fatalf(
					"pinned metadata length = %d, want %d",
					len(pinned),
					test.length,
				)
			}
			digest := blake2b.Sum512([]byte(pinned))
			if got := hex.EncodeToString(digest[:]); got != test.digest {
				t.Fatalf(
					"pinned metadata digest = %s, want %s",
					got,
					test.digest,
				)
			}
			if len(metadata.AdvicePhases) != test.advice {
				t.Fatalf(
					"advice columns = %d, want %d",
					len(metadata.AdvicePhases),
					test.advice,
				)
			}
			if metadata.FixedColumns != test.fixed {
				t.Fatalf(
					"fixed columns = %d, want %d",
					metadata.FixedColumns,
					test.fixed,
				)
			}
			if len(metadata.PermutationColumns) != test.permutation {
				t.Fatalf(
					"permutation columns = %d, want %d",
					len(metadata.PermutationColumns),
					test.permutation,
				)
			}
			if len(metadata.GateExpressions) != test.gates {
				t.Fatalf(
					"gate expressions = %d, want %d",
					len(metadata.GateExpressions),
					test.gates,
				)
			}
			if len(metadata.TrashArguments) != 1 {
				t.Fatalf(
					"trash arguments = %d, want 1",
					len(metadata.TrashArguments),
				)
			}
			blindingFactors, err := circuitBlindingFactors(metadata)
			if err != nil {
				t.Fatalf("compute blinding factors: %v", err)
			}
			if blindingFactors != 6 {
				t.Fatalf("blinding factors = %d, want 6", blindingFactors)
			}
		})
	}
}
