// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"encoding/hex"
	"testing"

	"golang.org/x/crypto/blake2b"
)

func TestBuildCircuitMetadataSHA512RustVector(t *testing.T) {
	tests := []struct {
		name         string
		architecture Architecture
		length       int
		digest       string
		fixed        int
		gates        int
		lookups      int
	}{
		{
			name: "SHA-512",
			architecture: Architecture{
				SHA512:           true,
				Pow2RangeColumns: 4,
			},
			length: 44787,
			digest: "a989d0cc61e2c0863e326717f9be5268" +
				"edd2057da4992b6b82b0f86431c8836d" +
				"1cda5b40f66a806a4851aed275ae4450" +
				"93e29b962a738ded2512f410cad1f634",
			fixed:   32,
			gates:   22,
			lookups: 6,
		},
		{
			name: "SHA-256 and SHA-512",
			architecture: Architecture{
				SHA256:           true,
				SHA512:           true,
				Pow2RangeColumns: 4,
			},
			length: 70982,
			digest: "786db55aa91db09ec8f187a60ba36204" +
				"fe716eb88423731d865d6a2f5d62a086" +
				"a5aa03c75ce458ac02e86c1daaca567" +
				"425d357785b7dde852da21435f22adfc9",
			fixed:   47,
			gates:   39,
			lookups: 8,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			metadata, err := BuildCircuitMetadata(test.architecture)
			if err != nil {
				t.Fatalf("build SHA-512 circuit metadata: %v", err)
			}
			pinned, err := formatPinnedConstraintSystem(metadata)
			if err != nil {
				t.Fatalf("format SHA-512 circuit metadata: %v", err)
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
			if len(metadata.AdvicePhases) != sha512AdviceColumnCount {
				t.Fatalf(
					"advice columns = %d, want %d",
					len(metadata.AdvicePhases),
					sha512AdviceColumnCount,
				)
			}
			if metadata.FixedColumns != test.fixed {
				t.Fatalf(
					"fixed columns = %d, want %d",
					metadata.FixedColumns,
					test.fixed,
				)
			}
			if len(metadata.PermutationColumns) != 9 {
				t.Fatalf(
					"permutation columns = %d, want 9",
					len(metadata.PermutationColumns),
				)
			}
			if len(metadata.GateExpressions) != test.gates {
				t.Fatalf(
					"gate expressions = %d, want %d",
					len(metadata.GateExpressions),
					test.gates,
				)
			}
			if len(metadata.LookupArguments) != test.lookups {
				t.Fatalf(
					"lookup arguments = %d, want %d",
					len(metadata.LookupArguments),
					test.lookups,
				)
			}
			blinding, err := circuitBlindingFactors(metadata)
			if err != nil {
				t.Fatalf("compute blinding factors: %v", err)
			}
			if blinding != 7 {
				t.Fatalf("blinding factors = %d, want 7", blinding)
			}
		})
	}
}
