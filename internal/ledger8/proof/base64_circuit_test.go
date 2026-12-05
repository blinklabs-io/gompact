// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"encoding/hex"
	"testing"

	"golang.org/x/crypto/blake2b"
)

func TestBuildCircuitMetadataBase64RustVector(t *testing.T) {
	metadata, err := BuildCircuitMetadata(Architecture{
		Base64:           true,
		Pow2RangeColumns: 4,
	})
	if err != nil {
		t.Fatalf("build Base64 circuit metadata: %v", err)
	}
	pinned, err := formatPinnedConstraintSystem(metadata)
	if err != nil {
		t.Fatalf("format Base64 circuit metadata: %v", err)
	}
	if len(pinned) != 7572 {
		t.Fatalf("pinned metadata length = %d, want 7572", len(pinned))
	}
	digest := blake2b.Sum512([]byte(pinned))
	const wantDigest = "9472aefeb9a71a4575b1001519d7c293" +
		"dd51c9bd490a65dfc95ff531814b3d23" +
		"c915c36c308453a7531244163fb1d0d7" +
		"3a2ced8e010f1433a18c9df46e6f1fb5"
	if got := hex.EncodeToString(digest[:]); got != wantDigest {
		t.Fatalf("pinned metadata digest = %s, want %s", got, wantDigest)
	}
	if len(metadata.AdvicePhases) != 5 {
		t.Fatalf("advice columns = %d, want 5", len(metadata.AdvicePhases))
	}
	if metadata.FixedColumns != 20 {
		t.Fatalf("fixed columns = %d, want 20", metadata.FixedColumns)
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

func TestBuildCircuitMetadataBase64Blake2bRustVector(t *testing.T) {
	metadata, err := BuildCircuitMetadata(Architecture{
		Base64:           true,
		Blake2b:          true,
		Pow2RangeColumns: 4,
	})
	if err != nil {
		t.Fatalf("build Base64 and Blake2b circuit metadata: %v", err)
	}
	pinned, err := formatPinnedConstraintSystem(metadata)
	if err != nil {
		t.Fatalf("format Base64 and Blake2b circuit metadata: %v", err)
	}
	if len(pinned) != 20474 {
		t.Fatalf("pinned metadata length = %d, want 20474", len(pinned))
	}
	digest := blake2b.Sum512([]byte(pinned))
	const wantDigest = "6c46b6ccefbc63c12f8c33f85f2b63a6" +
		"226801ea9686d697fc1d6e0ee25c7740" +
		"e8c487e2d894ac5370c8a20ec638722b" +
		"2838d3aecf7170daaf26bf1ad7dc7ab7"
	if got := hex.EncodeToString(digest[:]); got != wantDigest {
		t.Fatalf("pinned metadata digest = %s, want %s", got, wantDigest)
	}
	if len(metadata.AdvicePhases) != blake2bAdviceColumnCount {
		t.Fatalf(
			"advice columns = %d, want %d",
			len(metadata.AdvicePhases),
			blake2bAdviceColumnCount,
		)
	}
	if metadata.FixedColumns != 31 {
		t.Fatalf("fixed columns = %d, want 31", metadata.FixedColumns)
	}
	if len(metadata.PermutationColumns) != 13 {
		t.Fatalf(
			"permutation columns = %d, want 13",
			len(metadata.PermutationColumns),
		)
	}
	if len(metadata.GateExpressions) != 10 {
		t.Fatalf(
			"gate expressions = %d, want 10",
			len(metadata.GateExpressions),
		)
	}
	if len(metadata.LookupArguments) != 21 {
		t.Fatalf(
			"lookup arguments = %d, want 21",
			len(metadata.LookupArguments),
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
