// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"encoding/hex"
	"testing"

	"golang.org/x/crypto/blake2b"
)

func TestBuildCircuitMetadataBlake2bRustVector(t *testing.T) {
	metadata, err := BuildCircuitMetadata(Architecture{
		Blake2b:          true,
		Pow2RangeColumns: 4,
	})
	if err != nil {
		t.Fatalf("build Blake2b circuit metadata: %v", err)
	}
	pinned, err := formatPinnedConstraintSystem(metadata)
	if err != nil {
		t.Fatalf("format Blake2b circuit metadata: %v", err)
	}
	if len(pinned) != 19401 {
		t.Fatalf("pinned metadata length = %d, want 19401", len(pinned))
	}
	digest := blake2b.Sum512([]byte(pinned))
	const wantDigest = "d77a1b72c9e0d168b988de2a061df7e7" +
		"6a7df6ac191e0d5dcb2c96a936ea5a70" +
		"de877abf413fe476b8ee8796eed77f6b" +
		"618f7c91f788c7849b16caa1a62b4219"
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
	if metadata.FixedColumns != 28 {
		t.Fatalf("fixed columns = %d, want 28", metadata.FixedColumns)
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
	if len(metadata.LookupArguments) != 20 {
		t.Fatalf(
			"lookup arguments = %d, want 20",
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

func TestBuildCircuitMetadataBlake2bKeccakRustVector(t *testing.T) {
	metadata, err := BuildCircuitMetadata(Architecture{
		Keccak256:        true,
		Blake2b:          true,
		Pow2RangeColumns: 4,
	})
	if err != nil {
		t.Fatalf("build Blake2b and Keccak circuit metadata: %v", err)
	}
	pinned, err := formatPinnedConstraintSystem(metadata)
	if err != nil {
		t.Fatalf("format Blake2b and Keccak circuit metadata: %v", err)
	}
	if len(pinned) != 30468 {
		t.Fatalf("pinned metadata length = %d, want 30468", len(pinned))
	}
	digest := blake2b.Sum512([]byte(pinned))
	const wantDigest = "c5c0c87d19ea7106126c9a3b1a8ffbeb" +
		"592a32db1e91e628191bd01309abdc3a" +
		"a69829d781e14d5afdc71f24bf70938f" +
		"12fbd112e360e3619b11aebfccf7720b"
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
	if metadata.FixedColumns != 38 {
		t.Fatalf("fixed columns = %d, want 38", metadata.FixedColumns)
	}
	if len(metadata.PermutationColumns) != 13 {
		t.Fatalf(
			"permutation columns = %d, want 13",
			len(metadata.PermutationColumns),
		)
	}
	if len(metadata.GateExpressions) != 17 {
		t.Fatalf(
			"gate expressions = %d, want 17",
			len(metadata.GateExpressions),
		)
	}
	if len(metadata.LookupArguments) != 30 {
		t.Fatalf(
			"lookup arguments = %d, want 30",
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
