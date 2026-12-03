// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package impact

import (
	"bytes"
	"testing"

	"github.com/blinklabs-io/gompact/internal/ledger8/storage"
	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

func TestEncodeScaleField(t *testing.T) {
	tests := []struct {
		value uint64
		want  []byte
	}{
		{value: 0, want: []byte{0}},
		{value: 1, want: []byte{4}},
		{value: 63, want: []byte{0xfc}},
		{value: 64, want: []byte{1, 1}},
	}
	for _, test := range tests {
		if got := encodeScaleField(blsfr.NewElement(test.value)); !bytes.Equal(got, test.want) {
			t.Fatalf("encodeScaleField(%d) = %x, want %x", test.value, got, test.want)
		}
	}
}

func TestEncodePopulatedBoundedMerkleTree(t *testing.T) {
	tree, err := BoundedMerkleTree(2)
	if err != nil {
		t.Fatalf("BoundedMerkleTree: %v", err)
	}
	var hash [32]byte
	hash[0] = 5
	tree, err = tree.treeUpdate(1, hash)
	if err != nil {
		t.Fatalf("treeUpdate: %v", err)
	}
	data, children, err := encodeState(tree)
	if err != nil {
		t.Fatalf("encodeState: %v", err)
	}
	graph, err := storage.BuildGraph(storage.NewObject(data, children...))
	if err != nil {
		t.Fatalf("BuildGraph: %v", err)
	}
	if graph.Len() != 5 {
		t.Fatalf("graph length = %d, want 5", graph.Len())
	}
	root, ok := graph.Root()
	if !ok || len(root.Data) < 2 || root.Data[0] != byte(StateBoundedMerkleTree) || root.Data[1] != bmtNode {
		t.Fatalf("root = %+v, %v", root, ok)
	}
	if len(root.Children) != 2 {
		t.Fatalf("root children = %v", root.Children)
	}
}
