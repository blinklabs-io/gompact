// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"errors"
	"math"
	"testing"
)

func TestMerkleTreeRustVector(t *testing.T) {
	values := []struct {
		value byte
		leaf  string
		root  string
		index uint64
	}{
		{
			value: 10,
			leaf:  "9e7d14f8c77803a7c20955c94f7d821a848cfabb850e9a523d8c0a62c1fc8745",
			root:  "27924b65033b9e9f568f34f356ce83b8e4518360356f83be0b57acb6abe10221",
		},
		{
			value: 20,
			leaf:  "e7ff93a2c8794f44cfb06db7d152b2cd005393d96a7c26e67552d932c4773ae8",
			root:  "55884af4dd48de4468ab1c97f19d904be1e4333211c142eb59b0fbe84cfd4f68",
			index: 5,
		},
		{
			value: 30,
			leaf:  "cd752dcd1adee36dbbf24ec494181e844df2004a23d5c8ecdd6c38c7abbe973c",
			root:  "a078895c09fc93d59bb2b89b337c1472a891825454b98cd2ab37a9de1b5be063",
			index: 10,
		},
	}
	tree, err := NewMerkleTree(4)
	if err != nil {
		t.Fatalf("NewMerkleTree(): %v", err)
	}
	if got := fieldHexLittleEndian(tree.Root().Field()); got != zeroFieldHex {
		t.Fatalf("blank root = %s", got)
	}
	blankRoot := tree.Root()
	for _, vector := range values {
		encoded := make([]byte, 32)
		encoded[0] = vector.value
		leaf, hashErr := MerkleLeafHash(BinaryBytes(encoded))
		if hashErr != nil {
			t.Fatalf("MerkleLeafHash(%d): %v", vector.value, hashErr)
		}
		if got := bytesHex(leaf[:]); got != vector.leaf {
			t.Fatalf("leaf %d = %s, want %s", vector.value, got, vector.leaf)
		}
		previousRoot := tree.Root()
		tree, err = tree.Update(vector.index, BinaryBytes(encoded))
		if err != nil {
			t.Fatalf("Update(%d): %v", vector.index, err)
		}
		if got := fieldHexLittleEndian(tree.Root().Field()); got != vector.root {
			t.Fatalf("root after %d = %s, want %s", vector.index, got, vector.root)
		}
		if vector.index != 0 && previousRoot.Equal(tree.Root()) {
			t.Fatalf("update at %d did not change root", vector.index)
		}
	}
	if !blankRoot.Equal(MerkleTreeDigest{}) {
		t.Fatalf("updating an immutable tree changed its earlier root")
	}

	path, err := tree.Path(5)
	if err != nil {
		t.Fatalf("Path(5): %v", err)
	}
	if !path.Root().Equal(tree.Root()) {
		t.Fatalf("path root does not match tree root")
	}
	wantEntries := []struct {
		sibling  string
		goesLeft bool
	}{
		{sibling: zeroFieldHex},
		{sibling: zeroFieldHex, goesLeft: true},
		{sibling: "a2b5793d55d68bc42a73068b2804b8d9b006e10aecfb6952891751360378b622"},
		{sibling: "e92d5db26d7def05057b14fcabcbe206fd73734d60a39db3739e10ad72d38f35", goesLeft: true},
	}
	entries := path.Entries()
	if len(entries) != len(wantEntries) {
		t.Fatalf("path has %d entries, want %d", len(entries), len(wantEntries))
	}
	for index, entry := range entries {
		if got := fieldHexLittleEndian(entry.Sibling.Field()); got != wantEntries[index].sibling ||
			entry.GoesLeft != wantEntries[index].goesLeft {
			t.Fatalf(
				"path entry %d = (%s, %t), want (%s, %t)",
				index,
				got,
				entry.GoesLeft,
				wantEntries[index].sibling,
				wantEntries[index].goesLeft,
			)
		}
	}
	entries[0].GoesLeft = true
	if path.Entries()[0].GoesLeft {
		t.Fatalf("Entries() exposed mutable path storage")
	}
}

func TestMerkleTreeHeightBoundaries(t *testing.T) {
	leaf := [PersistentHashSize]byte{1}
	zeroHeight, err := NewMerkleTree(0)
	if err != nil {
		t.Fatalf("NewMerkleTree(0): %v", err)
	}
	zeroHeight, err = zeroHeight.UpdateHash(0, leaf)
	if err != nil {
		t.Fatalf("zero-height UpdateHash(0): %v", err)
	}
	path, err := zeroHeight.Path(0)
	if err != nil {
		t.Fatalf("zero-height Path(0): %v", err)
	}
	if len(path.Entries()) != 0 || !path.Root().Equal(zeroHeight.Root()) {
		t.Fatalf("invalid zero-height membership path")
	}
	if _, err := zeroHeight.UpdateHash(1, leaf); !errors.Is(
		err,
		ErrInvalidMerkleTree,
	) {
		t.Fatalf("zero-height UpdateHash(1) error = %v", err)
	}

	maxHeight, err := NewMerkleTree(MaxMerkleHeight)
	if err != nil {
		t.Fatalf("NewMerkleTree(MaxMerkleHeight): %v", err)
	}
	maxHeight, err = maxHeight.UpdateHash(math.MaxUint64, leaf)
	if err != nil {
		t.Fatalf("max-height UpdateHash(): %v", err)
	}
	path, err = maxHeight.Path(math.MaxUint64)
	if err != nil {
		t.Fatalf("max-height Path(): %v", err)
	}
	if len(path.Entries()) != MaxMerkleHeight ||
		!path.Root().Equal(maxHeight.Root()) {
		t.Fatalf("invalid max-height membership path")
	}
}

func TestMerkleTreeRejectsInvalidOperations(t *testing.T) {
	if _, err := NewMerkleTree(MaxMerkleHeight + 1); !errors.Is(
		err,
		ErrInvalidMerkleTree,
	) {
		t.Fatalf("NewMerkleTree() error = %v", err)
	}
	tree, err := NewMerkleTree(4)
	if err != nil {
		t.Fatalf("NewMerkleTree(): %v", err)
	}
	if _, err := tree.Update(0, nil); !errors.Is(err, ErrInvalidMerkleTree) {
		t.Fatalf("nil Update() error = %v", err)
	}
	if _, err := tree.UpdateHash(16, [PersistentHashSize]byte{}); !errors.Is(
		err,
		ErrInvalidMerkleTree,
	) {
		t.Fatalf("out-of-bounds UpdateHash() error = %v", err)
	}
	if _, err := tree.Path(0); !errors.Is(err, ErrInvalidMerkleTree) {
		t.Fatalf("missing Path() error = %v", err)
	}
}

const zeroFieldHex = "0000000000000000000000000000000000000000000000000000000000000000"

func bytesHex(value []byte) string {
	const alphabet = "0123456789abcdef"
	encoded := make([]byte, len(value)*2)
	for index, current := range value {
		encoded[index*2] = alphabet[current>>4]
		encoded[index*2+1] = alphabet[current&0x0f]
	}
	return string(encoded)
}
