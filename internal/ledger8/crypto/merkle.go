// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"errors"
	"fmt"

	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

const (
	// MerkleLeafDomain separates tree leaves from other persistent hashes.
	MerkleLeafDomain = "mdn:lh"
	// MaxMerkleHeight is the largest tree addressable by a uint64 index.
	MaxMerkleHeight = 64
)

var ErrInvalidMerkleTree = errors.New("invalid ledger-8 transient Merkle tree")

// MerkleTreeDigest is a transient field root or sibling digest.
type MerkleTreeDigest struct {
	field blsfr.Element
}

// MerkleTreeDigestFromField constructs a digest from a field element.
func MerkleTreeDigestFromField(field blsfr.Element) MerkleTreeDigest {
	return MerkleTreeDigest{field: field}
}

// Field returns the digest's field element.
func (digest MerkleTreeDigest) Field() blsfr.Element {
	return digest.field
}

// Equal reports whether digest and other contain the same field element.
func (digest MerkleTreeDigest) Equal(other MerkleTreeDigest) bool {
	return digest.field.Equal(&other.field)
}

// MerkleLeafHash computes Midnight's persistent hash for a tree leaf.
func MerkleLeafHash(value BinaryValue) ([PersistentHashSize]byte, error) {
	if value == nil {
		return [PersistentHashSize]byte{}, fmt.Errorf(
			"%w: nil leaf value",
			ErrInvalidMerkleTree,
		)
	}
	preimage := make([]byte, 0, len(MerkleLeafDomain))
	preimage = append(preimage, MerkleLeafDomain...)
	preimage = value.AppendBinary(preimage)
	return PersistentHash(preimage), nil
}

// MerklePathEntry describes one sibling on the path from a leaf to the root.
type MerklePathEntry struct {
	Sibling  MerkleTreeDigest
	GoesLeft bool
}

// MerklePath proves membership of one persistently hashed leaf.
type MerklePath struct {
	leafHash [PersistentHashSize]byte
	entries  []MerklePathEntry
}

// LeafHash returns the path's persistent leaf hash.
func (path MerklePath) LeafHash() [PersistentHashSize]byte {
	return path.leafHash
}

// Entries returns a copy of the leaf-to-root path entries.
func (path MerklePath) Entries() []MerklePathEntry {
	return append([]MerklePathEntry(nil), path.entries...)
}

// Root computes the root authenticated by path.
func (path MerklePath) Root() MerkleTreeDigest {
	current := DegradePersistentHash(path.leafHash)
	for _, entry := range path.entries {
		if entry.GoesLeft {
			current = PoseidonHash2(current, entry.Sibling.field)
		} else {
			current = PoseidonHash2(entry.Sibling.field, current)
		}
	}
	return MerkleTreeDigest{field: current}
}

type merkleNode struct {
	left     *merkleNode
	right    *merkleNode
	leafHash [PersistentHashSize]byte
	digest   blsfr.Element
}

// MerkleTree is an immutable fixed-depth sparse transient Merkle tree.
type MerkleTree struct {
	height uint8
	root   *merkleNode
}

// NewMerkleTree returns a blank tree of height.
func NewMerkleTree(height uint8) (MerkleTree, error) {
	if height > MaxMerkleHeight {
		return MerkleTree{}, fmt.Errorf(
			"%w: height %d exceeds %d",
			ErrInvalidMerkleTree,
			height,
			MaxMerkleHeight,
		)
	}
	return MerkleTree{height: height}, nil
}

// Height returns the tree height.
func (tree MerkleTree) Height() uint8 {
	return tree.height
}

// Root returns the tree's cached transient root. Every blank subtree has root
// zero, regardless of its height.
func (tree MerkleTree) Root() MerkleTreeDigest {
	return MerkleTreeDigest{field: merkleNodeDigest(tree.root)}
}

// Update hashes value and returns a tree with the leaf at index replaced.
func (tree MerkleTree) Update(
	index uint64,
	value BinaryValue,
) (MerkleTree, error) {
	hash, err := MerkleLeafHash(value)
	if err != nil {
		return MerkleTree{}, err
	}
	return tree.UpdateHash(index, hash)
}

// UpdateHash returns a tree with the persistent leaf hash at index replaced.
func (tree MerkleTree) UpdateHash(
	index uint64,
	hash [PersistentHashSize]byte,
) (MerkleTree, error) {
	if err := tree.validateIndex(index); err != nil {
		return MerkleTree{}, err
	}
	return MerkleTree{
		height: tree.height,
		root:   updateMerkleNode(tree.root, tree.height, index, hash),
	}, nil
}

// Path returns the membership path for the leaf stored at index.
func (tree MerkleTree) Path(index uint64) (MerklePath, error) {
	if err := tree.validateIndex(index); err != nil {
		return MerklePath{}, err
	}
	current := tree.root
	entries := make([]MerklePathEntry, 0, tree.height)
	for level := tree.height; level > 0; level-- {
		if current == nil {
			return MerklePath{}, fmt.Errorf(
				"%w: no leaf at index %d",
				ErrInvalidMerkleTree,
				index,
			)
		}
		goesLeft := index&(uint64(1)<<(level-1)) == 0
		if goesLeft {
			entries = append(entries, MerklePathEntry{
				Sibling:  MerkleTreeDigest{field: merkleNodeDigest(current.right)},
				GoesLeft: true,
			})
			current = current.left
		} else {
			entries = append(entries, MerklePathEntry{
				Sibling: MerkleTreeDigest{field: merkleNodeDigest(current.left)},
			})
			current = current.right
		}
	}
	if current == nil {
		return MerklePath{}, fmt.Errorf(
			"%w: no leaf at index %d",
			ErrInvalidMerkleTree,
			index,
		)
	}
	for left, right := 0, len(entries)-1; left < right; left, right = left+1, right-1 {
		entries[left], entries[right] = entries[right], entries[left]
	}
	return MerklePath{
		leafHash: current.leafHash,
		entries:  entries,
	}, nil
}

func (tree MerkleTree) validateIndex(index uint64) error {
	if tree.height > MaxMerkleHeight {
		return fmt.Errorf(
			"%w: uninitialized tree height %d",
			ErrInvalidMerkleTree,
			tree.height,
		)
	}
	if tree.height < MaxMerkleHeight && index >= uint64(1)<<tree.height {
		return fmt.Errorf(
			"%w: index %d is outside height %d",
			ErrInvalidMerkleTree,
			index,
			tree.height,
		)
	}
	return nil
}

func updateMerkleNode(
	current *merkleNode,
	height uint8,
	index uint64,
	hash [PersistentHashSize]byte,
) *merkleNode {
	if height == 0 {
		return &merkleNode{
			leafHash: hash,
			digest:   DegradePersistentHash(hash),
		}
	}
	var left, right *merkleNode
	if current != nil {
		left = current.left
		right = current.right
	}
	if index&(uint64(1)<<(height-1)) == 0 {
		left = updateMerkleNode(left, height-1, index, hash)
	} else {
		right = updateMerkleNode(right, height-1, index, hash)
	}
	return &merkleNode{
		left:   left,
		right:  right,
		digest: PoseidonHash2(merkleNodeDigest(left), merkleNodeDigest(right)),
	}
}

func merkleNodeDigest(node *merkleNode) blsfr.Element {
	if node == nil {
		return blsfr.Element{}
	}
	return node.digest
}
