// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package impact

import (
	"errors"
	"fmt"

	ledgercrypto "github.com/blinklabs-io/gompact/internal/ledger8/crypto"
	"github.com/blinklabs-io/gompact/internal/ledger8/storage"
	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

const (
	bmtLeaf uint8 = iota
	bmtCollapsed
	bmtStub
	bmtNode
)

type encodedBMTNode struct {
	data     []byte
	children []*storage.Object
	root     blsfr.Element
}

func encodeBMT(value StateValue) (encodedBMTNode, error) {
	if value.kind != StateBoundedMerkleTree {
		return encodedBMTNode{}, errors.New("expected bounded Merkle tree")
	}
	return encodeBMTRange(value.treeHeight, 0, value.treeLeaves)
}

func encodeBMTRange(
	height uint8,
	start uint64,
	leaves map[uint64][32]byte,
) (encodedBMTNode, error) {
	hasLeaf := false
	end := start + (uint64(1) << height)
	for index := range leaves {
		if index >= start && index < end {
			hasLeaf = true
			break
		}
	}
	if !hasLeaf {
		return encodedBMTNode{data: []byte{bmtStub, height}}, nil
	}
	if height == 0 {
		hash, ok := leaves[start]
		if !ok {
			return encodedBMTNode{data: []byte{bmtStub, 0}}, nil
		}
		data := make([]byte, 1+len(hash))
		data[0] = bmtLeaf
		copy(data[1:], hash[:])
		return encodedBMTNode{
			data: data,
			root: ledgercrypto.DegradePersistentHash(hash),
		}, nil
	}
	half := uint64(1) << (height - 1)
	left, err := encodeBMTRange(height-1, start, leaves)
	if err != nil {
		return encodedBMTNode{}, err
	}
	right, err := encodeBMTRange(height-1, start+half, leaves)
	if err != nil {
		return encodedBMTNode{}, err
	}
	root := ledgercrypto.PoseidonHash2(left.root, right.root)
	data := make([]byte, 0, 36)
	data = append(data, bmtNode, 1)
	data = append(data, encodeScaleField(root)...)
	data = append(data, height)
	return encodedBMTNode{
		data: data,
		children: []*storage.Object{
			storage.NewObject(left.data, left.children...),
			storage.NewObject(right.data, right.children...),
		},
		root: root,
	}, nil
}

func encodeScaleField(value blsfr.Element) []byte {
	data := ledgercrypto.FieldLittleEndian(value)
	occupied := len(data)
	canSqueeze := occupied == 0 || data[occupied-1] < 64
	switch {
	case occupied == 0 || occupied == 1 && canSqueeze:
		if occupied == 0 {
			return []byte{0}
		}
		return []byte{data[0] << 2}
	case occupied == 1 || occupied == 2 && canSqueeze:
		data = append(data, 0)
		return []byte{
			(data[0]&0x3f)<<2 | 1,
			data[0]>>6 | (data[1]&0x3f)<<2,
		}
	case occupied <= 3 || occupied == 4 && canSqueeze:
		data = append(data, make([]byte, 4-len(data))...)
		return []byte{
			(data[0]&0x3f)<<2 | 2,
			data[0]>>6 | (data[1]&0x3f)<<2,
			data[1]>>6 | (data[2]&0x3f)<<2,
			data[2]>>6 | (data[3]&0x3f)<<2,
		}
	default:
		result := make([]byte, 1, occupied+1)
		result[0] = byte(occupied-4)<<2 | 3 // #nosec G115 -- a field is at most 32 bytes
		return append(result, data...)
	}
}

func validatePushState(value StateValue) error {
	switch value.kind {
	case StateMap:
		for _, entry := range value.mapEntries {
			if err := validatePushState(entry.Value); err != nil {
				return err
			}
		}
	case StateArray:
		for _, entry := range value.array {
			if err := validatePushState(entry); err != nil {
				return err
			}
		}
	case StateBoundedMerkleTree:
		if len(value.treeLeaves) != 0 {
			return fmt.Errorf(
				"%w: pushed Merkle tree is not blank",
				ErrInvalidOperationEncoding,
			)
		}
	}
	return nil
}
