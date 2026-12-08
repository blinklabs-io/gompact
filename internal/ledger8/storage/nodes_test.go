// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"bytes"
	"errors"
	"testing"

	ledgerencoding "github.com/blinklabs-io/gompact/internal/ledger8/serialize"
)

func TestGraphCodecGolden(t *testing.T) {
	graph, err := NewGraph([]Node{
		{Data: []byte{1, 2}},
		{Children: []uint64{0}, Data: []byte{0xff}},
	})
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	want := []byte{
		0x08,
		0x00,
		0x08, 0x01, 0x02,
		0x04,
		0x00,
		0x04, 0xff,
	}
	encoded, err := graph.Encode()
	if err != nil {
		t.Fatalf("Encode: %v", err)
	}
	if !bytes.Equal(encoded, want) {
		t.Fatalf("encoded = %x, want %x", encoded, want)
	}
	decoded, err := DecodeGraph(want)
	if err != nil {
		t.Fatalf("DecodeGraph: %v", err)
	}
	reencoded, err := decoded.Encode()
	if err != nil {
		t.Fatalf("re-encode: %v", err)
	}
	if !bytes.Equal(reencoded, want) {
		t.Fatalf("re-encoded = %x, want %x", reencoded, want)
	}
}

func TestGraphRejectsInvalidChildren(t *testing.T) {
	_, err := NewGraph([]Node{{Children: []uint64{0}}})
	if !errors.Is(err, ErrInvalidGraph) {
		t.Fatalf("NewGraph error = %v", err)
	}

	encoded := []byte{
		0x04,
		0x04,
		0x00,
		0x00,
	}
	_, err = DecodeGraph(encoded)
	if !errors.Is(err, ErrInvalidGraph) {
		t.Fatalf("DecodeGraph error = %v", err)
	}
}

func TestGraphRejectsNonCanonicalScale(t *testing.T) {
	// The two-byte form encodes one node, which must use the one-byte form.
	_, err := DecodeGraph([]byte{0x05, 0x00, 0x00, 0x00})
	if !errors.Is(err, ledgerencoding.ErrInvalidEncoding) {
		t.Fatalf("DecodeGraph error = %v", err)
	}
}

func TestGraphSnapshotsInputsAndOutputs(t *testing.T) {
	children := []uint64{0}
	data := []byte{3}
	graph, err := NewGraph(
		[]Node{{Data: []byte{1}}, {Children: children, Data: data}},
	)
	if err != nil {
		t.Fatalf("NewGraph: %v", err)
	}
	children[0] = 1
	data[0] = 9

	root, ok := graph.Root()
	if !ok {
		t.Fatal("Root returned false")
	}
	root.Children[0] = 1
	root.Data[0] = 9

	again, _ := graph.Root()
	if again.Children[0] != 0 || again.Data[0] != 3 {
		t.Fatalf("root mutated through alias: %+v", again)
	}
}

func TestBuilder(t *testing.T) {
	var builder Builder
	child, err := builder.Add([]byte{1})
	if err != nil {
		t.Fatalf("add child: %v", err)
	}
	if _, err := builder.Add([]byte{2}, child); err != nil {
		t.Fatalf("add root: %v", err)
	}
	graph, err := builder.Graph()
	if err != nil {
		t.Fatalf("Graph: %v", err)
	}
	if graph.Len() != 2 {
		t.Fatalf("node count = %d, want 2", graph.Len())
	}
}

func FuzzGraphCodec(f *testing.F) {
	f.Add([]byte{
		0x04,
		0x00,
		0x00,
	})
	f.Fuzz(func(t *testing.T, data []byte) {
		graph, err := DecodeGraph(data)
		if err != nil {
			return
		}
		encoded, err := graph.Encode()
		if err != nil {
			t.Fatalf("Encode: %v", err)
		}
		if !bytes.Equal(encoded, data) {
			t.Fatalf("non-canonical round trip: got %x, want %x", encoded, data)
		}
	})
}
