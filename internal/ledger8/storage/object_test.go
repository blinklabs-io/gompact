// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package storage

import (
	"errors"
	"testing"
)

func TestBuildGraphOrdersChildrenBeforeRoot(t *testing.T) {
	child := NewObject([]byte{1})
	graph, err := BuildGraph(NewObject([]byte{2}, child))
	if err != nil {
		t.Fatalf("BuildGraph: %v", err)
	}
	if graph.Len() != 2 {
		t.Fatalf("node count = %d, want 2", graph.Len())
	}
	root, _ := graph.Root()
	if len(root.Children) != 1 || root.Children[0] != 0 {
		t.Fatalf("root children = %v, want [0]", root.Children)
	}
}

func TestBuildGraphDeduplicatesContent(t *testing.T) {
	left := NewObject([]byte{1})
	right := NewObject([]byte{1})
	graph, err := BuildGraph(NewObject([]byte{2}, left, right))
	if err != nil {
		t.Fatalf("BuildGraph: %v", err)
	}
	if graph.Len() != 2 {
		t.Fatalf("node count = %d, want 2", graph.Len())
	}
	root, _ := graph.Root()
	if len(root.Children) != 2 || root.Children[0] != 0 || root.Children[1] != 0 {
		t.Fatalf("root children = %v, want [0 0]", root.Children)
	}
}

func TestBuildGraphRejectsNilChild(t *testing.T) {
	_, err := BuildGraph(NewObject([]byte{1}, nil))
	if !errors.Is(err, ErrInvalidGraph) {
		t.Fatalf("BuildGraph error = %v", err)
	}
}
