// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

// Package storage implements Midnight's content-addressed ledger storage.
package storage

import (
	"errors"
	"fmt"
	"math"

	ledgerencoding "github.com/blinklabs-io/gompact/internal/ledger8/serialize"
)

var ErrInvalidGraph = errors.New("invalid storage graph")

// Node is one binary storage object. Children refer to preceding nodes by
// index, and Data is the object's type-specific binary representation.
type Node struct {
	Children []uint64
	Data     []byte
}

// Graph is a topologically sorted storage DAG whose final node is its root.
type Graph struct {
	nodes []Node
}

// Builder constructs a graph in topological order.
type Builder struct {
	nodes []Node
}

// Add appends a node whose children are already present and returns its index.
func (b *Builder) Add(data []byte, children ...uint64) (uint64, error) {
	index := uint64(len(b.nodes))
	for _, child := range children {
		if child >= index {
			return 0, fmt.Errorf(
				"%w: node %d references non-preceding child %d",
				ErrInvalidGraph,
				index,
				child,
			)
		}
	}
	b.nodes = append(b.nodes, cloneNode(Node{Children: children, Data: data}))
	return index, nil
}

// Graph returns a validated snapshot of the constructed graph.
func (b *Builder) Graph() (Graph, error) {
	return NewGraph(b.nodes)
}

// NewGraph validates and snapshots nodes.
func NewGraph(nodes []Node) (Graph, error) {
	result := Graph{nodes: cloneNodes(nodes)}
	if err := result.Validate(); err != nil {
		return Graph{}, err
	}
	return result, nil
}

// Validate checks the topological ordering and graph shape.
func (g Graph) Validate() error {
	if len(g.nodes) == 0 {
		return fmt.Errorf("%w: graph has no root", ErrInvalidGraph)
	}
	for index, node := range g.nodes {
		for _, child := range node.Children {
			if child >= uint64(index) {
				return fmt.Errorf(
					"%w: node %d references non-preceding child %d",
					ErrInvalidGraph,
					index,
					child,
				)
			}
		}
	}
	return nil
}

// Len returns the number of nodes in the graph.
func (g Graph) Len() int {
	return len(g.nodes)
}

// Node returns a snapshot of the node at index.
func (g Graph) Node(index uint64) (Node, bool) {
	if index >= uint64(len(g.nodes)) {
		return Node{}, false
	}
	return cloneNode(g.nodes[index]), true
}

// Root returns a snapshot of the graph's root node.
func (g Graph) Root() (Node, bool) {
	if len(g.nodes) == 0 {
		return Node{}, false
	}
	return cloneNode(g.nodes[len(g.nodes)-1]), true
}

// Encode returns the canonical ledger encoding of the graph.
func (g Graph) Encode() ([]byte, error) {
	if err := g.Validate(); err != nil {
		return nil, err
	}
	if uint64(len(g.nodes)) > math.MaxUint32 {
		return nil, fmt.Errorf("%w: too many nodes", ErrInvalidGraph)
	}
	var writer ledgerencoding.Writer
	writer.Uint32(uint32(len(g.nodes))) // #nosec G115 -- bounded above
	for _, node := range g.nodes {
		if uint64(len(node.Children)) > math.MaxUint32 {
			return nil, fmt.Errorf("%w: too many child indices", ErrInvalidGraph)
		}
		writer.Uint32(uint32(len(node.Children))) // #nosec G115 -- bounded above
		for _, child := range node.Children {
			writer.Uint64(child)
		}
		if err := writer.Bytes(node.Data); err != nil {
			return nil, err
		}
	}
	return writer.BytesValue(), nil
}

// DecodeGraph decodes one canonical topologically sorted storage DAG.
func DecodeGraph(data []byte) (Graph, error) {
	reader := ledgerencoding.NewReader(data)
	count, err := reader.Uint32()
	if err != nil {
		return Graph{}, err
	}
	// Every encoded node needs at least two uint32 lengths.
	if uint64(count) > uint64(reader.Remaining()/8) { // #nosec G115 -- remaining bytes are non-negative
		return Graph{}, fmt.Errorf("%w: node count exceeds input", ErrInvalidGraph)
	}
	nodes := make([]Node, 0, count)
	for index := range count {
		childCount, readErr := reader.Uint32()
		if readErr != nil {
			return Graph{}, readErr
		}
		if uint64(childCount) > uint64(reader.Remaining()/8) { // #nosec G115 -- remaining bytes are non-negative
			return Graph{}, fmt.Errorf("%w: child count exceeds input", ErrInvalidGraph)
		}
		children := make([]uint64, childCount)
		for childIndex := range childCount {
			child, childErr := reader.Uint64()
			if childErr != nil {
				return Graph{}, childErr
			}
			if child >= uint64(index) {
				return Graph{}, fmt.Errorf(
					"%w: node %d references non-preceding child %d",
					ErrInvalidGraph,
					index,
					child,
				)
			}
			children[childIndex] = child
		}
		nodeData, readErr := reader.Bytes()
		if readErr != nil {
			return Graph{}, readErr
		}
		nodes = append(nodes, Node{Children: children, Data: nodeData})
	}
	if err := reader.Done(); err != nil {
		return Graph{}, err
	}
	return NewGraph(nodes)
}

func cloneNodes(nodes []Node) []Node {
	result := make([]Node, len(nodes))
	for i, node := range nodes {
		result[i] = cloneNode(node)
	}
	return result
}

func cloneNode(node Node) Node {
	return Node{
		Children: append([]uint64(nil), node.Children...),
		Data:     append([]byte(nil), node.Data...),
	}
}
