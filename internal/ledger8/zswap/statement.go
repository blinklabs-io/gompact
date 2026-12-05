// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package zswap

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
	ledgercrypto "github.com/blinklabs-io/gompact/internal/ledger8/crypto"
	"github.com/blinklabs-io/gompact/internal/ledger8/fab"
	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

const (
	// AuthorizedClaimStatementFieldCount is the fixed ledger-8 sign statement
	// size.
	AuthorizedClaimStatementFieldCount = 13
	// InputStatementFieldCount is the fixed ledger-8 spend statement size.
	InputStatementFieldCount = 68
	// OutputStatementFieldCount is the fixed ledger-8 output statement size.
	OutputStatementFieldCount   = 77
	contractStatementFieldCount = 12
)

var ErrInvalidStatement = errors.New("invalid ledger-8 Zswap proof statement")

// Statement returns the public proof statement for this authorized claim.
func (claim AuthorizedClaim) Statement() ([]blsfr.Element, error) {
	coinFields := claim.Coin.FieldElements()
	preimage := make([]blsfr.Element, 1, 1+len(coinFields))
	preimage = append(preimage, coinFields[:]...)

	builder := newStatementBuilder(AuthorizedClaimStatementFieldCount)
	builder.field(ledgercrypto.PoseidonHash(preimage...))
	builder.writeRecipient(claim.Recipient)
	return builder.finish(AuthorizedClaimStatementFieldCount)
}

// Statement returns the public proof statement for this spend in segment.
func (input Input) Statement(segment uint16) ([]blsfr.Element, error) {
	builder := newStatementBuilder(InputStatementFieldCount)
	builder.field(blsfr.Element{})
	builder.checkHistoricRoot(input.MerkleTreeRoot)
	builder.insertNullifier(input.Nullifier.ToFAB())
	builder.writeContract(input.ContractAddress)
	builder.readSegment(segment)
	builder.writeValueCommitment(input.ValueCommitment)
	return builder.finish(InputStatementFieldCount)
}

// Statement returns the public proof statement for this output in segment.
func (output Output) Statement(segment uint16) ([]blsfr.Element, error) {
	builder := newStatementBuilder(OutputStatementFieldCount)
	if output.Ciphertext == nil {
		builder.field(blsfr.Element{})
	} else {
		builder.field(output.Ciphertext.Binding())
	}
	builder.insertCommitment(output.CoinCommitment.ToFAB())
	builder.writeContract(output.ContractAddress)
	builder.readSegment(segment)
	builder.writeValueCommitment(output.ValueCommitment)
	return builder.finish(OutputStatementFieldCount)
}

type statementBuilder struct {
	fields []blsfr.Element
	err    error
}

func newStatementBuilder(capacity int) *statementBuilder {
	return &statementBuilder{fields: make([]blsfr.Element, 0, capacity)}
}

func (builder *statementBuilder) field(value blsfr.Element) {
	builder.fields = append(builder.fields, value)
}

func (builder *statementBuilder) opcode(value uint64) {
	builder.field(blsfr.NewElement(value))
}

func (builder *statementBuilder) aligned(value fab.AlignedValue) {
	if builder.err != nil {
		return
	}
	fields, err := value.FieldElements()
	if err != nil {
		builder.err = fmt.Errorf("%w: %w", ErrInvalidStatement, err)
		return
	}
	builder.fields = append(builder.fields, fields...)
}

func (builder *statementBuilder) idx(
	cached bool,
	pushPath bool,
	path ...fab.AlignedValue,
) {
	if len(path) == 0 {
		return
	}
	opcode := uint64(0x50 + boolByte(cached)*0x10 + boolByte(pushPath)*0x20)
	opcode |= uint64(len(path) - 1) // #nosec G115 -- fixed protocol fragments
	builder.opcode(opcode)
	for _, key := range path {
		builder.aligned(key)
	}
}

func (builder *statementBuilder) pushCell(
	storage bool,
	value fab.AlignedValue,
) {
	builder.opcode(0x10 + boolByte(storage))
	builder.opcode(1)
	builder.aligned(value)
}

func (builder *statementBuilder) pushNull(storage bool) {
	builder.opcode(0x10 + boolByte(storage))
	builder.opcode(0)
}

func (builder *statementBuilder) insert(cached bool, count uint8) {
	if count == 0 {
		return
	}
	opcode := uint64(0x90 | count)
	if cached {
		opcode += 0x10
	}
	builder.opcode(opcode)
}

func (builder *statementBuilder) popeq(
	cached bool,
	result fab.AlignedValue,
) {
	builder.opcode(0x0c + boolByte(cached))
	builder.aligned(result)
}

func (builder *statementBuilder) checkHistoricRoot(
	root ledgercrypto.MerkleTreeDigest,
) {
	builder.opcode(0x30)
	builder.idx(false, false, fab.Uint8Value(0))
	builder.idx(false, false, fab.Uint8Value(2))
	builder.pushCell(false, fieldAlignedValue(root.Field()))
	builder.opcode(0x18)
	builder.popeq(true, fab.BoolValue(true))
}

func (builder *statementBuilder) insertNullifier(
	nullifier fab.AlignedValue,
) {
	builder.idx(false, true, fab.Uint8Value(1))
	builder.pushCell(false, nullifier)
	builder.pushNull(true)
	builder.insert(false, 1)
	builder.insert(true, 1)
}

func (builder *statementBuilder) insertCommitment(
	commitment fab.AlignedValue,
) {
	builder.idx(false, true, fab.Uint8Value(0))
	builder.idx(false, true, fab.Uint8Value(0))
	builder.opcode(0x32)
	builder.idx(false, false, fab.Uint8Value(1))
	builder.pushCell(true, commitment)
	builder.insert(false, 1)
	builder.insert(true, 1)
	builder.idx(false, true, fab.Uint8Value(1))
	builder.opcode(0x0e)
	builder.opcode(1)
	builder.insert(true, 1)
	builder.idx(false, true, fab.Uint8Value(2))
	builder.opcode(0x32)
	builder.idx(false, false, fab.Uint8Value(0))
	builder.opcode(0x0a)
	builder.pushNull(true)
	builder.insert(false, 1)
	builder.insert(true, 2)
}

func (builder *statementBuilder) writeContract(
	address *coin.ContractAddress,
) {
	if address == nil {
		builder.fields = append(
			builder.fields,
			make([]blsfr.Element, contractStatementFieldCount)...,
		)
		return
	}
	builder.pushCell(false, fab.Uint8Value(3))
	builder.pushCell(true, address.ToFAB())
	builder.insert(false, 1)
}

func (builder *statementBuilder) writeRecipient(recipient coin.PublicKey) {
	builder.pushCell(false, fab.Uint8Value(4))
	builder.pushCell(true, recipient.ToFAB())
	builder.insert(false, 1)
}

func (builder *statementBuilder) readSegment(segment uint16) {
	builder.opcode(0x30)
	builder.idx(false, false, fab.Uint8Value(5))
	builder.popeq(false, uint16AlignedValue(segment))
}

func (builder *statementBuilder) writeValueCommitment(
	commitment ledgercrypto.Pedersen,
) {
	builder.pushCell(false, fab.Uint8Value(2))
	builder.pushCell(true, pedersenAlignedValue(commitment))
	builder.insert(false, 1)
}

func (builder *statementBuilder) finish(
	want int,
) ([]blsfr.Element, error) {
	if builder.err != nil {
		return nil, builder.err
	}
	if len(builder.fields) != want {
		return nil, fmt.Errorf(
			"%w: got %d fields, want %d",
			ErrInvalidStatement,
			len(builder.fields),
			want,
		)
	}
	return append([]blsfr.Element(nil), builder.fields...), nil
}

func fieldAlignedValue(value blsfr.Element) fab.AlignedValue {
	result, ok := fab.NewAlignedValue(
		fab.NewValue(fab.NewAtom(ledgercrypto.FieldLittleEndian(value))),
		fab.NewAlignment(fab.AtomSegment(fab.FieldAlignment())),
	)
	if !ok {
		panic("canonical field must fit its FAB alignment")
	}
	return result
}

func uint16AlignedValue(value uint16) fab.AlignedValue {
	var encoded [2]byte
	binary.LittleEndian.PutUint16(encoded[:], value)
	result, ok := fab.NewAlignedValue(
		fab.NewValue(fab.NewAtom(encoded[:])),
		fab.NewAlignment(fab.AtomSegment(fab.BytesAlignment(2))),
	)
	if !ok {
		panic("uint16 must fit its FAB alignment")
	}
	return result
}

func pedersenAlignedValue(value ledgercrypto.Pedersen) fab.AlignedValue {
	x, y, ok := value.Point().Coordinates()
	if !ok {
		x = blsfr.Element{}
		y = blsfr.Element{}
	}
	return fab.Concat(fieldAlignedValue(x), fieldAlignedValue(y))
}

func boolByte(value bool) uint64 {
	if value {
		return 1
	}
	return 0
}
