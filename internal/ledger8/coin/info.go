// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package coin

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	ledgercrypto "github.com/blinklabs-io/gompact/internal/ledger8/crypto"
	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

const (
	InfoSize          = IdentifierSize*2 + AmountSize
	QualifiedInfoSize = InfoSize + 8
	InfoFieldSize     = 5
)

var ErrInvalidInfo = errors.New("invalid ledger-8 coin information")

// Amount stores an unsigned 128-bit token quantity as low and high limbs.
type Amount struct {
	Low  uint64
	High uint64
}

// FieldElements returns Midnight's proof-system representation of value.
func (value Info) FieldElements() [InfoFieldSize]blsfr.Element {
	nonce := identifierFieldElements([IdentifierSize]byte(value.Nonce))
	tokenType := identifierFieldElements([IdentifierSize]byte(value.Type))
	var amountBytes [16]byte
	binary.LittleEndian.PutUint64(amountBytes[:8], value.Value.Low)
	binary.LittleEndian.PutUint64(amountBytes[8:], value.Value.High)
	amount, err := ledgercrypto.FieldFromLittleEndian(amountBytes[:])
	if err != nil {
		panic("128-bit coin amount must fit the BLS scalar field")
	}
	return [InfoFieldSize]blsfr.Element{
		nonce[0],
		nonce[1],
		tokenType[0],
		tokenType[1],
		amount,
	}
}

// InfoFromFieldElements decodes Midnight's proof-system coin representation.
func InfoFromFieldElements(fields []blsfr.Element) (Info, error) {
	if len(fields) != InfoFieldSize {
		return Info{}, fmt.Errorf(
			"%w: got %d fields, want %d",
			ErrInvalidInfo,
			len(fields),
			InfoFieldSize,
		)
	}
	nonce, err := identifierFromFieldElements(fields[:2])
	if err != nil {
		return Info{}, fmt.Errorf("%w: nonce: %w", ErrInvalidInfo, err)
	}
	tokenType, err := identifierFromFieldElements(fields[2:4])
	if err != nil {
		return Info{}, fmt.Errorf("%w: token type: %w", ErrInvalidInfo, err)
	}
	amountBytes := ledgercrypto.FieldLittleEndian(fields[4])
	if len(amountBytes) > 16 {
		return Info{}, fmt.Errorf("%w: amount exceeds 128 bits", ErrInvalidInfo)
	}
	var amount [16]byte
	copy(amount[:], amountBytes)
	return Info{
		Nonce: Nonce(nonce),
		Type:  ShieldedTokenType(tokenType),
		Value: Amount{
			Low:  binary.LittleEndian.Uint64(amount[:8]),
			High: binary.LittleEndian.Uint64(amount[8:]),
		},
	}, nil
}

func identifierFieldElements(value [IdentifierSize]byte) [2]blsfr.Element {
	high, err := ledgercrypto.FieldFromLittleEndian(value[31:])
	if err != nil {
		panic("one-byte identifier chunk must fit the BLS scalar field")
	}
	low, err := ledgercrypto.FieldFromLittleEndian(value[:31])
	if err != nil {
		panic("31-byte identifier chunk must fit the BLS scalar field")
	}
	return [2]blsfr.Element{high, low}
}

func identifierFromFieldElements(fields []blsfr.Element) ([IdentifierSize]byte, error) {
	var result [IdentifierSize]byte
	if len(fields) != 2 {
		return result, errors.New("expected two identifier fields")
	}
	high := ledgercrypto.FieldLittleEndian(fields[0])
	low := ledgercrypto.FieldLittleEndian(fields[1])
	if len(high) > 1 || len(low) > 31 {
		return result, errors.New("identifier field exceeds its byte range")
	}
	copy(result[:31], low)
	if len(high) != 0 {
		result[31] = high[0]
	}
	return result, nil
}

// AppendBinary appends the canonical little-endian amount representation.
func (value Amount) AppendBinary(dst []byte) []byte {
	return ledgercrypto.BinaryUint128{
		Low:  value.Low,
		High: value.High,
	}.AppendBinary(dst)
}

// Info contains the private information committed by a shielded coin.
type Info struct {
	Nonce Nonce
	Type  ShieldedTokenType
	Value Amount
}

// NewInfo samples a nonce and constructs shielded coin information.
func NewInfo(
	random io.Reader,
	value Amount,
	tokenType ShieldedTokenType,
) (Info, error) {
	if random == nil {
		return Info{}, fmt.Errorf("%w: nil entropy source", ErrInvalidInfo)
	}
	var nonce Nonce
	if _, err := io.ReadFull(random, nonce[:]); err != nil {
		return Info{}, fmt.Errorf("%w: read nonce: %w", ErrInvalidInfo, err)
	}
	return Info{Nonce: nonce, Type: tokenType, Value: value}, nil
}

// ParseInfo decodes strictly sized shielded coin information.
func ParseInfo(data []byte) (Info, error) {
	if len(data) != InfoSize {
		return Info{}, fmt.Errorf(
			"%w: got %d bytes, want %d",
			ErrInvalidInfo,
			len(data),
			InfoSize,
		)
	}
	var result Info
	copy(result.Nonce[:], data[:IdentifierSize])
	copy(result.Type[:], data[IdentifierSize:IdentifierSize*2])
	result.Value.Low = binary.LittleEndian.Uint64(
		data[IdentifierSize*2 : IdentifierSize*2+8],
	)
	result.Value.High = binary.LittleEndian.Uint64(data[IdentifierSize*2+8:])
	return result, nil
}

// AppendBinary appends the canonical coin-information representation.
func (value Info) AppendBinary(dst []byte) []byte {
	dst = value.Nonce.AppendBinary(dst)
	dst = value.Type.AppendBinary(dst)
	return value.Value.AppendBinary(dst)
}

// MarshalBinary returns the canonical coin-information representation.
func (value Info) MarshalBinary() ([]byte, error) {
	return value.AppendBinary(make([]byte, 0, InfoSize)), nil
}

// Commitment binds value to recipient.
func (value Info) Commitment(recipient Recipient) Commitment {
	const domain = "midnight:zswap-cc[v1]"
	data := make([]byte, 0, len(domain)+InfoSize+1+IdentifierSize)
	data = append(data, domain...)
	data = value.AppendBinary(data)
	data = recipient.appendHashBinary(data)
	return Commitment(ledgercrypto.PersistentHash(data))
}

// Nullifier identifies value as spent by sender.
func (value Info) Nullifier(sender SenderEvidence) Nullifier {
	const domain = "midnight:zswap-cn[v1]"
	data := make([]byte, 0, len(domain)+InfoSize+1+IdentifierSize)
	data = append(data, domain...)
	data = value.AppendBinary(data)
	data = sender.appendHashBinary(data)
	result := Nullifier(ledgercrypto.PersistentHash(data))
	clear(data)
	return result
}

// EvolveFrom deterministically derives new coin information from value. The
// domain must be a canonical little-endian BLS scalar encoding.
func (value Info) EvolveFrom(
	domain []byte,
	amount Amount,
	tokenType ShieldedTokenType,
) (Info, error) {
	domainField, err := ledgercrypto.FieldFromLittleEndian(domain)
	if err != nil {
		return Info{}, fmt.Errorf(
			"%w: invalid evolution domain: %w",
			ErrInvalidInfo,
			err,
		)
	}
	nonceField := ledgercrypto.DegradePersistentHash(
		[IdentifierSize]byte(value.Nonce),
	)
	nonce := ledgercrypto.UpgradeTransientHash(
		ledgercrypto.PoseidonHash2(domainField, nonceField),
	)
	return Info{
		Nonce: Nonce(nonce),
		Type:  tokenType,
		Value: amount,
	}, nil
}

// Qualify records value's Merkle-tree index.
func (value Info) Qualify(index uint64) QualifiedInfo {
	return QualifiedInfo{Info: value, MerkleTreeIndex: index}
}

// QualifiedInfo is shielded coin information with its Merkle-tree position.
type QualifiedInfo struct {
	Info
	MerkleTreeIndex uint64
}

// ParseQualifiedInfo decodes strictly sized qualified coin information.
func ParseQualifiedInfo(data []byte) (QualifiedInfo, error) {
	if len(data) != QualifiedInfoSize {
		return QualifiedInfo{}, fmt.Errorf(
			"%w: qualified value has %d bytes, want %d",
			ErrInvalidInfo,
			len(data),
			QualifiedInfoSize,
		)
	}
	info, err := ParseInfo(data[:InfoSize])
	if err != nil {
		return QualifiedInfo{}, err
	}
	return QualifiedInfo{
		Info:            info,
		MerkleTreeIndex: binary.LittleEndian.Uint64(data[InfoSize:]),
	}, nil
}

// AppendBinary appends the canonical qualified coin representation.
func (value QualifiedInfo) AppendBinary(dst []byte) []byte {
	dst = value.Info.AppendBinary(dst)
	return ledgercrypto.BinaryUint64(value.MerkleTreeIndex).AppendBinary(dst)
}

// MarshalBinary returns the canonical qualified coin representation.
func (value QualifiedInfo) MarshalBinary() ([]byte, error) {
	return value.AppendBinary(make([]byte, 0, QualifiedInfoSize)), nil
}
