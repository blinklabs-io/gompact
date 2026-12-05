// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package coin

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	ledgercrypto "github.com/blinklabs-io/gompact/internal/ledger8/crypto"
)

const (
	InfoSize          = IdentifierSize*2 + 16
	QualifiedInfoSize = InfoSize + 8
)

var ErrInvalidInfo = errors.New("invalid ledger-8 coin information")

// Amount stores an unsigned 128-bit token quantity as low and high limbs.
type Amount struct {
	Low  uint64
	High uint64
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
