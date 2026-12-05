// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package coin

import (
	"errors"
	"fmt"

	"github.com/blinklabs-io/gompact/internal/ledger8/fab"
)

var ErrInvalidFAB = errors.New("invalid ledger-8 coin FAB value")

func hashToFAB[T ~[IdentifierSize]byte](value T) fab.AlignedValue {
	result, ok := fab.NewAlignedValue(
		fab.NewValue(fab.NewAtom(value[:])),
		fab.NewAlignment(fab.AtomSegment(fab.BytesAlignment(IdentifierSize))),
	)
	if !ok {
		panic("coin identifier must fit its FAB alignment")
	}
	return result
}

func hashFromFAB[T ~[IdentifierSize]byte](
	value fab.Value,
	name string,
) (T, error) {
	atoms := value.Atoms()
	if len(atoms) != 1 {
		return T{}, fmt.Errorf(
			"%w: %s has %d atoms, want 1",
			ErrInvalidFAB,
			name,
			len(atoms),
		)
	}
	data := atoms[0].Bytes()
	if len(data) > IdentifierSize {
		return T{}, fmt.Errorf(
			"%w: %s atom has %d bytes, want at most %d",
			ErrInvalidFAB,
			name,
			len(data),
			IdentifierSize,
		)
	}
	var result T
	copy(result[:], data)
	return result, nil
}

// ToFAB returns value's canonical field-aligned representation.
func (value ContractAddress) ToFAB() fab.AlignedValue {
	return hashToFAB(value)
}

// ContractAddressFromFAB decodes a contract address.
func ContractAddressFromFAB(value fab.Value) (ContractAddress, error) {
	return hashFromFAB[ContractAddress](value, "contract address")
}

// ToFAB returns value's canonical field-aligned representation.
func (value UserAddress) ToFAB() fab.AlignedValue {
	return hashToFAB(value)
}

// UserAddressFromFAB decodes a user address.
func UserAddressFromFAB(value fab.Value) (UserAddress, error) {
	return hashFromFAB[UserAddress](value, "user address")
}

// ToFAB returns value's canonical field-aligned representation.
func (value Nonce) ToFAB() fab.AlignedValue {
	return hashToFAB(value)
}

// NonceFromFAB decodes a coin nonce.
func NonceFromFAB(value fab.Value) (Nonce, error) {
	return hashFromFAB[Nonce](value, "nonce")
}

// ToFAB returns value's canonical field-aligned representation.
func (value Nullifier) ToFAB() fab.AlignedValue {
	return hashToFAB(value)
}

// NullifierFromFAB decodes a coin nullifier.
func NullifierFromFAB(value fab.Value) (Nullifier, error) {
	return hashFromFAB[Nullifier](value, "nullifier")
}

// ToFAB returns value's canonical field-aligned representation.
func (value Commitment) ToFAB() fab.AlignedValue {
	return hashToFAB(value)
}

// CommitmentFromFAB decodes a coin commitment.
func CommitmentFromFAB(value fab.Value) (Commitment, error) {
	return hashFromFAB[Commitment](value, "commitment")
}

// ToFAB returns value's canonical field-aligned representation.
func (value PublicKey) ToFAB() fab.AlignedValue {
	return hashToFAB(value)
}

// PublicKeyFromFAB decodes a coin public key.
func PublicKeyFromFAB(value fab.Value) (PublicKey, error) {
	return hashFromFAB[PublicKey](value, "public key")
}

// ToFAB returns value's canonical field-aligned representation.
func (value SecretKey) ToFAB() fab.AlignedValue {
	return hashToFAB(value)
}

// SecretKeyFromFAB decodes a coin secret key.
func SecretKeyFromFAB(value fab.Value) (SecretKey, error) {
	return hashFromFAB[SecretKey](value, "secret key")
}

// ToFAB returns value's canonical field-aligned representation.
func (value ShieldedTokenType) ToFAB() fab.AlignedValue {
	return hashToFAB(value)
}

// ShieldedTokenTypeFromFAB decodes a shielded token type.
func ShieldedTokenTypeFromFAB(value fab.Value) (ShieldedTokenType, error) {
	return hashFromFAB[ShieldedTokenType](value, "shielded token type")
}

// ToFAB returns value's canonical field-aligned representation.
func (value UnshieldedTokenType) ToFAB() fab.AlignedValue {
	return hashToFAB(value)
}

// UnshieldedTokenTypeFromFAB decodes an unshielded token type.
func UnshieldedTokenTypeFromFAB(value fab.Value) (UnshieldedTokenType, error) {
	return hashFromFAB[UnshieldedTokenType](value, "unshielded token type")
}

func tripleFAB(tag uint8, left, right [IdentifierSize]byte) fab.AlignedValue {
	result, ok := fab.NewAlignedValue(
		fab.NewValue(
			fab.AtomFromUint64(uint64(tag)),
			fab.NewAtom(left[:]),
			fab.NewAtom(right[:]),
		),
		fab.NewAlignment(
			fab.AtomSegment(fab.BytesAlignment(1)),
			fab.AtomSegment(fab.BytesAlignment(IdentifierSize)),
			fab.AtomSegment(fab.BytesAlignment(IdentifierSize)),
		),
	)
	if !ok {
		panic("coin sum must fit its FAB alignment")
	}
	return result
}

func decodeTriple(
	value fab.Value,
	name string,
) (uint8, [IdentifierSize]byte, [IdentifierSize]byte, error) {
	atoms := value.Atoms()
	if len(atoms) != 3 {
		return 0, [IdentifierSize]byte{}, [IdentifierSize]byte{}, fmt.Errorf(
			"%w: %s has %d atoms, want 3",
			ErrInvalidFAB,
			name,
			len(atoms),
		)
	}
	tag, ok := atoms[0].Uint64()
	if !ok || tag > 255 {
		return 0, [IdentifierSize]byte{}, [IdentifierSize]byte{}, fmt.Errorf(
			"%w: %s has an invalid discriminator",
			ErrInvalidFAB,
			name,
		)
	}
	left, err := hashFromFAB[[IdentifierSize]byte](
		fab.NewValue(atoms[1]),
		name+" left branch",
	)
	if err != nil {
		return 0, [IdentifierSize]byte{}, [IdentifierSize]byte{}, err
	}
	right, err := hashFromFAB[[IdentifierSize]byte](
		fab.NewValue(atoms[2]),
		name+" right branch",
	)
	if err != nil {
		return 0, [IdentifierSize]byte{}, [IdentifierSize]byte{}, err
	}
	return uint8(tag), left, right, nil
}

func blank(value [IdentifierSize]byte) bool {
	return value == [IdentifierSize]byte{}
}

// ToFAB returns value's canonical field-aligned representation.
func (value TokenType) ToFAB() fab.AlignedValue {
	switch value.kind {
	case ShieldedToken:
		return tripleFAB(0, [IdentifierSize]byte{}, value.raw)
	case UnshieldedToken:
		return tripleFAB(1, value.raw, [IdentifierSize]byte{})
	case DustToken:
		return tripleFAB(2, [IdentifierSize]byte{}, [IdentifierSize]byte{})
	default:
		panic("invalid token type")
	}
}

// TokenTypeFromFAB decodes a token type and requires inactive branches blank.
func TokenTypeFromFAB(value fab.Value) (TokenType, error) {
	tag, left, right, err := decodeTriple(value, "token type")
	if err != nil {
		return TokenType{}, err
	}
	switch tag {
	case 0:
		if !blank(left) {
			return TokenType{}, fmt.Errorf(
				"%w: shielded token left branch is not blank",
				ErrInvalidFAB,
			)
		}
		return NewShieldedToken(ShieldedTokenType(right)), nil
	case 1:
		if !blank(right) {
			return TokenType{}, fmt.Errorf(
				"%w: unshielded token right branch is not blank",
				ErrInvalidFAB,
			)
		}
		return NewUnshieldedToken(UnshieldedTokenType(left)), nil
	case 2:
		if !blank(left) || !blank(right) {
			return TokenType{}, fmt.Errorf(
				"%w: dust token branches are not blank",
				ErrInvalidFAB,
			)
		}
		return NewDustToken(), nil
	default:
		return TokenType{}, fmt.Errorf(
			"%w: unknown token discriminator %d",
			ErrInvalidFAB,
			tag,
		)
	}
}

// ToFAB returns value's canonical field-aligned representation.
func (value PublicAddress) ToFAB() fab.AlignedValue {
	if value.kind == ContractPublicAddress {
		return tripleFAB(1, value.raw, [IdentifierSize]byte{})
	}
	return tripleFAB(0, [IdentifierSize]byte{}, value.raw)
}

// PublicAddressFromFAB decodes a public address.
func PublicAddressFromFAB(value fab.Value) (PublicAddress, error) {
	tag, left, right, err := decodeTriple(value, "public address")
	if err != nil {
		return PublicAddress{}, err
	}
	switch tag {
	case 0:
		if !blank(left) {
			return PublicAddress{}, fmt.Errorf(
				"%w: user address left branch is not blank",
				ErrInvalidFAB,
			)
		}
		return NewUserPublicAddress(UserAddress(right)), nil
	case 1:
		if !blank(right) {
			return PublicAddress{}, fmt.Errorf(
				"%w: contract address right branch is not blank",
				ErrInvalidFAB,
			)
		}
		return NewContractPublicAddress(ContractAddress(left)), nil
	default:
		return PublicAddress{}, fmt.Errorf(
			"%w: invalid public-address discriminator %d",
			ErrInvalidFAB,
			tag,
		)
	}
}

// ToFAB returns value's canonical field-aligned representation.
func (value Info) ToFAB() fab.AlignedValue {
	return fab.Concat(
		value.Nonce.ToFAB(),
		value.Type.ToFAB(),
		fab.Uint128Value(value.Value.Low, value.Value.High),
	)
}

// InfoFromFAB decodes shielded coin information.
func InfoFromFAB(value fab.Value) (Info, error) {
	atoms := value.Atoms()
	if len(atoms) != 3 {
		return Info{}, fmt.Errorf(
			"%w: coin information has %d atoms, want 3",
			ErrInvalidFAB,
			len(atoms),
		)
	}
	nonce, err := hashFromFAB[Nonce](fab.NewValue(atoms[0]), "coin nonce")
	if err != nil {
		return Info{}, err
	}
	tokenType, err := hashFromFAB[ShieldedTokenType](
		fab.NewValue(atoms[1]),
		"shielded token type",
	)
	if err != nil {
		return Info{}, err
	}
	low, high, ok := atoms[2].Uint128()
	if !ok {
		return Info{}, fmt.Errorf(
			"%w: coin amount exceeds 128 bits",
			ErrInvalidFAB,
		)
	}
	return Info{
		Nonce: nonce,
		Type:  tokenType,
		Value: Amount{Low: low, High: high},
	}, nil
}

// ToFAB returns value's canonical field-aligned representation.
func (value QualifiedInfo) ToFAB() fab.AlignedValue {
	return fab.Concat(
		value.Info.ToFAB(),
		fab.Uint64Value(value.MerkleTreeIndex),
	)
}

// QualifiedInfoFromFAB decodes qualified shielded coin information.
func QualifiedInfoFromFAB(value fab.Value) (QualifiedInfo, error) {
	atoms := value.Atoms()
	if len(atoms) != 4 {
		return QualifiedInfo{}, fmt.Errorf(
			"%w: qualified coin information has %d atoms, want 4",
			ErrInvalidFAB,
			len(atoms),
		)
	}
	info, err := InfoFromFAB(fab.NewValue(atoms[:3]...))
	if err != nil {
		return QualifiedInfo{}, err
	}
	index, ok := atoms[3].Uint64()
	if !ok {
		return QualifiedInfo{}, fmt.Errorf(
			"%w: Merkle-tree index exceeds 64 bits",
			ErrInvalidFAB,
		)
	}
	return QualifiedInfo{Info: info, MerkleTreeIndex: index}, nil
}

// ToFAB returns value's canonical field-aligned representation.
func (value Recipient) ToFAB() fab.AlignedValue {
	if value.kind == UserRecipient {
		return tripleFAB(1, value.raw, [IdentifierSize]byte{})
	}
	return tripleFAB(0, [IdentifierSize]byte{}, value.raw)
}

// RecipientFromFAB decodes a recipient and requires its inactive branch blank.
func RecipientFromFAB(value fab.Value) (Recipient, error) {
	tag, left, right, err := decodeTriple(value, "recipient")
	if err != nil {
		return Recipient{}, err
	}
	switch tag {
	case 0:
		if !blank(left) {
			return Recipient{}, fmt.Errorf(
				"%w: contract recipient left branch is not blank",
				ErrInvalidFAB,
			)
		}
		return NewContractRecipient(ContractAddress(right)), nil
	case 1:
		if !blank(right) {
			return Recipient{}, fmt.Errorf(
				"%w: user recipient right branch is not blank",
				ErrInvalidFAB,
			)
		}
		return NewUserRecipient(PublicKey(left)), nil
	default:
		return Recipient{}, fmt.Errorf(
			"%w: invalid recipient discriminator %d",
			ErrInvalidFAB,
			tag,
		)
	}
}

// ToFAB returns value's canonical field-aligned representation.
func (value SenderEvidence) ToFAB() fab.AlignedValue {
	if value.kind == UserSender {
		return tripleFAB(1, value.raw, [IdentifierSize]byte{})
	}
	return tripleFAB(0, [IdentifierSize]byte{}, value.raw)
}

// SenderEvidenceFromFAB decodes sender evidence.
func SenderEvidenceFromFAB(value fab.Value) (SenderEvidence, error) {
	tag, left, right, err := decodeTriple(value, "sender evidence")
	if err != nil {
		return SenderEvidence{}, err
	}
	switch tag {
	case 0:
		if !blank(left) {
			return SenderEvidence{}, fmt.Errorf(
				"%w: contract sender left branch is not blank",
				ErrInvalidFAB,
			)
		}
		return NewContractSender(ContractAddress(right)), nil
	case 1:
		if !blank(right) {
			return SenderEvidence{}, fmt.Errorf(
				"%w: user sender right branch is not blank",
				ErrInvalidFAB,
			)
		}
		return NewUserSender(SecretKey(left)), nil
	default:
		return SenderEvidence{}, fmt.Errorf(
			"%w: invalid sender discriminator %d",
			ErrInvalidFAB,
			tag,
		)
	}
}
