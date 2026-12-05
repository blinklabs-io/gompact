// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package coin

import ledgercrypto "github.com/blinklabs-io/gompact/internal/ledger8/crypto"

// RecipientKind identifies a shielded coin recipient.
type RecipientKind uint8

const (
	ContractRecipient RecipientKind = iota
	UserRecipient
)

// Recipient is a shielded coin public key or contract address.
type Recipient struct {
	kind RecipientKind
	raw  [IdentifierSize]byte
}

// NewUserRecipient returns a user coin recipient.
func NewUserRecipient(value PublicKey) Recipient {
	return Recipient{kind: UserRecipient, raw: value}
}

// NewContractRecipient returns a contract coin recipient.
func NewContractRecipient(value ContractAddress) Recipient {
	return Recipient{kind: ContractRecipient, raw: value}
}

// Kind returns the recipient discriminator.
func (value Recipient) Kind() RecipientKind {
	return value.kind
}

// User returns the user coin public key, when present.
func (value Recipient) User() (PublicKey, bool) {
	if value.kind != UserRecipient {
		return PublicKey{}, false
	}
	return PublicKey(value.raw), true
}

// Contract returns the contract address, when present.
func (value Recipient) Contract() (ContractAddress, bool) {
	if value.kind != ContractRecipient {
		return ContractAddress{}, false
	}
	return ContractAddress(value.raw), true
}

func (value Recipient) appendHashBinary(dst []byte) []byte {
	dst = ledgercrypto.BinaryBool(value.kind == UserRecipient).AppendBinary(dst)
	return append(dst, value.raw[:]...)
}

// SenderEvidenceKind identifies shielded coin spending evidence.
type SenderEvidenceKind uint8

const (
	ContractSender SenderEvidenceKind = iota
	UserSender
)

// SenderEvidence is a shielded coin secret key or contract address.
type SenderEvidence struct {
	kind SenderEvidenceKind
	raw  [IdentifierSize]byte
}

// NewUserSender returns user spending evidence.
func NewUserSender(value SecretKey) SenderEvidence {
	return SenderEvidence{kind: UserSender, raw: value}
}

// NewContractSender returns contract spending evidence.
func NewContractSender(value ContractAddress) SenderEvidence {
	return SenderEvidence{kind: ContractSender, raw: value}
}

// Kind returns the sender-evidence discriminator.
func (value SenderEvidence) Kind() SenderEvidenceKind {
	return value.kind
}

// Recipient derives the corresponding public recipient.
func (value SenderEvidence) Recipient() Recipient {
	if value.kind == UserSender {
		return NewUserRecipient(SecretKey(value.raw).PublicKey())
	}
	return NewContractRecipient(ContractAddress(value.raw))
}

func (value SenderEvidence) appendHashBinary(dst []byte) []byte {
	dst = ledgercrypto.BinaryBool(value.kind == UserSender).AppendBinary(dst)
	return append(dst, value.raw[:]...)
}
