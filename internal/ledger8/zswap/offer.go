// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package zswap

import (
	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
	ledgercrypto "github.com/blinklabs-io/gompact/internal/ledger8/crypto"
)

// AuthorizedClaim binds shielded coin information to a recipient public key.
type AuthorizedClaim struct {
	Coin      coin.Info
	Recipient coin.PublicKey
	Proof     []byte
}

// Input spends one shielded coin against a historical commitment-tree root.
type Input struct {
	Nullifier       coin.Nullifier
	ValueCommitment ledgercrypto.Pedersen
	ContractAddress *coin.ContractAddress
	MerkleTreeRoot  ledgercrypto.MerkleTreeDigest
	Proof           []byte
}

// Output creates one shielded coin commitment.
type Output struct {
	CoinCommitment  coin.Commitment
	ValueCommitment ledgercrypto.Pedersen
	ContractAddress *coin.ContractAddress
	Ciphertext      *CoinCiphertext
	Proof           []byte
}

// Transient creates and spends the same shielded coin in one offer.
type Transient struct {
	Nullifier             coin.Nullifier
	CoinCommitment        coin.Commitment
	InputValueCommitment  ledgercrypto.Pedersen
	OutputValueCommitment ledgercrypto.Pedersen
	ContractAddress       *coin.ContractAddress
	Ciphertext            *CoinCiphertext
	InputProof            []byte
	OutputProof           []byte
}

// Offer contains the shielded inputs, outputs, transient coins, and net token
// deltas applied as one state transition.
type Offer struct {
	Inputs     []Input
	Outputs    []Output
	Transients []Transient
	Deltas     []Delta
}
