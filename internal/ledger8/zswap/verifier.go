// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package zswap

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	ledgercrypto "github.com/blinklabs-io/gompact/internal/ledger8/crypto"
	"github.com/blinklabs-io/gompact/internal/ledger8/proof"
	ledgerserialize "github.com/blinklabs-io/gompact/internal/ledger8/serialize"
	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

const verifierKeyTag = "verifier-key[v6]"

var (
	ErrInvalidProof = errors.New("invalid ledger-8 Zswap proof")
	builtInVerifier = sync.OnceValues(loadBuiltInVerifier)
)

// Verifier checks ledger-8 Zswap sign, spend, and output proofs against the
// canonical verifier keys.
type Verifier struct {
	sign   proof.Verifier
	spend  proof.Verifier
	output proof.Verifier
}

// VerifiedOffer is an immutable offer accepted by the canonical proof
// verifier. Its zero value represents a verified empty offer.
type VerifiedOffer struct {
	offer   Offer
	segment uint16
	binding ledgercrypto.Pedersen
}

// Binding returns the offer's aggregate value-binding commitment.
func (offer VerifiedOffer) Binding() ledgercrypto.Pedersen {
	return offer.binding
}

// NewVerifier returns the cached ledger-8 Zswap verifier.
func NewVerifier() (Verifier, error) {
	return builtInVerifier()
}

// VerifyAuthorizedClaim checks claim's recipient-authorization proof.
func (verifier Verifier) VerifyAuthorizedClaim(claim AuthorizedClaim) error {
	statement, err := claim.Statement()
	if err != nil {
		return fmt.Errorf("%w: build sign statement: %w", ErrInvalidProof, err)
	}
	return verifyZswapProof(verifier.sign, statement, claim.Proof)
}

// VerifyInput checks input's spend proof for segment.
func (verifier Verifier) VerifyInput(input Input, segment uint16) error {
	statement, err := input.Statement(segment)
	if err != nil {
		return fmt.Errorf("%w: build spend statement: %w", ErrInvalidProof, err)
	}
	return verifyZswapProof(verifier.spend, statement, input.Proof)
}

// VerifyOutput checks output's creation proof for segment.
func (verifier Verifier) VerifyOutput(output Output, segment uint16) error {
	if output.ContractAddress != nil && output.Ciphertext != nil {
		return ErrContractCiphertext
	}
	statement, err := output.Statement(segment)
	if err != nil {
		return fmt.Errorf("%w: build output statement: %w", ErrInvalidProof, err)
	}
	return verifyZswapProof(verifier.output, statement, output.Proof)
}

// VerifyOffer checks every proof and proof-independent rule and returns the
// offer's aggregate value-binding commitment.
func (verifier Verifier) VerifyOffer(
	offer Offer,
	segment uint16,
) (VerifiedOffer, error) {
	for index, input := range offer.Inputs {
		if err := verifier.VerifyInput(input, segment); err != nil {
			return VerifiedOffer{}, fmt.Errorf(
				"verify input %d: %w",
				index,
				err,
			)
		}
	}
	for index, output := range offer.Outputs {
		if err := verifier.VerifyOutput(output, segment); err != nil {
			return VerifiedOffer{}, fmt.Errorf(
				"verify output %d: %w",
				index,
				err,
			)
		}
	}
	for index, transient := range offer.Transients {
		if err := verifier.VerifyInput(transient.AsInput(), segment); err != nil {
			return VerifiedOffer{}, fmt.Errorf(
				"verify transient input %d: %w",
				index,
				err,
			)
		}
		if err := verifier.VerifyOutput(transient.AsOutput(), segment); err != nil {
			return VerifiedOffer{}, fmt.Errorf(
				"verify transient output %d: %w",
				index,
				err,
			)
		}
	}
	binding, err := offer.Validate(segment)
	if err != nil {
		return VerifiedOffer{}, err
	}
	return VerifiedOffer{
		offer:   cloneOffer(offer),
		segment: segment,
		binding: binding,
	}, nil
}

func loadBuiltInVerifier() (Verifier, error) {
	sign, err := loadVerifierKey("sign", signVerifierKeyBase64)
	if err != nil {
		return Verifier{}, err
	}
	spend, err := loadVerifierKey("spend", spendVerifierKeyBase64)
	if err != nil {
		return Verifier{}, err
	}
	output, err := loadVerifierKey("output", outputVerifierKeyBase64)
	if err != nil {
		return Verifier{}, err
	}
	return Verifier{sign: sign, spend: spend, output: output}, nil
}

func loadVerifierKey(name string, encoded string) (proof.Verifier, error) {
	tagged, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return proof.Verifier{}, fmt.Errorf(
			"decode ledger-8 Zswap %s verifier key: %w",
			name,
			err,
		)
	}
	payload, err := ledgerserialize.Untagged(tagged, verifierKeyTag)
	if err != nil {
		return proof.Verifier{}, fmt.Errorf(
			"decode ledger-8 Zswap %s verifier key: %w",
			name,
			err,
		)
	}
	reader := ledgerserialize.NewReader(payload)
	encodedLength, err := reader.ScaleBigInt(8)
	if err != nil {
		return proof.Verifier{}, fmt.Errorf(
			"decode ledger-8 Zswap %s verifier key length: %w",
			name,
			err,
		)
	}
	keyBytes, err := reader.Fixed(binary.LittleEndian.Uint64(encodedLength))
	if err != nil {
		return proof.Verifier{}, fmt.Errorf(
			"decode ledger-8 Zswap %s verifier key body: %w",
			name,
			err,
		)
	}
	if err := reader.Done(); err != nil {
		return proof.Verifier{}, fmt.Errorf(
			"decode ledger-8 Zswap %s verifier key: %w",
			name,
			err,
		)
	}
	verifier, err := proof.NewVerifier(keyBytes)
	if err != nil {
		return proof.Verifier{}, fmt.Errorf(
			"compile ledger-8 Zswap %s verifier key: %w",
			name,
			err,
		)
	}
	return verifier, nil
}

func verifyZswapProof(
	verifier proof.Verifier,
	statement []blsfr.Element,
	proofBytes []byte,
) error {
	valid, err := verifier.Verify(statement, proofBytes)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidProof, err)
	}
	if !valid {
		return ErrInvalidProof
	}
	return nil
}
