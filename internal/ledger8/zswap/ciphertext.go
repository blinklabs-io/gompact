// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package zswap

import (
	"errors"
	"fmt"
	"io"

	"github.com/blinklabs-io/gompact/internal/ledger8/coin"
	ledgercrypto "github.com/blinklabs-io/gompact/internal/ledger8/crypto"
	ledgerserialize "github.com/blinklabs-io/gompact/internal/ledger8/serialize"
	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

const CoinCiphertextFieldCount = coin.InfoFieldSize + 1

var ErrInvalidCoinCiphertext = errors.New("invalid ledger-8 coin ciphertext")

var coinCiphertextDomain = func() blsfr.Element {
	result, err := ledgercrypto.FieldFromLittleEndian(
		[]byte("midnight:zswap-ciphertext"),
	)
	if err != nil {
		panic("coin ciphertext domain must fit the BLS scalar field")
	}
	return result
}()

// CoinCiphertext is the fixed-size encrypted representation of shielded coin
// information.
type CoinCiphertext struct {
	challenge ledgercrypto.JubjubPoint
	elements  [CoinCiphertextFieldCount]blsfr.Element
}

// EncryptCoin encrypts info for publicKey.
func EncryptCoin(
	random io.Reader,
	info coin.Info,
	publicKey ledgercrypto.EncryptionPublicKey,
) (CoinCiphertext, error) {
	fields := info.FieldElements()
	ciphertext, err := publicKey.Encrypt(random, fields[:])
	if err != nil {
		return CoinCiphertext{}, fmt.Errorf("%w: %w", ErrInvalidCoinCiphertext, err)
	}
	return coinCiphertextFromFieldCiphertext(ciphertext)
}

func coinCiphertextFromFieldCiphertext(
	ciphertext ledgercrypto.FieldCiphertext,
) (CoinCiphertext, error) {
	elements := ciphertext.Elements()
	if len(elements) != CoinCiphertextFieldCount {
		return CoinCiphertext{}, fmt.Errorf(
			"%w: got %d fields, want %d",
			ErrInvalidCoinCiphertext,
			len(elements),
			CoinCiphertextFieldCount,
		)
	}
	result := CoinCiphertext{challenge: ciphertext.Challenge()}
	copy(result.elements[:], elements)
	return result, nil
}

// ParseCoinCiphertext decodes the canonical fixed-size wire representation.
func ParseCoinCiphertext(data []byte) (CoinCiphertext, error) {
	reader := ledgerserialize.NewReader(data)
	challengeBytes, err := reader.Fixed(ledgercrypto.JubjubEncodingSize)
	if err != nil {
		return CoinCiphertext{}, fmt.Errorf("%w: %w", ErrInvalidCoinCiphertext, err)
	}
	challenge, err := ledgercrypto.ParseJubjubPoint(challengeBytes)
	if err != nil {
		return CoinCiphertext{}, fmt.Errorf("%w: %w", ErrInvalidCoinCiphertext, err)
	}
	result := CoinCiphertext{challenge: challenge}
	for index := range result.elements {
		encoded, readErr := reader.ScaleBigInt(blsfr.Bytes)
		if readErr != nil {
			return CoinCiphertext{}, fmt.Errorf(
				"%w: field %d: %w",
				ErrInvalidCoinCiphertext,
				index,
				readErr,
			)
		}
		field, readErr := ledgercrypto.FieldFromLittleEndian(encoded)
		if readErr != nil {
			return CoinCiphertext{}, fmt.Errorf(
				"%w: field %d: %w",
				ErrInvalidCoinCiphertext,
				index,
				readErr,
			)
		}
		result.elements[index] = field
	}
	if err := reader.Done(); err != nil {
		return CoinCiphertext{}, fmt.Errorf("%w: %w", ErrInvalidCoinCiphertext, err)
	}
	return result, nil
}

// MarshalBinary returns the canonical fixed-size wire representation.
func (ciphertext CoinCiphertext) MarshalBinary() ([]byte, error) {
	var writer ledgerserialize.Writer
	challenge := ciphertext.challenge.Bytes()
	writer.Fixed(challenge[:])
	for index, field := range ciphertext.elements {
		if err := writer.ScaleBigInt(ledgercrypto.FieldLittleEndian(field)); err != nil {
			return nil, fmt.Errorf(
				"%w: field %d: %w",
				ErrInvalidCoinCiphertext,
				index,
				err,
			)
		}
	}
	return writer.BytesValue(), nil
}

// Decrypt authenticates and decodes the shielded coin information.
func (ciphertext CoinCiphertext) Decrypt(
	secretKey ledgercrypto.EncryptionSecretKey,
) (coin.Info, error) {
	fieldCiphertext, err := ledgercrypto.NewFieldCiphertext(
		ciphertext.challenge,
		ciphertext.elements[:],
	)
	if err != nil {
		return coin.Info{}, fmt.Errorf("%w: %w", ErrInvalidCoinCiphertext, err)
	}
	fields, err := secretKey.Decrypt(fieldCiphertext)
	if err != nil {
		return coin.Info{}, fmt.Errorf("%w: %w", ErrInvalidCoinCiphertext, err)
	}
	info, err := coin.InfoFromFieldElements(fields)
	if err != nil {
		return coin.Info{}, fmt.Errorf("%w: %w", ErrInvalidCoinCiphertext, err)
	}
	return info, nil
}

// Challenge returns the ephemeral subgroup point.
func (ciphertext CoinCiphertext) Challenge() ledgercrypto.JubjubPoint {
	return ciphertext.challenge
}

// Elements returns the encrypted field elements.
func (ciphertext CoinCiphertext) Elements() [CoinCiphertextFieldCount]blsfr.Element {
	return ciphertext.elements
}

// Binding returns the transient field commitment used as the ciphertext's
// Zswap proof binding input.
func (ciphertext CoinCiphertext) Binding() blsfr.Element {
	x, y, ok := ciphertext.challenge.Coordinates()
	if !ok {
		x = blsfr.Element{}
		y = blsfr.Element{}
	}
	opening := ledgercrypto.PoseidonHash(coinCiphertextDomain, x, y)
	preimage := [CoinCiphertextFieldCount + 1]blsfr.Element{opening}
	copy(preimage[1:], ciphertext.elements[:])
	return ledgercrypto.PoseidonHash(preimage[:]...)
}
