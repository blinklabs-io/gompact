// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"errors"
	"fmt"
	"io"

	ledgerserialize "github.com/blinklabs-io/gompact/internal/ledger8/serialize"
	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

var ErrInvalidPedersen = errors.New("invalid ledger-8 Pedersen encoding")

// Pedersen is a homomorphic commitment in Midnight's embedded subgroup. Its
// zero value is the additive identity.
type Pedersen struct {
	point JubjubPoint
}

// ParsePedersen decodes a compressed Pedersen commitment.
func ParsePedersen(data []byte) (Pedersen, error) {
	point, err := ParseJubjubPoint(data)
	if err != nil {
		return Pedersen{}, fmt.Errorf("%w: %w", ErrInvalidPedersen, err)
	}
	return Pedersen{point: point}, nil
}

// PedersenBlinding returns the generator-only commitment g^randomness.
func PedersenBlinding(randomness JubjubScalar) Pedersen {
	return Pedersen{point: JubjubGenerator().ScalarMul(randomness)}
}

// CommitPedersen returns g^randomness H(typeFields)^value.
func CommitPedersen(
	typeFields []blsfr.Element,
	value JubjubScalar,
	randomness JubjubScalar,
) Pedersen {
	result := JubjubGenerator().ScalarMul(randomness)
	typedValue := HashToJubjub(typeFields).ScalarMul(value)
	return Pedersen{point: result.Add(typedValue)}
}

// Bytes returns the compressed commitment encoding.
func (commitment Pedersen) Bytes() [JubjubEncodingSize]byte {
	return commitment.point.Bytes()
}

// Point returns the underlying subgroup point.
func (commitment Pedersen) Point() JubjubPoint {
	return commitment.point
}

// Add returns the homomorphic sum of two commitments.
func (commitment Pedersen) Add(other Pedersen) Pedersen {
	return Pedersen{point: commitment.point.Add(other.point)}
}

// Neg returns the additive inverse of commitment.
func (commitment Pedersen) Neg() Pedersen {
	return Pedersen{point: commitment.point.Neg()}
}

// Sub returns commitment minus other.
func (commitment Pedersen) Sub(other Pedersen) Pedersen {
	return commitment.Add(other.Neg())
}

// PureGeneratorPedersen proves that a binding commitment contains only a
// known multiple of the primary generator.
type PureGeneratorPedersen struct {
	commitment Pedersen
	target     JubjubPoint
	reply      JubjubScalar
}

// NewPureGeneratorPedersen constructs a binding proof. random must provide
// cryptographically secure entropy for a fresh non-zero nonce.
func NewPureGeneratorPedersen(
	random io.Reader,
	witness JubjubScalar,
	challengePreimage []byte,
) (PureGeneratorPedersen, error) {
	nonce, err := randomJubjubScalar(random)
	if err != nil {
		return PureGeneratorPedersen{}, fmt.Errorf(
			"sample Pedersen nonce: %w",
			err,
		)
	}
	return newPureGeneratorPedersen(witness, nonce, challengePreimage), nil
}

func newPureGeneratorPedersen(
	witness JubjubScalar,
	nonce JubjubScalar,
	challengePreimage []byte,
) PureGeneratorPedersen {
	commitment := PedersenBlinding(witness)
	target := JubjubGenerator().ScalarMul(nonce)
	challenge := pedersenChallenge(commitment, target, challengePreimage)
	reply := nonce.Add(challenge.Mul(witness))
	return PureGeneratorPedersen{
		commitment: commitment,
		target:     target,
		reply:      reply,
	}
}

func randomJubjubScalar(random io.Reader) (JubjubScalar, error) {
	if random == nil {
		return JubjubScalar{}, errors.New("nil entropy source")
	}
	for {
		var encoded [JubjubEncodingSize]byte
		if _, err := io.ReadFull(random, encoded[:]); err != nil {
			return JubjubScalar{}, err
		}
		result, err := ParseJubjubScalar(encoded[:])
		if err == nil && result != (JubjubScalar{}) {
			return result, nil
		}
	}
}

// ParsePureGeneratorPedersen decodes a binding proof.
func ParsePureGeneratorPedersen(data []byte) (PureGeneratorPedersen, error) {
	reader := ledgerserialize.NewReader(data)
	commitmentBytes, err := reader.Fixed(JubjubEncodingSize)
	if err != nil {
		return PureGeneratorPedersen{}, fmt.Errorf("%w: %w", ErrInvalidPedersen, err)
	}
	targetBytes, err := reader.Fixed(JubjubEncodingSize)
	if err != nil {
		return PureGeneratorPedersen{}, fmt.Errorf("%w: %w", ErrInvalidPedersen, err)
	}
	replyBytes, err := reader.ScaleBigInt(JubjubEncodingSize)
	if err != nil {
		return PureGeneratorPedersen{}, fmt.Errorf("%w: %w", ErrInvalidPedersen, err)
	}
	if err := reader.Done(); err != nil {
		return PureGeneratorPedersen{}, fmt.Errorf("%w: %w", ErrInvalidPedersen, err)
	}
	commitment, err := ParsePedersen(commitmentBytes)
	if err != nil {
		return PureGeneratorPedersen{}, err
	}
	target, err := ParseJubjubPoint(targetBytes)
	if err != nil {
		return PureGeneratorPedersen{}, fmt.Errorf("%w: %w", ErrInvalidPedersen, err)
	}
	reply, err := ParseJubjubScalar(replyBytes)
	if err != nil {
		return PureGeneratorPedersen{}, fmt.Errorf("%w: %w", ErrInvalidPedersen, err)
	}
	return PureGeneratorPedersen{
		commitment: commitment,
		target:     target,
		reply:      reply,
	}, nil
}

// Bytes returns the canonical binding-proof encoding.
func (proof PureGeneratorPedersen) Bytes() []byte {
	var writer ledgerserialize.Writer
	commitment := proof.commitment.Bytes()
	target := proof.target.Bytes()
	reply := proof.reply.Bytes()
	writer.Fixed(commitment[:])
	writer.Fixed(target[:])
	if err := writer.ScaleBigInt(reply[:]); err != nil {
		panic("Jubjub scalar must fit the ledger SCALE encoding")
	}
	return writer.BytesValue()
}

// Commitment returns the proof's underlying generator-only commitment.
func (proof PureGeneratorPedersen) Commitment() Pedersen {
	return proof.commitment
}

// Valid verifies the proof against challengePreimage.
func (proof PureGeneratorPedersen) Valid(challengePreimage []byte) bool {
	left := JubjubGenerator().ScalarMul(proof.reply)
	challenge := pedersenChallenge(
		proof.commitment,
		proof.target,
		challengePreimage,
	)
	right := proof.target.Add(proof.commitment.point.ScalarMul(challenge))
	return left.Equal(right)
}

func pedersenChallenge(
	commitment Pedersen,
	target JubjubPoint,
	challengePreimage []byte,
) JubjubScalar {
	commitmentBytes := commitment.Bytes()
	targetBytes := target.Bytes()
	data := make([]byte, 0, len(commitmentBytes)+len(targetBytes)+len(challengePreimage))
	data = append(data, commitmentBytes[:]...)
	data = append(data, targetBytes[:]...)
	data = append(data, challengePreimage...)
	var domain [PersistentHashSize]byte
	copy(domain[:], "midnight:schnorr_challenge\x00\x00\x00\x00\x00\x00")
	hash := PersistentCommit(BinaryBytes(data), domain)
	var wide [64]byte
	copy(wide[:], hash[:])
	return JubjubScalarFromUniform(wide)
}
