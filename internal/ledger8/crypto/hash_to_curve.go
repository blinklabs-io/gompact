// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"math/big"

	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
	jubjub "github.com/consensys/gnark-crypto/ecc/bls12-381/twistededwards"
)

type jubjubMapParameters struct {
	z     blsfr.Element
	a     blsfr.Element
	b     blsfr.Element
	c1    blsfr.Element
	c2    blsfr.Element
	c3    blsfr.Element
	c4    blsfr.Element
	montJ blsfr.Element
	montK blsfr.Element
}

var jubjubMap = newJubjubMapParameters()

func newJubjubMapParameters() jubjubMapParameters {
	result := jubjubMapParameters{
		z: fieldElement(
			0xfffffffeffffffff,
			0x53bda402fffe5bfe,
			0x3339d80809a1d805,
			0x73eda753299d7d48,
		),
		a: fieldElement(
			0xc50d34dcd4c20942,
			0x20535e745e639334,
			0x976220a0378a2328,
			0x739e8acf6e7266e8,
		),
		b: fieldElement(
			0x7120c33b4c6628e1,
			0xbbf51483ff8366ac,
			0xf4c60001b55614b0,
			0x6ae5ca3c3f667667,
		),
		montJ: blsfr.NewElement(0xa002),
		montK: fieldElement(
			0xfffffffeffff5ffd,
			0x53bda402fffe5bfe,
			0x3339d80809a1d805,
			0x73eda753299d7d48,
		),
	}
	result.c1 = result.weierstrass(&result.z)
	var twoInverse blsfr.Element
	twoInverse.Inverse(new(blsfr.Element).SetUint64(2))
	result.c2.Mul(&result.z, &twoInverse).Neg(&result.c2)

	var zSquared, denominator, value blsfr.Element
	zSquared.Square(&result.z)
	denominator.Mul(&zSquared, new(blsfr.Element).SetUint64(3))
	value.Mul(&result.a, new(blsfr.Element).SetUint64(4))
	denominator.Add(&denominator, &value)
	value.Mul(&result.c1, &denominator).Neg(&value)
	if result.c3.Sqrt(&value) == nil {
		panic("invalid static Jubjub SVDW parameters")
	}
	if fieldIsOdd(&result.c3) {
		result.c3.Neg(&result.c3)
	}
	value.Mul(&result.c1, new(blsfr.Element).SetUint64(4)).Neg(&value)
	denominator.Inverse(&denominator)
	result.c4.Mul(&value, &denominator)
	return result
}

func (parameters *jubjubMapParameters) weierstrass(
	x *blsfr.Element,
) blsfr.Element {
	var result, square blsfr.Element
	square.Square(x)
	result.Add(&square, &parameters.a).Mul(&result, x)
	result.Add(&result, &parameters.b)
	return result
}

func fieldIsOdd(value *blsfr.Element) bool {
	encoded := value.Bytes()
	return encoded[len(encoded)-1]&1 != 0
}

func mapToJubjub(value *blsfr.Element) JubjubPoint {
	var tv1, tv2, tv3, tv4 blsfr.Element
	tv1.Square(value).Mul(&tv1, &jubjubMap.c1)
	tv2.SetOne().Add(&tv2, &tv1)
	tv1.Sub(new(blsfr.Element).SetOne(), &tv1)
	tv3.Mul(&tv1, &tv2)
	if !tv3.IsZero() {
		tv3.Inverse(&tv3)
	}
	tv4.Mul(value, &tv1).Mul(&tv4, &tv3).Mul(&tv4, &jubjubMap.c3)

	var x1, x2, x3 blsfr.Element
	x1.Sub(&jubjubMap.c2, &tv4)
	x2.Add(&jubjubMap.c2, &tv4)
	x3.Square(&tv2).Mul(&x3, &tv3)
	x3.Square(&x3).Mul(&x3, &jubjubMap.c4).Add(&x3, &jubjubMap.z)
	x := x3
	gx1 := jubjubMap.weierstrass(&x1)
	gx2 := jubjubMap.weierstrass(&x2)
	if gx1.Legendre() >= 0 {
		x = x1
	} else if gx2.Legendre() >= 0 {
		x = x2
	}
	var y blsfr.Element
	gx := jubjubMap.weierstrass(&x)
	if y.Sqrt(&gx) == nil {
		panic("Jubjub SVDW map produced a non-square")
	}
	if fieldIsOdd(value) != fieldIsOdd(&y) {
		y.Neg(&y)
	}

	var montX, montY, threeInverse blsfr.Element
	threeInverse.Inverse(new(blsfr.Element).SetUint64(3))
	montX.Mul(&x, &jubjubMap.montK)
	tv1.Mul(&jubjubMap.montJ, &threeInverse)
	montX.Sub(&montX, &tv1)
	montY.Mul(&y, &jubjubMap.montK)

	tv1.SetOne().Add(&tv1, &montX)
	tv2.Mul(&tv1, &montY)
	if !tv2.IsZero() {
		tv2.Inverse(&tv2)
	}
	var edwardsX, edwardsY blsfr.Element
	edwardsX.Mul(&tv2, &tv1).Mul(&edwardsX, &montX)
	edwardsY.Mul(&tv2, &montY)
	tv1.Sub(&montX, new(blsfr.Element).SetOne())
	edwardsY.Mul(&edwardsY, &tv1)
	if tv2.IsZero() {
		edwardsY.SetOne()
	}

	point := jubjub.PointAffine{X: edwardsX, Y: edwardsY}
	if !point.IsOnCurve() {
		panic("Jubjub SVDW map produced an off-curve point")
	}
	point.ScalarMultiplication(&point, big.NewInt(8))
	return JubjubPoint{point: point}
}

// HashToJubjub derives a Jubjub subgroup point using Midnight's unbounded
// Poseidon sponge and SVDW map.
func HashToJubjub(inputs []blsfr.Element) JubjubPoint {
	var sponge PoseidonSponge
	sponge.Absorb(inputs...)
	firstInput := sponge.Squeeze()
	secondInput := sponge.Squeeze()
	first := mapToJubjub(&firstInput)
	second := mapToJubjub(&secondInput)
	return first.Add(second)
}
