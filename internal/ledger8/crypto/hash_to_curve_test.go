// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package crypto

import (
	"encoding/hex"
	"testing"

	blsfr "github.com/consensys/gnark-crypto/ecc/bls12-381/fr"
)

func fieldHexLittleEndian(value blsfr.Element) string {
	bigEndian := value.Bytes()
	var littleEndian [blsfr.Bytes]byte
	for index := range bigEndian {
		littleEndian[index] = bigEndian[len(bigEndian)-1-index]
	}
	return hex.EncodeToString(littleEndian[:])
}

func TestHashToJubjubRustVectors(t *testing.T) {
	testCases := []struct {
		name   string
		inputs []blsfr.Element
		first  string
		second string
		third  string
		point  string
	}{
		{
			name:   "empty",
			first:  "4efa1512cea395aa9ffeea70c284e5645aba0fb49f022c1090a22cf1ef08125c",
			second: "a573b5758822f331c6054fef37fd1d384130d51ee601f796287f08d00ff88208",
			third:  "fb990f731790decb291eee6be2932b1171423aaecaa8ead805073286ad6c8000",
			point:  "f433b5edde2eef4f5dd18a84ad1be1be3fa43e6220feef2a7a95016a74d1c7bc",
		},
		{
			name:   "zero",
			inputs: []blsfr.Element{blsfr.NewElement(0)},
			first:  "f379592d9d1e4da44f8d6e40a5a7f1596344c8579da5beeb8a3b2a0680d6e327",
			second: "39399c05b4e35d3193475c08f154024b6b9f34dc794545316f1ed19f0c9da852",
			third:  "6bad89b1a3abca3b3e25dbe690228ce9a886a8f6e9b019fef94623c114787634",
			point:  "6af16ad78a2eb492a9401e4742aae5760c6671bf2324fbb02750c1b5704f1fb9",
		},
		{
			name:   "one",
			inputs: []blsfr.Element{blsfr.NewElement(1)},
			first:  "ff373dbd87450877900da07add8dc3cfb251225419be5c7de4443506e740160c",
			second: "78f911a46bd4d48f7e3f810f763010c9d75396f1f46e5b2e12fc973531e4c45f",
			third:  "c3b8bf689500ec9abb26c43e6d34c08bd184d02d920ac99db9ec44f312d3cd57",
			point:  "11a9c750946c5c776cf9c8761b36efde1169edcc29d1c6d7b95582dc9672b0cb",
		},
		{
			name: "three",
			inputs: []blsfr.Element{
				blsfr.NewElement(1),
				blsfr.NewElement(2),
				blsfr.NewElement(3),
			},
			first:  "b54ccfe957da6f27574e20e9a62c0850781e7a9a3998b4e4b6cdabd4d8951b60",
			second: "89f3affdc32e2d82b1ca71180326c6b8212b51e2b7a4e642be253fff43cf444b",
			third:  "515d524d113c0310ecd6114fa887c16d6326a3664e660897151e6b893aabf419",
			point:  "05e61335fedebb1199add82b6f7323d38c7b37ee81fbc7c637e7e8fe9936b956",
		},
		{
			name: "five",
			inputs: []blsfr.Element{
				blsfr.NewElement(1),
				blsfr.NewElement(2),
				blsfr.NewElement(3),
				blsfr.NewElement(4),
				blsfr.NewElement(5),
			},
			first:  "92cd5a26fea06e0110c509489fa858a9a62edf70c44f68a047e4bb48379a994e",
			second: "0ce228c1617c6a28423f6d99b624f5645448860c66d6e421487865cd2419384f",
			third:  "3f0e3de4659108d9ac21706a2a3e28ff8c701dd1b2f3154424004a62cf92ac03",
			point:  "14fba9c8e00002da223df7a1f38c82567667bda22d53f511596356e835db8eb6",
		},
	}
	for _, testCase := range testCases {
		t.Run(testCase.name, func(t *testing.T) {
			var sponge PoseidonSponge
			if len(testCase.inputs) > 0 {
				sponge.Absorb(testCase.inputs...)
			}
			if got := fieldHexLittleEndian(sponge.Squeeze()); got != testCase.first {
				t.Fatalf("first squeeze = %s, want %s", got, testCase.first)
			}
			if got := fieldHexLittleEndian(sponge.Squeeze()); got != testCase.second {
				t.Fatalf("second squeeze = %s, want %s", got, testCase.second)
			}
			if got := fieldHexLittleEndian(sponge.Squeeze()); got != testCase.third {
				t.Fatalf("third squeeze = %s, want %s", got, testCase.third)
			}
			point := HashToJubjub(testCase.inputs)
			encoded := point.Bytes()
			if got := hex.EncodeToString(encoded[:]); got != testCase.point {
				t.Fatalf("point = %s, want %s", got, testCase.point)
			}
			if point.IsIdentity() {
				t.Fatal("derived point is the identity")
			}
		})
	}
}
