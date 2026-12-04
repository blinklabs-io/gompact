// Copyright 2026 Blink Labs Software
// SPDX-License-Identifier: Apache-2.0

package proof

import (
	"encoding/binary"
	"math/bits"
)

const blake2bBlockSize = 128

var blake2bIV = [8]uint64{
	0x6a09e667f3bcc908,
	0xbb67ae8584caa73b,
	0x3c6ef372fe94f82b,
	0xa54ff53a5f1d36f1,
	0x510e527fade682d1,
	0x9b05688c2b3e6c1f,
	0x1f83d9abfb41bd6b,
	0x5be0cd19137e2179,
}

var blake2bSigma = [12][16]uint8{
	{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
	{14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
	{11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
	{7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
	{9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
	{2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
	{12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
	{13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
	{6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
	{10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
	{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
	{14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
}

func blake2bPersonalizedSum512(data []byte, personal [16]byte) [64]byte {
	h := blake2bIV
	h[0] ^= 64 | 1<<16 | 1<<24
	h[6] ^= binary.LittleEndian.Uint64(personal[:8])
	h[7] ^= binary.LittleEndian.Uint64(personal[8:])

	var count [2]uint64
	for len(data) > blake2bBlockSize {
		var block [blake2bBlockSize]byte
		copy(block[:], data[:blake2bBlockSize])
		blake2bIncrement(&count, blake2bBlockSize)
		blake2bCompress(&h, count, false, block)
		data = data[blake2bBlockSize:]
	}
	var block [blake2bBlockSize]byte
	copy(block[:], data)
	blake2bIncrement(&count, uint64(len(data))) // #nosec G115 -- slice length is nonnegative
	blake2bCompress(&h, count, true, block)

	var result [64]byte
	for index, value := range h {
		binary.LittleEndian.PutUint64(result[index*8:], value)
	}
	return result
}

func blake2bIncrement(count *[2]uint64, value uint64) {
	previous := count[0]
	count[0] += value
	if count[0] < previous {
		count[1]++
	}
}

func blake2bCompress(
	h *[8]uint64,
	count [2]uint64,
	final bool,
	block [blake2bBlockSize]byte,
) {
	var message [16]uint64
	for index := range message {
		message[index] = binary.LittleEndian.Uint64(block[index*8:])
	}
	var state [16]uint64
	copy(state[:8], h[:])
	copy(state[8:], blake2bIV[:])
	state[12] ^= count[0]
	state[13] ^= count[1]
	if final {
		state[14] = ^state[14]
	}

	for _, sigma := range blake2bSigma {
		blake2bMix(&state, 0, 4, 8, 12, message[sigma[0]], message[sigma[1]])
		blake2bMix(&state, 1, 5, 9, 13, message[sigma[2]], message[sigma[3]])
		blake2bMix(&state, 2, 6, 10, 14, message[sigma[4]], message[sigma[5]])
		blake2bMix(&state, 3, 7, 11, 15, message[sigma[6]], message[sigma[7]])
		blake2bMix(&state, 0, 5, 10, 15, message[sigma[8]], message[sigma[9]])
		blake2bMix(&state, 1, 6, 11, 12, message[sigma[10]], message[sigma[11]])
		blake2bMix(&state, 2, 7, 8, 13, message[sigma[12]], message[sigma[13]])
		blake2bMix(&state, 3, 4, 9, 14, message[sigma[14]], message[sigma[15]])
	}
	for index := range h {
		h[index] ^= state[index] ^ state[index+8]
	}
}

func blake2bMix(
	state *[16]uint64,
	a, b, c, d int,
	x, y uint64,
) {
	state[a] += state[b] + x
	state[d] = bits.RotateLeft64(state[d]^state[a], -32)
	state[c] += state[d]
	state[b] = bits.RotateLeft64(state[b]^state[c], -24)
	state[a] += state[b] + y
	state[d] = bits.RotateLeft64(state[d]^state[a], -16)
	state[c] += state[d]
	state[b] = bits.RotateLeft64(state[b]^state[c], -63)
}
