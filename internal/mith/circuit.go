package mith

import (
	"crypto/sha3"
	"encoding/binary"
	"math/bits"
)

// A wire holds three XOR shares of 64 parallel bits. During verification,
// slots 0 and 1 are the challenged cyclic pair. Slot 2 is never needed.
type wire [3]uint64
type view struct {
	seed         [32]byte
	input, gates []byte
}

type circuit struct {
	views   [3]view
	salt    [32]byte
	tapes   [3][]byte
	replay  bool
	pos     int
	invalid bool
}

// wipe zeroes the buffers that hold witness shares. Go may still have copied
// them (stack growth, runtime moves), so this narrows exposure only.
func (c *circuit) wipe() {
	for i := range c.views {
		clear(c.views[i].seed[:])
		clear(c.views[i].input)
		clear(c.views[i].gates)
	}
	for i := range c.tapes {
		clear(c.tapes[i])
	}
}

func gateCount(d int) int {
	// SHA-384 message schedule, rounds, six output additions, then swaps.
	return (d+1)*(64*3+80*9+6) + 6*d
}

func (c *circuit) init(depth int) {
	size := gateCount(depth) * 8
	for i := range 3 {
		if c.replay && i == 2 {
			break
		}
		if !(c.replay && i == 1) {
			c.views[i].gates = make([]byte, size)
		}
		x := sha3.NewSHAKE256()
		x.Write([]byte(domain + "tape\x00"))
		x.Write(c.salt[:])
		x.Write(c.views[i].seed[:])
		c.tapes[i] = make([]byte, size)
		x.Read(c.tapes[i])
	}
}

func xor(a, b wire) wire { return wire{a[0] ^ b[0], a[1] ^ b[1], a[2] ^ b[2]} }

func pub(x uint64) wire { return wire{x, x, x} }

func sigma(x wire, a, b, d int) wire {
	for i, v := range x {
		x[i] = bits.RotateLeft64(v, -a) ^ bits.RotateLeft64(v, -b)
		if d < 0 {
			x[i] ^= v >> (-d)
		} else {
			x[i] ^= bits.RotateLeft64(v, -d)
		}
	}
	return x
}

// Each party uses its own and its successor's inputs and masks. XORing
// across the cycle includes every cross term once and cancels every mask.
func (c *circuit) masks() (m wire) {
	for i := range c.tapes {
		if c.replay && i == 2 {
			break
		}
		m[i] = binary.BigEndian.Uint64(c.tapes[i][c.pos:])
	}
	return wire{m[0] ^ m[1], m[1] ^ m[2], m[2] ^ m[0]}
}

func (c *circuit) record(z wire) wire {
	if c.replay {
		z[1] = binary.BigEndian.Uint64(c.views[1].gates[c.pos:])
	} else {
		binary.BigEndian.PutUint64(c.views[1].gates[c.pos:], z[1])
		binary.BigEndian.PutUint64(c.views[2].gates[c.pos:], z[2])
	}
	binary.BigEndian.PutUint64(c.views[0].gates[c.pos:], z[0])
	c.pos += 8
	return z
}

func (c *circuit) and(x, y wire) wire {
	z := c.masks()
	for i := range 3 {
		j := (i + 1) % 3
		z[i] ^= x[i]&y[i] ^ x[i]&y[j] ^ x[j]&y[i]
	}
	return c.record(z)
}

// Pack 63 one-bit AND outputs into a carry word. The carry out is
// x XOR ((x XOR y) AND (x XOR carryIn)). Bit zero is always zero.
// On replay all successor carry bits are supplied by the adjacent view.
func (c *circuit) add(x, y wire) wire {
	a := xor(x, y)
	m := c.masks()
	var carry wire
	parties := 3
	if c.replay {
		parties = 1
		carry[1] = binary.BigEndian.Uint64(c.views[1].gates[c.pos:])
		if carry[1]&1 != 0 {
			c.invalid = true
		}
	}
	for bit := uint64(1); bit != 1<<63; bit <<= 1 {
		for i := 0; i < parties; i++ {
			j := (i + 1) % 3
			b, bj := x[i]^carry[i], x[j]^carry[j]
			z := x[i] ^ m[i] ^ ((a[i] ^ a[j]) & b) ^ (a[i] & bj)
			carry[i] |= (z & bit) << 1
		}
	}
	return xor(a, c.record(carry))
}

// hash evaluates a single padded SHA-384 block. Both tree preimages fit.
func (c *circuit) hash(prefix byte, input []wire) (out [6]wire) {
	var w [80]wire
	w[0] = pub(uint64(prefix) << 56)
	for i, x := range input {
		for j, v := range x {
			w[i][j] |= v >> 8
			w[i+1][j] = v << 56
		}
	}
	w[len(input)] = xor(w[len(input)], pub(0x0080000000000000))
	w[15] = pub(uint64(1+8*len(input)) * 8)
	for i := 16; i < 80; i++ {
		u := sigma(w[i-15], 1, 8, -7)
		v := sigma(w[i-2], 19, 61, -6)
		w[i] = c.add(c.add(u, w[i-16]), c.add(v, w[i-7]))
	}
	var s [8]wire
	for i, v := range iv {
		s[i] = pub(v)
	}
	for i, k := range constants {
		a, b, cc, d, e, f, g, h := s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]
		ch := xor(g, c.and(e, xor(f, g)))
		maj := xor(a, c.and(xor(a, b), xor(a, cc)))
		t1 := c.add(c.add(h, sigma(e, 14, 18, 41)), c.add(ch, c.add(pub(k), w[i])))
		t2 := c.add(sigma(a, 28, 34, 39), maj)
		s = [8]wire{c.add(t1, t2), a, b, cc, c.add(d, t1), e, f, g}
	}
	for i := range out {
		out[i] = c.add(s[i], pub(iv[i]))
	}
	return out
}

func (c *circuit) run(depth int) (out [3]Digest) {
	c.init(depth)
	var secret [4]wire
	var index wire
	for j, v := range c.views {
		if c.replay && j == 2 {
			break
		}
		for k := range secret {
			secret[k][j] = binary.BigEndian.Uint64(v.input[k*8:])
		}
		index[j] = uint64(binary.BigEndian.Uint32(v.input[32:]))
	}
	x := c.hash(0, secret[:])
	for level := range depth {
		var pair [12]wire
		var dir wire
		for j := range dir {
			dir[j] = 0 - ((index[j] >> level) & 1)
		}
		for k := range x {
			var sibling wire
			for j, v := range c.views {
				if c.replay && j == 2 {
					break
				}
				sibling[j] = binary.BigEndian.Uint64(v.input[36+48*level+8*k:])
			}
			swap := c.and(dir, xor(x[k], sibling))
			pair[k] = xor(x[k], swap)
			pair[k+6] = xor(sibling, swap)
		}
		x = c.hash(1, pair[:])
	}
	for k, v := range x {
		for j := range out {
			binary.BigEndian.PutUint64(out[j][8*k:], v[j])
		}
	}
	if c.pos != 8*gateCount(depth) {
		panic("mith: gate count mismatch")
	}
	return out
}

// SHA-384 initial values and SHA-512 round constants from FIPS 180-4.
var iv = [8]uint64{0xcbbb9d5dc1059ed8, 0x629a292a367cd507, 0x9159015a3070dd17, 0x152fecd8f70e5939, 0x67332667ffc00b31, 0x8eb44a8768581511, 0xdb0c2e0d64f98fa7, 0x47b5481dbefa4fa4}
var constants = [80]uint64{
	0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 0xe9b5dba58189dbbc,
	0x3956c25bf348b538, 0x59f111f1b605d019, 0x923f82a4af194f9b, 0xab1c5ed5da6d8118,
	0xd807aa98a3030242, 0x12835b0145706fbe, 0x243185be4ee4b28c, 0x550c7dc3d5ffb4e2,
	0x72be5d74f27b896f, 0x80deb1fe3b1696b1, 0x9bdc06a725c71235, 0xc19bf174cf692694,
	0xe49b69c19ef14ad2, 0xefbe4786384f25e3, 0x0fc19dc68b8cd5b5, 0x240ca1cc77ac9c65,
	0x2de92c6f592b0275, 0x4a7484aa6ea6e483, 0x5cb0a9dcbd41fbd4, 0x76f988da831153b5,
	0x983e5152ee66dfab, 0xa831c66d2db43210, 0xb00327c898fb213f, 0xbf597fc7beef0ee4,
	0xc6e00bf33da88fc2, 0xd5a79147930aa725, 0x06ca6351e003826f, 0x142929670a0e6e70,
	0x27b70a8546d22ffc, 0x2e1b21385c26c926, 0x4d2c6dfc5ac42aed, 0x53380d139d95b3df,
	0x650a73548baf63de, 0x766a0abb3c77b2a8, 0x81c2c92e47edaee6, 0x92722c851482353b,
	0xa2bfe8a14cf10364, 0xa81a664bbc423001, 0xc24b8b70d0f89791, 0xc76c51a30654be30,
	0xd192e819d6ef5218, 0xd69906245565a910, 0xf40e35855771202a, 0x106aa07032bbd1b8,
	0x19a4c116b8d2d0c8, 0x1e376c085141ab53, 0x2748774cdf8eeb99, 0x34b0bcb5e19b48a8,
	0x391c0cb3c5c95a63, 0x4ed8aa4ae3418acb, 0x5b9cca4f7763e373, 0x682e6ff3d6b2b8a3,
	0x748f82ee5defb2fc, 0x78a5636f43172f60, 0x84c87814a1f0ab72, 0x8cc702081a6439ec,
	0x90befffa23631e28, 0xa4506cebde82bde9, 0xbef9a3f7b2c67915, 0xc67178f2e372532b,
	0xca273eceea26619c, 0xd186b8c721c0c207, 0xeada7dd6cde0eb1e, 0xf57d4f7fee6ed178,
	0x06f067aa72176fba, 0x0a637dc5a2c898a6, 0x113f9804bef90dae, 0x1b710b35131c471b,
	0x28db77f523047d84, 0x32caab7b40c72493, 0x3c9ebe0a15c9bebc, 0x431d67c49c100d4c,
	0x4cc5d4becb3e42b6, 0x597f299cfc657e2a, 0x5fcb6fab3ad6faec, 0x6c44198c4a475817,
}
