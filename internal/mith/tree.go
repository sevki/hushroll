// Package mith is an unaudited MPC-in-the-head experiment. It is deliberately
// separate from public admission. Do not use it with live credentials.
package mith

import (
	"crypto/sha512"
	"errors"
)

const MaxDepth = 20

type Digest = [48]byte
type Secret = [32]byte

// Witness uses leaf-first siblings and the least significant index bit first.
type Witness struct {
	Secret   Secret
	Index    uint32
	Siblings []Digest
}

var ErrInvalid = errors.New("mith: invalid membership input or proof")

func Leaf(s Secret) Digest {
	var b [33]byte
	copy(b[1:], s[:])
	return sha512.Sum384(b[:])
}

func Empty() Digest { return sha512.Sum384([]byte{2}) }

func parent(l, r Digest) Digest {
	var b [97]byte
	b[0] = 1
	copy(b[1:], l[:])
	copy(b[49:], r[:])
	return sha512.Sum384(b[:])
}

// Path derives a root and private authentication path from a complete snapshot.
// Callers pad vacant slots with Empty. The input is never modified.
func Path(leaves []Digest, index int) (Digest, []Digest, error) {
	n := len(leaves)
	if n < 2 || n > 1<<MaxDepth || n&(n-1) != 0 || index < 0 || index >= n {
		return Digest{}, nil, ErrInvalid
	}
	layer := append([]Digest(nil), leaves...)
	var siblings []Digest
	for len(layer) > 1 {
		siblings = append(siblings, layer[index^1])
		for i := 0; i < len(layer)/2; i++ {
			layer[i] = parent(layer[2*i], layer[2*i+1])
		}
		layer = layer[:len(layer)/2]
		index >>= 1
	}
	return layer[0], siblings, nil
}

func (w Witness) Root() (Digest, error) {
	d := len(w.Siblings)
	if d < 1 || d > MaxDepth || w.Index >= 1<<d {
		return Digest{}, ErrInvalid
	}
	x := Leaf(w.Secret)
	for i, s := range w.Siblings {
		// Select child order with a mask instead of a branch on the secret
		// index bit. mask is 0xff when x is the right child. The compiler
		// gives no constant-time guarantee, but no branch depends on the bit.
		mask := -byte(w.Index >> i & 1)
		var l, r Digest
		for j := range x {
			l[j] = x[j]&^mask | s[j]&mask
			r[j] = s[j]&^mask | x[j]&mask
		}
		x = parent(l, r)
	}
	return x, nil
}
