package mith

import (
	"bytes"
	"crypto/rand"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/binary"

	"sevki.org/hushroll"
)

// This is a classical ZKBoo-style measurement baseline, not a claimed
// post-quantum parameter set. No wire input can reduce the round count.
//
// Soundness: a cheating prover survives each repetition with probability at
// most 2/3, so 219 repetitions give (2/3)^219 ~ 2^-128 against a classical
// adversary that grinds the Fiat-Shamir challenges. A quantum search over the
// transcript is expected to roughly halve that exponent (about 2^-64), and the
// concrete quantum loss of this transform has not been analysed. Do not treat
// either figure as a security level for deployment.
const rounds = 219
const domain = "hushroll/mith/experimental-1\x00"

type Context struct {
	Registry  [32]byte
	Depth     int
	Statement hushroll.Statement
}

func (ctx Context) transcript(salt [32]byte) *sha3.SHAKE {
	h := sha3.NewSHAKE256()
	h.Write([]byte(domain + "challenge\x00"))
	h.Write(salt[:])
	h.Write(ctx.Registry[:])
	h.Write([]byte{byte(ctx.Depth), rounds})
	d := ctx.Statement.Digest()
	h.Write(d[:])
	return h
}

func commit(salt [32]byte, round, party int, v view) (out Digest) {
	h := sha512.New384()
	h.Write([]byte(domain + "view\x00"))
	h.Write(salt[:])
	h.Write([]byte{byte(round), byte(party)})
	h.Write(v.seed[:])
	h.Write(v.input)
	h.Write(v.gates)
	h.Sum(out[:0])
	return out
}

func challenges(h *sha3.SHAKE) (out [rounds]byte) {
	var b [1]byte
	for i := range out {
		for {
			h.Read(b[:])
			if b[0] < 255 {
				out[i] = b[0] % 3
				break
			}
		}
	}
	return out
}

func combine(a, b, c Digest) Digest {
	for i := range a {
		a[i] ^= b[i] ^ c[i]
	}
	return a
}

// Each record opens two adjacent inputs and tapes, includes the successor's
// nonlinear gate outputs and commits to the unopened party. The first view
// is reconstructed. Fields have fixed widths determined by the trusted depth.
func ProofSize(depth int) int {
	if depth < 1 || depth > MaxDepth {
		return 0
	}
	return 32 + rounds*(1+48+2*(32+36+48*depth)+gateCount(depth)*8)
}

func simulate(salt, seed [32]byte, w Witness) (*circuit, [3]Digest) {
	x := sha3.NewSHAKE256()
	x.Write([]byte(domain + "simulation\x00"))
	x.Write(salt[:])
	x.Write(seed[:])
	c := &circuit{salt: salt}
	for i := range c.views {
		v := &c.views[i]
		x.Read(v.seed[:])
		v.input = make([]byte, 36+48*len(w.Siblings))
		if i != 2 {
			x.Read(v.input)
			continue
		}
		copy(v.input, w.Secret[:])
		binary.BigEndian.PutUint32(v.input[32:], w.Index)
		for j, s := range w.Siblings {
			copy(v.input[36+j*48:], s[:])
		}
		for j := range v.input {
			v.input[j] ^= c.views[0].input[j] ^ c.views[1].input[j]
		}
	}
	return c, c.run(len(w.Siblings))
}

func absorb(h *sha3.SHAKE, cs, outputs [3]Digest) {
	for i := range 3 {
		h.Write(cs[i][:])
		h.Write(outputs[i][:])
	}
}

// roundSeeds derives every repetition seed from fresh randomness, the witness
// and the statement. If the system RNG ever repeats (a restored VM or WASM
// snapshot, a faulty browser source), two proofs for different statements
// still get independent seeds, so no round is answered under two challenges
// with the same views. Repeating the same statement and witness with a
// repeated RNG output yields an identical proof, which reveals nothing new.
func (ctx Context) roundSeeds(w Witness) ([32]byte, [rounds][32]byte) {
	var fresh [32]byte
	rand.Read(fresh[:])
	defer clear(fresh[:])
	return ctx.seedsFrom(fresh, w)
}

// seedsFrom also derives the per-proof salt, which is published with the proof.
func (ctx Context) seedsFrom(fresh [32]byte, w Witness) (salt [32]byte, seeds [rounds][32]byte) {
	h := sha3.NewSHAKE256()
	h.Write([]byte(domain + "seed\x00"))
	h.Write(fresh[:])
	h.Write(ctx.Registry[:])
	h.Write([]byte{byte(ctx.Depth)})
	d := ctx.Statement.Digest()
	h.Write(d[:])
	h.Write(w.Secret[:])
	h.Write(binary.BigEndian.AppendUint32(nil, w.Index))
	for _, s := range w.Siblings {
		h.Write(s[:])
	}
	h.Read(salt[:])
	for r := range seeds {
		h.Read(seeds[r][:])
	}
	return salt, seeds
}

// Prove uses two passes so the prover need not retain three complete views
// for every repetition. Round seeds must never be exposed or reused.
func Prove(ctx Context, w Witness) ([]byte, error) {
	root, err := w.Root()
	if err != nil || len(w.Siblings) != ctx.Depth || root != ctx.Statement.Root {
		return nil, ErrInvalid
	}
	salt, seeds := ctx.roundSeeds(w)
	defer clear(seeds[:])
	var commits [rounds][3]Digest
	h := ctx.transcript(salt)
	for r := range rounds {
		c, outputs := simulate(salt, seeds[r], w)
		if combine(outputs[0], outputs[1], outputs[2]) != root {
			c.wipe()
			return nil, ErrInvalid
		}
		for j, v := range c.views {
			commits[r][j] = commit(salt, r, j, v)
		}
		c.wipe()
		absorb(h, commits[r], outputs)
	}
	proof := make([]byte, 0, ProofSize(ctx.Depth))
	proof = append(proof, salt[:]...)
	for r, e := range challenges(h) {
		c, _ := simulate(salt, seeds[r], w)
		proof = append(proof, e)
		proof = append(proof, commits[r][(e+2)%3][:]...)
		for _, i := range []byte{e, (e + 1) % 3} {
			proof = append(proof, c.views[i].seed[:]...)
			proof = append(proof, c.views[i].input...)
		}
		proof = append(proof, c.views[(e+1)%3].gates...)
		c.wipe()
	}
	return proof, nil
}

// Verify checks the experimental transcript only. The caller selects the
// registry, epoch, current root and depth, and reconstructs the statement.
func Verify(ctx Context, proof []byte) error {
	size := ProofSize(ctx.Depth)
	if size == 0 || len(proof) != size {
		return ErrInvalid
	}
	take := func(n int) []byte { b := proof[:n:n]; proof = proof[n:]; return b }
	var salt [32]byte
	copy(salt[:], take(32))
	h := ctx.transcript(salt)
	var got [rounds]byte
	for r := range rounds {
		e := int(take(1)[0])
		if e > 2 {
			return ErrInvalid
		}
		got[r] = byte(e)
		var cs, outputs [3]Digest
		hidden := (e + 2) % 3
		copy(cs[hidden][:], take(48))
		c := circuit{replay: true, salt: salt}
		for j := range 2 {
			copy(c.views[j].seed[:], take(32))
			c.views[j].input = take(36 + 48*ctx.Depth)
		}
		c.views[1].gates = take(8 * gateCount(ctx.Depth))
		pair := c.run(ctx.Depth)
		if c.invalid {
			return ErrInvalid
		}
		for j := range 2 {
			i := (e + j) % 3
			cs[i] = commit(salt, r, i, c.views[j])
			outputs[i] = pair[j]
		}
		outputs[hidden] = combine(ctx.Statement.Root, pair[0], pair[1])
		absorb(h, cs, outputs)
	}
	want := challenges(h)
	if !bytes.Equal(got[:], want[:]) {
		return ErrInvalid
	}
	return nil
}
