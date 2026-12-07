package mith

import (
	"bytes"
	"crypto/rand"
	"crypto/sha512"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"sevki.org/hushroll"
)

func fixture(t testing.TB) (Context, Witness) {
	t.Helper()
	var w Witness
	for i := range w.Secret {
		w.Secret[i] = byte(i)
	}
	w.Index = 1
	root, path, err := Path([]Digest{Empty(), Leaf(w.Secret), Empty(), Empty()}, 1)
	if err != nil {
		t.Fatal(err)
	}
	w.Siblings = path
	s := hushroll.Statement{Root: root, Epoch: 7, Envelope: sha512.Sum384([]byte("example"))}
	for i := range s.Inbox {
		s.Inbox[i] = 0x11
		s.Nonce[i] = 0x22
	}
	return Context{Depth: 2, Statement: s}, w
}

func TestVector(t *testing.T) {
	ctx, w := fixture(t)
	if fmt.Sprintf("%x", Leaf(w.Secret)) != "b6e321d2197b89bac97527e2a02c8767ba3728e25ee1bae1c6c0931a4f30f9df5236ceefec2f20e7b61a36462328f833" ||
		fmt.Sprintf("%x", ctx.Statement.Root) != "dd05298b71f2efcf3a9d1d74a0013e04a2f998b3156de4c16f1edac9571e70c4802e72bbf23f1d21d4efede708a67633" ||
		fmt.Sprintf("%x", ctx.Statement.Digest()) != "2ab0cbd849c33a7d36cfc8ca163ddeb727032bd6e363ba8f60d0f0fcede9830880c4519e32874c9093be22cb18e578a8" {
		t.Fatal("reference vector mismatch")
	}
}

func TestCircuit(t *testing.T) {
	for depth := 1; depth <= 4; depth++ {
		leaves := make([]Digest, 1<<depth)
		secrets := make([]Secret, len(leaves))
		for i := range leaves {
			rand.Read(secrets[i][:])
			leaves[i] = Leaf(secrets[i])
		}
		var expected Digest
		for i := range leaves {
			root, path, err := Path(leaves, i)
			if err != nil || i > 0 && expected != root {
				t.Fatal("inconsistent tree")
			}
			expected = root
			w := Witness{secrets[i], uint32(i), path}
			var seed [32]byte
			rand.Read(seed[:])
			var salt [32]byte
			rand.Read(salt[:])
			c, y := simulate(salt, seed, w)
			if combine(y[0], y[1], y[2]) != root {
				t.Fatalf("depth %d index %d", depth, i)
			}
			for j := range 3 {
				r := circuit{replay: true, salt: salt}
				r.views[0], r.views[1] = c.views[j], c.views[(j+1)%3]
				out := r.run(depth)
				if out[0] != y[j] || out[1] != y[(j+1)%3] || !bytes.Equal(r.views[0].gates, c.views[j].gates) {
					t.Fatal("cyclic opening mismatch")
				}
			}
		}
	}
}

func TestProof(t *testing.T) {
	ctx, w := fixture(t)
	p, err := Prove(ctx, w)
	if err != nil {
		t.Fatal(err)
	}
	if len(p) != ProofSize(ctx.Depth) || Verify(ctx, p) != nil {
		t.Fatal("rejected honest proof")
	}
	t.Logf("depth %d: %d bytes", ctx.Depth, len(p))
	if hushroll.Verify(ctx.Statement, p) != hushroll.ErrUnavailable {
		t.Fatal("public admission enabled")
	}
	if testing.Short() {
		return
	}
	q, err := Prove(ctx, w)
	if err != nil || bytes.Equal(p, q) || Verify(ctx, q) != nil {
		t.Fatal("fresh proof failed")
	}
	for _, mutate := range []func(*Context){
		func(c *Context) { c.Registry[0]++ }, func(c *Context) { c.Statement.Root[0]++ },
		func(c *Context) { c.Statement.Epoch++ }, func(c *Context) { c.Statement.Nonce[0]++ },
		func(c *Context) { c.Statement.Envelope[0]++ }, func(c *Context) { c.Statement.Inbox[0]++ },
		func(c *Context) { c.Depth++ },
	} {
		other := ctx
		mutate(&other)
		if Verify(other, p) == nil {
			t.Fatal("accepted substituted context")
		}
	}
	// Layout: 32-byte salt, then per round a challenge byte, the hidden
	// commitment, two (seed, input share) pairs and the gate transcript.
	input := 36 + 48*ctx.Depth
	rec := 32
	seed0 := rec + 1 + 48
	field := []int{0, 31, rec, rec + 1, seed0, seed0 + 32, seed0 + 32 + input,
		seed0 + 64 + input, seed0 + 64 + 2*input - 1, seed0 + 2*(32+input), len(p) - 1}
	for _, i := range field {
		p[i] ^= 1
		if Verify(ctx, p) == nil {
			t.Fatalf("accepted mutation at %d", i)
		}
		p[i] ^= 1
	}
	for _, bad := range [][]byte{nil, p[:len(p)-1], append(p, 0)} {
		if Verify(ctx, bad) == nil {
			t.Fatal("accepted wrong length")
		}
	}
	p[32] = 3 // first round's challenge byte follows the 32-byte salt
	if Verify(ctx, p) == nil {
		t.Fatal("accepted invalid challenge")
	}
}

// TestSeedsBindStatement models a repeated system RNG: with identical fresh
// bytes, different statements must not share any round seed.
func TestSeedsBindStatement(t *testing.T) {
	ctx, w := fixture(t)
	var fresh [32]byte
	baseSalt, base := ctx.seedsFrom(fresh, w)
	if s2, b2 := ctx.seedsFrom(fresh, w); baseSalt != s2 || base != b2 {
		t.Fatal("seed derivation is not deterministic")
	}
	mutations := []func(*Context, *Witness){
		func(c *Context, _ *Witness) { c.Statement.Nonce[0]++ },
		func(c *Context, _ *Witness) { c.Statement.Envelope[0]++ },
		func(c *Context, _ *Witness) { c.Statement.Epoch++ },
		func(c *Context, _ *Witness) { c.Registry[0]++ },
		func(_ *Context, w *Witness) { w.Secret[0]++ },
	}
	for i, m := range mutations {
		c, w2 := ctx, w
		w2.Siblings = append([]Digest(nil), w.Siblings...)
		m(&c, &w2)
		salt, got := c.seedsFrom(fresh, w2)
		if salt == baseSalt {
			t.Fatalf("mutation %d: salt repeated", i)
		}
		for r := range got {
			if got[r] == base[r] {
				t.Fatalf("mutation %d: round %d seed repeated", i, r)
			}
		}
	}
	seen := map[[32]byte]bool{}
	for _, s := range base {
		if seen[s] {
			t.Fatal("repeated round seed")
		}
		seen[s] = true
	}
}

func TestWipe(t *testing.T) {
	_, w := fixture(t)
	var salt, seed [32]byte
	c, _ := simulate(salt, seed, w)
	nonzero := func(b []byte) bool { return !bytes.Equal(b, make([]byte, len(b))) }
	if !nonzero(c.views[0].input) || !nonzero(c.views[2].gates) || !nonzero(c.tapes[0]) {
		t.Fatal("expected live data before wipe")
	}
	c.wipe()
	for i, v := range c.views {
		if nonzero(v.seed[:]) || nonzero(v.input) || nonzero(v.gates) || nonzero(c.tapes[i]) {
			t.Fatalf("view %d not wiped", i)
		}
	}
}

func TestBadWitness(t *testing.T) {
	for _, mutate := range []func(*Witness){
		func(w *Witness) { w.Secret[0]++ }, func(w *Witness) { w.Index = 0 },
		func(w *Witness) { w.Index = 4 }, func(w *Witness) { w.Siblings[1][0]++ },
		func(w *Witness) { w.Siblings = nil },
	} {
		ctx, w := fixture(t)
		mutate(&w)
		if _, err := Prove(ctx, w); err == nil {
			t.Fatal("accepted invalid witness")
		}
	}
	for _, d := range []int{-1, 0, MaxDepth + 1} {
		if ProofSize(d) != 0 || Verify(Context{Depth: d}, nil) == nil {
			t.Fatal("invalid depth")
		}
	}
	for _, i := range []int{-1, 2} {
		if _, _, err := Path(make([]Digest, 2), i); err == nil {
			t.Fatal("bad index")
		}
	}
	if _, _, err := Path(make([]Digest, 3), 0); err == nil {
		t.Fatal("nonbinary tree")
	}
}

func BenchmarkMembership(b *testing.B) {
	for _, d := range []int{8, 16, 20} {
		w := Witness{Siblings: make([]Digest, d)}
		root, _ := w.Root()
		ctx := Context{Depth: d, Statement: hushroll.Statement{Root: root}}
		var p []byte
		b.Run(fmt.Sprintf("prove-%d", d), func(b *testing.B) {
			for b.Loop() {
				var err error
				p, err = Prove(ctx, w)
				if err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(len(p)), "proof-bytes")
		})
		b.Run(fmt.Sprintf("verify-%d", d), func(b *testing.B) {
			if p == nil {
				p, _ = Prove(ctx, w)
			}
			for b.Loop() {
				if Verify(ctx, p) != nil {
					b.Fatal("failed verification")
				}
			}
		})
	}
}

// TestExchange writes only synthetic test data into a caller-owned temporary
// directory. CI exercises native -> WASM -> native without committed fixtures.
func TestExchange(t *testing.T) {
	dir := os.Getenv("HUSHROLL_TEST_EXCHANGE")
	if dir == "" {
		t.Skip("run scripts/test-wasm.sh")
	}
	ctx, w := fixture(t)
	native, wasm := filepath.Join(dir, "native.proof"), filepath.Join(dir, "wasm.proof")
	write := func(name string) {
		p, err := Prove(ctx, w)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, p, 0600); err != nil {
			t.Fatal(err)
		}
	}
	check := func(name string) {
		p, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if err := Verify(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	if runtime.GOARCH == "wasm" {
		check(native)
		write(wasm)
	} else if _, err := os.Stat(wasm); os.IsNotExist(err) {
		write(native)
	} else {
		check(wasm)
	}
}

// FuzzVerifyLength covers the cheap length and depth checks.
func FuzzVerifyLength(f *testing.F) {
	f.Add(2, []byte{})
	f.Add(-1, []byte{1, 2, 3})
	f.Fuzz(func(t *testing.T, depth int, proof []byte) {
		err := Verify(Context{Depth: depth}, proof)
		if (ProofSize(depth) == 0 || len(proof) != ProofSize(depth)) && err == nil {
			t.Fatal("accepted malformed input")
		}
	})
}

// FuzzVerify flips bits in an honest proof so the parser and the replay logic
// run. Every byte of a proof is bound by the challenge transcript, so any
// single-byte change must be rejected.
func FuzzVerify(f *testing.F) {
	if testing.Short() {
		f.Skip("proving is slow under -short and WASM")
	}
	ctx, w := fixture(f)
	proof, err := Prove(ctx, w)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(uint(0), byte(1))
	f.Add(uint(32), byte(0x80))
	f.Add(uint(len(proof)-1), byte(0xff))
	f.Fuzz(func(t *testing.T, off uint, mask byte) {
		if mask == 0 {
			return
		}
		i := int(off % uint(len(proof)))
		proof[i] ^= mask
		defer func() { proof[i] ^= mask }()
		if Verify(ctx, proof) == nil {
			t.Fatalf("accepted mutation at %d (mask %#x)", i, mask)
		}
	})
}
