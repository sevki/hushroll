package hushroll_test

import (
	"bytes"
	"errors"
	"testing"

	"sevki.org/hushroll"
)

func TestAdmission(t *testing.T) {
	var s hushroll.Statement
	for _, proof := range [][]byte{nil, {1, 2, 3}} {
		if !errors.Is(hushroll.Verify(s, proof), hushroll.ErrUnavailable) {
			t.Fatal("unexpected admission")
		}
	}
	seen := map[[48]byte]bool{s.Digest(): true}
	for _, field := range []*byte{&s.Root[0], &s.Inbox[0], &s.Nonce[0], &s.Envelope[0]} {
		*field = 1
		seen[s.Digest()] = true
		*field = 0
	}
	s.Epoch++
	seen[s.Digest()] = true
	if len(seen) != 6 {
		t.Fatal("unbound statement field")
	}
}

func TestPrekey(t *testing.T) {
	p, pub, err := hushroll.NewPrekey()
	if err != nil {
		t.Fatal(err)
	}
	ctx, want := []byte("test/context/1"), []byte("synthetic share")
	packet, err := hushroll.Seal(pub, ctx, want)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Open([]byte("other"), packet); err == nil {
		t.Fatal("accepted wrong context")
	}
	for _, i := range []int{0, len(packet) - 1} {
		packet[i] ^= 1
		if _, err := p.Open(ctx, packet); err == nil {
			t.Fatal("accepted modified packet")
		}
		packet[i] ^= 1
	}
	results := make(chan error, 8)
	for range cap(results) {
		go func(copy hushroll.Prekey) {
			got, err := copy.Open(ctx, packet)
			if err == nil && !bytes.Equal(got, want) {
				t.Error("wrong plaintext")
			}
			results <- err
		}(p)
	}
	success := 0
	for range cap(results) {
		switch err := <-results; err {
		case nil:
			success++
		case hushroll.ErrSpent:
		default:
			t.Fatal(err)
		}
	}
	if success != 1 {
		t.Fatalf("opened %d times", success)
	}
}
