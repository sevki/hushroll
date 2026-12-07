// Package hushroll defines the public statement for anonymous report admission.
// No membership prover or verifier is available yet.
package hushroll

import (
	"crypto/sha512"
	"encoding/binary"
	"errors"
)

// Statement contains only public inputs. Root and Epoch must come from the
// verifier's trusted registry. Nonce must be fresh and unique to this deposit.
type Statement struct {
	Root     [48]byte
	Epoch    uint64
	Inbox    [32]byte
	Nonce    [32]byte
	Envelope [48]byte // SHA-384 of the exact sealed bytes
}

// Digest binds the protocol, registry, destination and ciphertext to a proof.
func (s Statement) Digest() [48]byte {
	b := append([]byte("hushroll/deposit/v1\x00"), s.Root[:]...)
	b = binary.BigEndian.AppendUint64(b, s.Epoch)
	b = append(b, s.Inbox[:]...)
	b = append(b, s.Nonce[:]...)
	b = append(b, s.Envelope[:]...)
	return sha512.Sum384(b)
}

// ErrUnavailable prevents callers from admitting unproved reports.
var ErrUnavailable = errors.New("hushroll: post-quantum membership proof unavailable")

// Verify always rejects until a reviewed post-quantum verifier is integrated.
func Verify(_ Statement, _ []byte) error { return ErrUnavailable }
