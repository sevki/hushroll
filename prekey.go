package hushroll

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"sync"
)

// Prekey is an in-memory, single-use receiver key. Copies share consumption state.
type Prekey struct{ state *receiver }

type receiver struct {
	mu  sync.Mutex
	key *mlkem.DecapsulationKey768
}

// NewPrekey returns a fresh receiver and its public key. Authenticate the public
// bytes and their recipient, purpose and expiry before handing them to Seal.
func NewPrekey() (Prekey, []byte, error) {
	k, err := mlkem.GenerateKey768()
	if err != nil {
		return Prekey{}, nil, err
	}
	return Prekey{&receiver{key: k}}, k.EncapsulationKey().Bytes(), nil
}

const shareLabel = "hushroll/share/v2\x00"

// aead derives the AES-256-GCM key from the ML-KEM secret with HKDF-SHA-384.
// The info string binds the KEM ciphertext, a digest of the recipient's
// public key and the length-prefixed context, so a key derived for one
// recipient, packet or context is useless for any other.
func aead(secret, kemCT, public, context []byte) (cipher.AEAD, error) {
	pk := sha512.Sum384(public)
	info := append([]byte(shareLabel), kemCT...)
	info = append(info, pk[:]...)
	info = binary.BigEndian.AppendUint64(info, uint64(len(context)))
	info = append(info, context...)
	key, err := hkdf.Key(sha512.New384, secret, nil, string(info), 32)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// Seal encrypts a single share to an independently authenticated public prekey.
// Context must bind the intended recipient, role and report identifier.
//
// The packet length is len(share) plus a fixed overhead, so it reveals the
// share length. Callers whose shares vary in size or whose size carries
// meaning must pad them to a fixed width before sealing.
//
// Anyone who holds the public key can seal a valid packet to it, and a valid
// packet spends the key. Seal never checks admission; the caller must.
func Seal(public, context, share []byte) ([]byte, error) {
	if len(context) == 0 {
		return nil, errors.New("hushroll: empty context")
	}
	k, err := mlkem.NewEncapsulationKey768(public)
	if err != nil {
		return nil, err
	}
	secret, ct := k.Encapsulate()
	defer clear(secret)
	a, err := aead(secret, ct, k.Bytes(), context)
	if err != nil {
		return nil, err
	}
	return a.Seal(ct, nil, share, append([]byte(shareLabel), context...)), nil
}

// ErrSpent indicates a zero or consumed receiver.
var ErrSpent = errors.New("hushroll: missing or spent prekey")

// Open consumes the receiver only after successful authentication.
// Releasing a Go reference cannot guarantee physical key erasure.
//
// Failed attempts do not consume the receiver, and each one costs an ML-KEM
// decapsulation while holding the receiver lock. Open does not rate-limit.
// Callers must verify admission and bound attempts per prekey before calling
// it, or an unauthenticated sender can burn CPU and contend on the lock.
func (p Prekey) Open(context, packet []byte) ([]byte, error) {
	if p.state == nil {
		return nil, ErrSpent
	}
	r := p.state
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.key == nil {
		return nil, ErrSpent
	}
	if len(context) == 0 || len(packet) < mlkem.CiphertextSize768+28 {
		return nil, errors.New("hushroll: malformed packet or context")
	}
	secret, err := r.key.Decapsulate(packet[:mlkem.CiphertextSize768])
	if err != nil {
		return nil, err
	}
	defer clear(secret)
	a, err := aead(secret, packet[:mlkem.CiphertextSize768], r.key.EncapsulationKey().Bytes(), context)
	if err != nil {
		return nil, err
	}
	share, err := a.Open(nil, nil, packet[mlkem.CiphertextSize768:], append([]byte(shareLabel), context...))
	if err != nil {
		return nil, err
	}
	r.key = nil
	return share, nil
}
