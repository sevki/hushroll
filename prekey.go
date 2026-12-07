package hushroll

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/mlkem"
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

func aead(secret []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(secret)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

// Seal encrypts a single share to an independently authenticated public prekey.
// Context must bind the intended recipient, role and report identifier.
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
	a, err := aead(secret)
	if err != nil {
		return nil, err
	}
	return a.Seal(ct, nil, share, append([]byte("hushroll/share/v1\x00"), context...)), nil
}

// ErrSpent indicates a zero or consumed receiver.
var ErrSpent = errors.New("hushroll: missing or spent prekey")

// Open consumes the receiver only after successful authentication.
// Releasing a Go reference cannot guarantee physical key erasure.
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
	a, err := aead(secret)
	if err != nil {
		return nil, err
	}
	share, err := a.Open(nil, nil, packet[mlkem.CiphertextSize768:], append([]byte("hushroll/share/v1\x00"), context...))
	if err != nil {
		return nil, err
	}
	r.key = nil
	return share, nil
}
