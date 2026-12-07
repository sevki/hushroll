# Hushroll

A Go research project for anonymous group membership.
The module and import path are `sevki.org/hushroll`. Use Go 1.26 or later.

**Experimental. Admission is disabled.** Verify returns ErrUnavailable for every input.
The [internal MPC-in-the-head experiment](docs/mpc-in-the-head.md) has no
independent security review or established post-quantum parameters.
Do not use this code to protect real reports.

## What runs today

- Statement.Digest binds a shared registry root and epoch, inbox, server nonce and sealed envelope digest using SHA-384. Every input has a fixed width.
- NewPrekey, Seal and Open exercise one-time ML-KEM-768 share delivery. The AES-256-GCM key comes from HKDF-SHA-384 over the KEM secret, bound to the KEM ciphertext, the recipient public key and the caller context. The wire format is the 1088-byte encapsulation followed by the 12-byte random nonce, ciphertext and 16-byte tag. Each key is for one share. The caller must authenticate the key and allocate it exclusively to one sender.
- Run `go test -race ./...` and `go vet ./...`. Run `sh scripts/test-wasm.sh` with Node 24 to exchange synthetic proofs between native Go and WASM.

## Admission protocol under design

The issuer checks eligibility and enrols a commitment to a random client secret.
All clients must see the same authenticated registry snapshot for an epoch.
An issuer-selected per-user root would identify the reporter. Clients should
obtain updates without disclosing their leaf or path to the verifier.

The client must prove knowledge of a secret and private Merkle path to an
authorised leaf under the current root. Bind the full statement digest to the
proof transcript and demonstrate that changing any field invalidates the proof.
Keep the credential, path, index, attributes and any stable identifier private.
A server nonce handles replay without a deterministic credential tag that a
later thief could recompute. Verify the root against current policy, reconstruct
the statement from the received bytes, and consume the nonce atomically with
the deposit. Exact retries should return the existing receipt.

Require a reviewed quantum-resistant zero-knowledge argument, including its
non-interactive transform, concrete parameters, and a blinded implementation.
A plain Merkle path discloses membership details. A signature on a root alone
cannot prove anonymous possession. Test forgery, revocation, stale snapshots,
cross-inbox substitution, replay, malformed proofs and browser memory limits
before enabling admission.

## Forward secrecy is a separate requirement

A later compromise of all long-term recipient keys must not recover an earlier
report from captured traffic after the corresponding ephemeral state is erased.
The current prototype only enforces single consumption in one running process.
Go may retain key material in memory. There is no prekey directory, authenticated
allocation, durable anti-rollback state or secure deletion guarantee here.

Applications must authenticate each fresh prekey with a pinned post-quantum signing
key, bind its role and expiry, and refuse reuse or fallback to static keys.
Anyone with the public key can make a valid packet, so check admission before
spending a key. Protect every copy and delivery path.
A recoverable archival copy defeats the guarantee. Pending deliveries remain
exposed while their keys exist. Retained plaintext is outside forward secrecy.

For a compromise test, record all traffic, process and expire a report, restore
all long-term keys and backups, and attempt recovery through every copy.
Repeat with crash recovery and concurrent delivery. A successful recovery blocks release.

See [RFC 9180 §9.7](https://www.rfc-editor.org/rfc/rfc9180.html#section-9.7)
and [Go crypto/mlkem](https://pkg.go.dev/crypto/mlkem).
