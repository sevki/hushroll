# Anonymous membership with MPC-in-the-head

**Design draft · sevki.org/hushroll · research only**

Can a browser prove that one eligible member authorised a particular encrypted
submission without identifying the member? This draft proposes a pure-Go
experiment using a fixed-depth Merkle tree and a Boolean circuit. The first
decision is whether the proof fits a browser's memory and an application's
request budget. Measure that before designing a stable wire format.

The current [Verify](../hushroll.go) returns ErrUnavailable. Keep that behaviour
throughout the experiment. No proof suite or post-quantum security level has
been approved.

## Implementation baseline

[internal/mith](../internal/mith) contains an experimental ZKBoo-style
implementation. It uses only the Go standard library. It has no stable proof
format, security review, registry service or replay database. Use synthetic
inputs only. No caller can select a lower repetition count in a proof.

The [circuit](../internal/mith/circuit.go) computes three XOR shares of the
root. The verifier enforces equality to the public root by reconstructing
the missing output share from that root and the two opened outputs. The
challenge binds all three output shares. This moves the final public equality
check outside the circuit described below.

The [prover](../internal/mith/proof.go) uses 219 repetitions for measurement.
Each gets a fresh 32-byte seed, expanded with SHAKE256 into three tape seeds
and two input masks. A second pass reproduces the same simulations to
serialise only the challenged openings. Each SHA-384 commitment binds the
round, party, tape seed, input share and packed nonlinear gate outputs.
SHAKE256 absorbs a versioned domain, registry ID, depth, repetition count,
statement digest and all ordered commitments and output shares. Bytes below
255 select cyclic openings modulo three. The verifier reconstructs one view
from its neighbour and checks the resulting challenges.

The proof starts with a 32-byte salt derived with the round seeds. The salt is
mixed into every tape expansion, view commitment and the challenge transcript,
so no commitment or tape is reusable across proofs.

Each round transmits a challenge byte, one hidden commitment, two tape seeds,
two input shares and one packed gate transcript. The trusted depth determines
the exact size. Call ProofSize before buffering a request. This construction
requires review of its view compression, commitments, transcript, witness
privacy and soundness. Passing tests does not establish any of those properties.

| Tree depth | Slots | Proof bytes |
| ---: | ---: | ---: |
| 2 | 4 | 4,928,627 |
| 8 | 256 | 14,767,859 |
| 16 | 65,536 | 27,886,835 |
| 20 | 1,048,576 | 34,446,323 |

The depth-16 proof alone exceeds 26 MiB. Establish a transport limit before
considering integration. Benchmark allocations measure cumulative bytes,
not peak resident memory. WASM tests run under Node and leave real browser
worker memory and latency unmeasured.

```sh
go test -race ./...
go test -run '^$' -bench Membership -benchmem -benchtime=1x ./internal/mith
sh scripts/test-wasm.sh
```

## What a successful proof would mean

A prover knows a 32-byte secret and a private path from its commitment to the
verifier's current registry root. The proof authorises exactly one public
statement. The issuer decides who qualifies at enrolment. Possession of a
copied secret and path gives the same authority as possession of the original.

| Party | Learns |
| --- | --- |
| Issuer | Enrolment identity, eligibility and the submitted commitment |
| Client | Its secret, leaf position and siblings, plus the shared snapshot |
| Verifier | Root, epoch, destination, nonce, ciphertext digest and proof validity |

Do not transmit a member key, leaf, path, index, attribute or stable nullifier.
The service can still correlate identical ciphertext, destinations, timing or
network metadata. A group of one provides no anonymity. An issuer that admits
only one real member among dummy entries can defeat anonymity even in a large tree.

## Enrolment and updates

1. The client samples an independent 32-byte secret with crypto/rand and
   submits only the leaf commitment over its authenticated enrolment channel.
2. The issuer checks eligibility, enforces its duplicate-enrolment policy and
   places the leaf into an empty slot. Revocation replaces that leaf with the
   empty value. Every change advances the epoch.
3. Publish one signed snapshot per registry and epoch. The proposed ML-DSA-65
   signature covers a canonical encoding of the protocol version, registry ID,
   suite, depth, epoch, root and validity interval. Pin the issuer key and
   enforce expiry and rollback protection. Verify this signature outside the circuit.
4. For the experiment, clients download the same snapshot of commitments and
   derive paths locally. Avoid leaf-specific requests. Compare signed snapshots
   through an independent consistency mechanism before deployment. A signature
   alone cannot prevent an issuer from giving each client a different root.

## The circuit

Let H be SHA-384 and || denote byte concatenation. Prefixes below are single
bytes. Depth d is fixed by the approved circuit. Empty subtrees are built by
repeatedly hashing two empty children.

```text
leaf(secret) = H(0x00 || secret)
node(L, R)   = H(0x01 || L || R)
empty        = H(0x02)

x = leaf(secret)
for i = 0 .. d-1:
    left  = select(direction[i], sibling[i], x)
    right = select(direction[i], x, sibling[i])
    x = node(left, right)
accept = (x == publicRoot)
```

The path runs from leaf to root. A direction bit of one means x is the right
child. Select chooses its first data operand when the bit is one. Each sibling
is 48 bytes. Implement selection with Boolean gates and evaluate both choices
with identical control flow. Constrain every bit and require the reconstructed
output to be true. Only the root is a public input to this circuit.

The native Go hash implementation provides a reference oracle for tests.
Computing the hashes on a plaintext witness and handing the verifier a result
would leave the computation unproved. The MPC engine must evaluate the hash
and path selection on secret shares.

## Binding the proof to a submission

Reuse [Statement.Digest](../hushroll.go) byte for byte. The string ends in
one zero byte. The envelope field hashes the exact sealed bytes.

```text
D = SHA-384("hushroll/deposit/v1\x00" || Root[48] || Epoch[8, big endian]
            || Inbox[32] || Nonce[32] || SHA-384(sealedBytes))
```

Binding D into the proof transcript lets the same membership circuit authorise
different submissions. The verifier must use the same Root in D and in the
circuit. Include registry ID, suite version, circuit ID and D in the public
context of the chosen proof system. Require a unique encoding for every field.
Never accept an application digest supplied by the prover without recomputing it.

```mermaid
sequenceDiagram
    participant C as Client
    participant V as Verifier
    participant S as Durable store
    V->>C: Shared snapshot reference and fresh nonce
    C->>C: Seal bytes and compute D
    C->>C: Simulate MPC and derive proof bound to D
    C->>V: Sealed bytes, epoch, nonce and proof
    V->>V: Reconstruct D and check membership proof
    V->>S: Recheck epoch, consume nonce and store atomically
    S-->>V: Receipt
    V-->>C: Receipt
```

### What the prover simulates

Use [ZKBoo](https://eprint.iacr.org/2016/163) as a measurement baseline.
In each repetition the client shares the witness among three simulated parties,
runs the specified MPC circuit and commits to the parties' views. A challenge
selects two views to open. The verifier checks their commitments, the prescribed
gate and message consistency checks, and the output shares against acceptance.
Opening all three views of a repetition would expose the witness.

For a non-interactive proof, derive challenges only after committing to all
repetitions. Follow the selected construction's exact transcript, commitments,
output binding, randomness expansion and unbiased challenge sampling rules.
Use independent fresh randomness for each proof and repetition. Retry by
resending identical bytes. Never answer a second challenge with the same views.

The classical interactive error bound (2/3)^r for r independent ZKBoo
repetitions does not establish post-quantum security for a Fiat–Shamir proof.
Before choosing parameters, require an applicable argument of knowledge and
zero-knowledge analysis against quantum adversaries, including the transform,
query bounds, multi-proof use and concrete security loss. Do not transplant
round counts from a signature scheme.

## Admission and retries

Issue a random 32-byte nonce scoped to a destination, registry, epoch and
expiry. Bound outstanding challenges and reject malformed or oversized inputs
before proof verification. The server selects the permitted suite and depth.
Reject unknown versions, noncanonical encodings and trailing bytes.

Store a digest of the complete canonical request, including the proof, with
the receipt. An exact retry of an accepted request returns that receipt without
creating another deposit. A different request using the same spent nonce fails.
A fresh request must pass proof verification. In one transaction check that
the nonce is live and unused, check the root and epoch again, store the deposit
and record the receipt. A racing loser rechecks the stored request digest.
Once retry records expire, continue to reject any nonce without a live challenge.

This policy prevents replay. A member can obtain new challenges and submit
again. A quota per member would require another privacy decision.

## Compromise boundaries

A deterministic tag derived from a credential secret and public context can
be recomputed after secret theft. Omit it. Require review of whether archived
proofs remain unlinkable after witness exposure, including any recoverable
prover randomness. Never log the witness, tapes or opened views separately.
This design cannot prevent future impersonation before revocation.

Report forward secrecy belongs to the delivery protocol. The [prekey
prototype](../prekey.go) consumes a receiver in memory. It cannot guarantee
erasure of old keys, backups or plaintext. Evaluate later recipient-key
compromise independently from credential compromise.

## Reproducible reference vector

Use depth 2 with leaf indices 0 through 3 from left to right. Put the secret
bytes 00 through 1f in ascending order at index 1. All other slots are empty.
The direction bits are [1, 0]. The siblings are empty and node(empty, empty).
Use epoch 7, 32 copies of byte 0x11 for Inbox, 32 copies of byte 0x22 for
Nonce and the seven ASCII bytes of `example` as a synthetic envelope.

```text
leaf = b6e321d2197b89bac97527e2a02c8767ba3728e25ee1bae1c6c0931a4f30f9df5236ceefec2f20e7b61a36462328f833
root = dd05298b71f2efcf3a9d1d74a0013e04a2f998b3156de4c16f1edac9571e70c4802e72bbf23f1d21d4efede708a67633
D    = 2ab0cbd849c33a7d36cfc8ca163ddeb727032bd6e363ba8f60d0f0fcede9830880c4519e32874c9093be22cb18e578a8
```

These values test the tree and statement encoding only. A valid proof needs
fresh randomness and its own independently checked interoperability vectors.

## Go experiment and release criteria

1. Implement an internal reference tree and compare a Boolean SHA-384 circuit
   with crypto/sha512 on random inputs. Test every index of small trees and
   reject incorrect siblings, direction bits, secrets and roots.
2. Measure one compression block first. A 33-byte leaf input and each 97-byte
   parent input fit one padded SHA-384 block each. Depth 16 therefore requires
   17 compression evaluations per simulated execution, plus selection and
   equality gates. Count nonlinear gates and bytes per opened view.
3. Benchmark depths 8, 16 and 20 in native Go and a browser worker using
   GOOS=js and GOARCH=wasm with CGO disabled. Record proof bytes, peak memory,
   proving and verification latency, randomness consumed and snapshot download
   size. Report the device, browser, parameter set and repetition count.
   Stop if measured costs exceed the intended application's budget.
4. Test substitution of every statement field, suite and registry. Fuzz the
   decoder and test a malicious prover, duplicated randomness, stale snapshots,
   revocation during verification, concurrent requests and crash recovery.
   Cross-check native and browser proofs in both directions.
5. Keep production admission disabled until the protocol, concrete parameters,
   side channels and implementation receive independent review. The current
   draft intentionally leaves the final proof suite and wire format open.

### Reading

- [ZKBoo paper and presentation](https://www.usenix.org/conference/usenixsecurity16/technical-sessions/presentation/giacomelli)
- [EPFL CRISP Go implementation](https://github.com/ldsec/CRISP/tree/main/CRISP_go) for comparison with ZKB++ and KKW
- [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) for the proposed registry signature
