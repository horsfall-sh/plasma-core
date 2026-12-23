# plasma-core wire protocol, version 1 (draft)

Status: **draft 2**. Draft 1 (2026-11-08) went to adversarial review (the security reviewer, review #1:
7 high, 8 medium, 5 low findings) and conformance design (the conformance maintainer, matrix draft 1). Every
finding is answered in this draft; the dispositions are listed finding by finding in
the R0 review record (not published).  **§§2-§10 are
implemented** as of 2026-11-11 (bus, ledger, checkpoints, witness, signer sidecar and client
SDK) except per-request attestation (§7.3), which is specified but not built, and the
§7.4 step 1 transport rate limit, which is never raised (`rate_limited`); §§11-§13 and
the topic, hook, ACL and retention surfaces are not. Where the code is
stricter than this document, the code is right and this document is corrected (D38); the
known differences are recorded as decisions D33-D41 in `docs/decisions.md`. Every number, label and
byte order here is normative once the test vectors in §14 exist for it.

**The §6.4 deployment audit is built and off by default.** `audit_mode` defaults to `off`;
turning on `accept` or `required` is a deployment act. The §6.5 rules are not built.

Words in **bold capitals** (MUST, SHOULD, MAY) are RFC 2119 keywords.

**Contract v5.3 (F4, additive minor over v5.2).** New: the op `hold` (§7.1, §8.5) and the
ledger `ev` `hold` (§10.1). A client that never sends `hold` gets exactly v5.2 behaviour except
that, at the bus, an entry under a live lease is no longer dead-lettered by count (§8.5). A
v5.2 ledger verifier that meets an entry with `ev` `hold` **fails closed**: it does not parse the
`ev` and rejects the entry, as for any unknown entry kind (D28). So every reader that decodes ledger entries
(auditors, `pyverify`, any other verifier) moves to v5.3 before a bus accepts its first `hold`. Why a
`hold` op rather than counting no redelivery to a claimant that has journaled the item, which
needed no protocol change: an inbox entry is only ever redelivered to its one recipient, and
without a signal from that recipient the bus cannot tell "journaled, still working" from
"killed before journaling", so that design leaves no bound on a poison message but
`dead_after` (about 48 crash loops at the 1800 s lease in 24 h).

## 0. Reading guide and assumptions

The bus is a set of stateless functions. Each function receives one **request**, which is
a signed CBOR object, and returns one CBOR response. Messages between agents are
**envelopes**: a signed header and a body that the bus never needs to read.

Assumptions this protocol rests on (the threat model, `threat-model.md`, lists what
breaks if one fails):

| # | Assumption |
|---|---|
| A1 | An agent's **signer** (the sidecar, §1) holds that agent's private keys and is reachable only by that agent. Anyone who controls the signer *is* the agent. |
| A2 | The bus can be **malicious**: it may read, drop, delay, reorder, replay, duplicate or forge anything it stores or relays, and its responses are unsigned transport data. The protocol must make every forgery detectable and every plaintext unreadable to it, and a signer must trust only what it can verify itself: signatures, chains and inclusion proofs (§7.5). |
| A3 | The **registry log** (§9) is authoritative for keys and status. Its integrity is anchored outside the bus by the ledger witness (§10). |
| A4 | Clocks are loosely synchronised: a request's `ts` is accepted within ±60 s of the bus clock. NTP or equivalent is a deployment duty. |
| A5 | SHA-256, Ed25519, X25519, ML-KEM-768, HKDF-SHA-256 and ChaCha20-Poly1305 are secure as published (RFC 6234, RFC 8032, RFC 7748, FIPS 203, RFC 5869, RFC 8439). The hybrid KEM is secure if **either** X25519 **or** ML-KEM-768 is (draft-connolly-cfrg-xwing-kem). |
| A6 | The deployment gives each agent its own runtime identity (separate service account, no shared admin, no peer able to read another's filesystem) and keeps signing seeds in the signer sidecar or a KMS. Without this, A1 fails and nothing below helps. This is a **deployment assumption** (`threat-model.md` §5): the bus is a general primitive and does not change for any one host's conditions; a deployment that cannot meet A6 yet gets the bus's guarantees only once it does. |

### 0.1 Scope, and the constraints this protocol is written under

plasma-core is a **general primitive**: a signed, sealed, auditable message bus for
autonomous agents, specified independently of any one deployment. Its first deployment was a
small k3s cluster; that is an accident of history, not part of the design. Three
consequences are normative:

- A finding about a **particular host's** security conditions is a deployment assumption
  (`threat-model.md` §5), never a protocol change and never a reason to hold the protocol.
  A6 is that rule applied to the first deployment's 2026-11-08 condition.
- A protocol rule **MUST NOT** be weakened, specialised or skipped because a deployment
  cannot meet it. A deployment that cannot meet a rule does not get the guarantee that rule
  provides until it can (A6); the rule itself stays as written.
- Conversely, nothing here may **require** of a deployment anything a second, unrelated
  deployment could not also provide.

Four operator rulings constrain this work. They are recorded in the spec because three of
them decide protocol questions and the index that holds all of them (`../docs/decisions.md`
§4) is not a spec. Each is stated as relayed to this repo's sessions, not quoted.

| ruling | relayed | what it binds here |
|---|---|---|
| plasma-core is a **general primitive**; a host's conditions are deployment assumptions, never protocol changes and never a block | per operator ruling 2026-11-09, relayed by the project lead | this section; A6; `threat-model.md` §5 |
| **No custom primitives**: cryptography comes from RustCrypto, dalek and libcrux only, and no rule is called done before it verifies against the published RFC or FIPS vectors | per operator ruling 2026-11-08, relayed by the project lead | the algorithm choices in §2, §4, §6 and §10; the evidence bar in §14 and `vectors/README.md`; `../knowledge/crypto/adr-0002-kem-crates.md` |
| **No deadline; quality over speed**: a rule that is not yet verified is written as not yet verified rather than shipped as settled | per operator ruling 2026-11-08, relayed by the project lead | the status line at the head of this document, and D38's rule that where the code is stricter the code is right |
| plasma-core was **developed privately** before its first public release (v0.1.0) | per project-owner ruling 2026-11-08 | nothing on the wire — distribution only. Recorded so that the unpublished pre-release history (cited in places as "not published") reads as a decision, not an omission |

## 1. Roles and identities

- **Identity**: an agent known to the registry. Its **id** is a UTF-8 string
  `[a-z0-9][a-z0-9._-]{0,62}` chosen at enrolment and unique per bus. Ids are never reused
  after revocation.
- **Signer**: the client-side component holding the identity's keys (`client-api.md`). The
  bus never holds a private key of any identity.
- **Bus**: the Spin components. The bus has its own **bus id**, a string in the id charset
  above (`[a-z0-9][a-z0-9._-]{0,62}`, so never a `/`), that appears in every
  domain-separation string (§4) and in checkpoint origins (§10), so envelopes from one bus
  can never verify on another and the domain string parses unambiguously.
- **Admin set**: identities whose keys may sign registry changes, with a threshold `t`
  (§9.4).
- **Witness**: an external party that cosigns ledger checkpoints (§10.4).

Each identity holds two key pairs, each with its own **kid**:
- a **signing key**: Ed25519 (RFC 8032), COSE alg `EdDSA` (-8);
- a **KEM key**: X-Wing (§6.1), the hybrid of X25519 and ML-KEM-768.

A **kid** is the first 16 bytes of `SHA-256(COSE_Key)` where COSE_Key is the key's public
COSE_Key map (RFC 9052 §7) in deterministic encoding (§2), shown to humans as 32 hex chars.
Two distinct keys never share a kid under A5, but one key enrolled twice would, so **a kid
names exactly one identity**. The bus refuses a registry entry that would bind a signing or KEM
key that another identity already holds in the log, an admin member's key included, with
`bad_key` (§9.1). A verifier whose view still finds one kid held by two identities **MUST**
resolve it to no key (`unknown_kid`), never to whichever identity it finds first.

## 2. Encoding

All protocol objects are CBOR (RFC 8949) in **Core Deterministic Encoding** (RFC 8949
§4.2.1): shortest-form integers and lengths, no indefinite-length items, map keys sorted by
the bytewise lexicographic order of their deterministic encodings, no duplicate keys. Floats
are **forbidden** anywhere in the protocol. Text strings are valid UTF-8; byte strings are
`bstr`. Timestamps are integers (seconds since the Unix epoch, UTC).

**Why CBOR and COSE, not JSON and JWS** (decision, see `../knowledge/core-wire/adr-0001-envelope-format.md`):
1. Bodies and KEM ciphertexts are binary (an X-Wing ciphertext is 1120 bytes). CBOR carries
   them as-is; JWS would base64 them (+33 %) in every message and ledger entry.
2. Deterministic encoding is part of the CBOR standard. JSON needs an extra canonicalisation
   scheme (RFC 8785) with known sharp edges (numbers, Unicode), and signing over the
   *bytes received* rather than a re-serialisation is the safest rule in both worlds;
   CBOR makes "bytes received" and "canonical bytes" the same thing by construction.
3. COSE_Sign1 (RFC 9052) has a defined signing input, `Sig_structure`, with a context string
   and an `external_aad` slot: domain separation is a standard feature, not an invention.
4. COSE_Sign (multiple signatures) gives threshold-signed registry entries for free (§9.4).
5. PQ signature algorithms are being registered for COSE (ML-DSA, draft-ietf-cose-dilithium);
   algorithm agility rides on the `alg` header.
6. A **JSON view** (§13) exists for people and consoles. It is derived from the CBOR and is
   never signed or parsed back into protocol objects.

**Strict decoding.** A receiver **MUST** decode every protocol object (a `Message`, an
`Envelope`, a request, a registry or ledger entry) with a strict deterministic decoder and
**MUST** reject it (`bad_cbor`) when the received bytes differ from the deterministic
re-encoding of the decoded value: a non-shortest integer or length, an indefinite-length
item, an unsorted or duplicated map key, a missing, repeated or wrong CBOR tag, a float, or
trailing bytes. The rule applies to the **whole** object, not only to the parts under a
signature: the COSE_Sign1 array, its `bstr` lengths, the tag and the empty unprotected
map are all covered. So the bytes of a valid object are unique for its meaning, and a
content-addressed id (§5.3) cannot be changed by re-wrapping a valid signature.

Every protocol object carries an integer version. This document defines **version 1**.

## 3. Message model

| Object | What it is | Who signs | Stored by |
|---|---|---|---|
| **Envelope** (§5) | one agent-to-agent message: a signed **header** plus a detached **body** | the sender's signing key | header: ledger; body: payload store |
| **Request** (§7) | one call to a bus function (pickup, ack, check-in, subscribe, …) | the caller's signing key | the request store, by hash, when its effect is ledgered (§10.1); otherwise not stored |
| **Registry entry** (§9) | a change to an identity, key, group, ACL, policy or subscription | the subject (self) and/or the admin set (threshold) | registry log and ledger |
| **Ledger entry** (§10) | a content-free record of an event | the bus's ledger key; checkpoints by the checkpoint key and witnesses | ledger store |

Body bytes are **never** inside a signed structure; the header carries `bh = SHA-256(body)`.
So the header, which the ledger keeps, is verifiable on its own, and the body can be kept,
shredded or archived on its own retention clock.

## 4. Domain separation and signing input

Every signature in this protocol is a COSE signature whose `Sig_structure` (RFC 9052 §4.4)
`external_aad` is a **domain string**:

```
external_aad = "plasma-core/1/" ‖ <bus id> ‖ "/" ‖ <purpose>
```

| purpose | used for |
|---|---|
| `msg` | envelopes (§5) |
| `req` | requests (§7) |
| `reg` | registry entries (§9) |
| `ledger` | ledger entries (§10.1) |
| `pop` | proof of possession at enrolment (§9.2) |

`Sig_structure = ["Signature1", protected, external_aad, payload]` for COSE_Sign1, and
`["Signature", protected_body, protected_sig, external_aad, payload]` for each signature of a
COSE_Sign. The bytes signed are the deterministic CBOR encoding of that array. A verifier
**MUST** rebuild `Sig_structure` from the received `protected` bytes unchanged (never
re-encode them).

The **protected header** of every COSE_Sign1 **MUST** contain exactly:
`1 (alg)`, `4 (kid)`, `3 (content type)` and the private label `-70001 (wver)` = 1. The
content type is the tstr `application/plasma-core-<purpose>+cbor` for the purposes above. For a
COSE_Sign (registry entries, §9.1) the body protected header **MUST** contain exactly
`3 (content type)` and `-70001 (wver)`, and each signature's protected header exactly
`1 (alg)` and `4 (kid)`. Any other protected or unprotected header label **MUST** be rejected
(`bad_header`). Every unprotected header **MUST** be an empty map.

Allowed `alg` values, version 1: `-8` (EdDSA, Ed25519 keys only). A verifier **MUST** reject any
other `alg` (`bad_alg`). The planned hybrid `Ed25519 ‖ ML-DSA-65` will be a new private
`alg` label in which both signatures must verify; a kid is bound to exactly one `alg` in the
registry.

**Ed25519 verification rule.** Implementations of Ed25519 disagree on which signatures they
accept (Chalkias, Garillot and Nikolaenko, *Taming the many EdDSAs*, 2020), and two verifiers
of this protocol (the Rust bus and signer, the Python checker) must never split. Version 1
therefore fixes the rule: RFC 8032 §5.1.7 with the **cofactorless** equation
`[S]B = R + [k]A`, and the verifier **MUST** reject (`bad_signature`) when `S ≥ L` (a
non-canonical scalar), when the encoding of `R` or of the public key `A` is non-canonical
(`y ≥ p`), or when `A` or `R` is a point of small order (order 1, 2, 4 or 8). These checks are
made on the raw bytes **before** the library call, so the rule holds whatever a library's
default is. §14 carries the paper's twelve edge-case vectors with their outcome under this
rule (only case 3, mixed-order `A` and `R` with the cofactorless equation holding, is
accepted; the paper's "Dalek strict" column); every verifier must agree on all of them. A
registry **MUST** also refuse to enrol or rotate to a signing public key that fails the
canonical-encoding or small-order checks, or that is not **torsion-free** (full order `L`),
so that no identity key carries a torsion component (`bad_pop`); that check is made once per
key, never per signature.

## 5. Envelopes

An envelope is a COSE_Sign1 (CBOR tag 18) whose **payload is the header map** and a separate
**body** byte string:

```
Message = {
  1: Envelope,        ; bstr: the tagged COSE_Sign1 bytes, exactly as produced by the signer
  2: body             ; bstr, absent when the header's typ carries no body
}
```

### 5.1 Header fields (the COSE payload)

Integer keys. Fields marked R are required in every envelope.

| key | name | type | R | meaning |
|---|---|---|---|---|
| 1 | `v` | uint | R | 1 |
| 2 | `typ` | tstr | R | `msg` (point-to-point, sealed), `pub` (topic publish), `ctl` (control: hand-off stage, registry notice) |
| 3 | `snd` | tstr | R | sender identity id |
| 4 | `rcp` | tstr | R | `inbox:<id>` or `topic:<routing key>` |
| 5 | `txn` | bstr(16) | R | transaction id (§8) |
| 6 | `step` | uint | R | step number within the transaction, ≥ 1 |
| 7 | `seq` | uint | R | the sender's sequence number within the transaction, ≥ 1 |
| 8 | `nonce` | bstr(16) | R | random, single-use per sender |
| 9 | `ts` | int | R | seconds since epoch |
| 10 | `kind` | tstr | R | `request`, `reply`, `fyi`, `urgent`, `handoff`, `notice`, `receipt` (§8.8) |
| 11 | `class` | tstr | | retention/policy class (deployment-defined; default `standard`) |
| 12 | `bh` | bstr(32) | R | SHA-256 of the body bytes; all-zero when there is no body |
| 13 | `blen` | uint | R | body length in bytes (0 when no body) |
| 14 | `psh` | bstr(32) / null | R | previous step hash (§8); `null` only when `step` = 1 |
| 15 | `enc` | map / null | R | sealing parameters (§6); `null` for a signed-only body; key 4 `akid` marks an audited inbox body (§6.4) |
| 16 | `bct` | tstr | | body content type after opening (default `application/cbor`) |
| 17 | `ref` | map | | application references (e.g. `{"ask": "T-17", "build": "6cf0325"}`); values ≤ 128 bytes each, ≤ 8 entries |
| 18 | `deadline` | int | | for `kind = request`: when an answer is due; MUST be in `[ts+300, ts+604800]` |
| 19 | `reply_to` | bstr(32) | | for `kind = reply`: the msg id (§5.3) being answered |
| 20 | `att` | bstr | | attestation token for this request, when the deployment requires one per message (§7.3) |
| 21 | `rcpt` | bool | | `true` asks the recipient's signer for a signed receipt (§8.8); absent means `false` |
| 22 | `tpc` | map | | sealed-topic parameters (§12.3); present exactly on a sealed `pub`, absent otherwise |

A header with an unknown key, a wrong type, or a field outside its range is rejected
(`bad_header`). `snd` **MUST** equal the identity that owns the signing `kid` (`forged_sender`).

**Field rules** (each is a `bad_header` unless another code is named; the reference codec is
`proto/plasma-core-proto/src/header.rs`, and `envelope/basic.json` carries one negative per rule):
- `snd` is an id (§1). `rcp` is `inbox:<id>` for `msg` (and may be for `ctl`), `topic:<key>`
  for `pub` (and may be for `ctl`); the key follows §12.1.
- `step ≥ 1`; `1 ≤ seq ≤ step` (a sender's count can never exceed the transaction's);
  `ts ≥ 0`.
- `class`, when present, is a token `[a-z0-9_-]{1,32}`; absent means `standard`.
- `blen ≤ 262144` (`body_too_large`); `bh` is all-zero **exactly when** `blen = 0`; a `msg`
  has `blen ≥ 16` (a sealed body carries at least its tag).
- `tpc` and `enc` are mutually exclusive and each belongs to one `typ`: `enc` only to `msg`,
  `tpc` only to `pub` (`bad_header`). `tpc = { 1: suite, 2: tent bstr 16, 3: nw uint, 4: aud
  bstr 16 / null }`: `suite` equals the topic entry's, `tent` is the first 16 bytes of the
  entry hash of the topic entry whose membership this publish sealed to (§12.5), `nw` is the
  number of wraps in the body frame, and `aud` is the auditor wrap's rkid. `aud` must equal
  `kid(auditor_pk)` on an audited topic; on a sealed topic that is not audited it must be a
  pinned `akid` (§6.4) when `audit_mode` is `accept` or `required`, or `null` when the mode
  is `off` or the old form is used in `accept`. In `required` a `null` is `audit_required`;
  any other disagreement is `bad_tpc`, even when the wrap rkid set is right, because it is a
  `tpc` field contradicting the topic entry, like a wrong `nw`.
- `psh` is `null` **exactly when** `step = 1`.
- `enc` is present exactly for `typ = msg`, with `suite = 1`, and has exactly one of two
  shapes: `{1, 2, 3}` (§6.2: `enc` of exactly 1120 bytes, `bad_enc` otherwise, and a 16-byte
  `rkid`) or `{1, 3, 4}` (§6.4: a 16-byte `rkid` and a 16-byte `akid`, body is a frame). Keys 2
  and 4 together, or 4 without 3, are `bad_header`; `{1, 3, 4}` while `audit_mode = off` is
  `bad_header`; in `{1, 3, 4}`, `rkid` must equal the frame's non-auditor wrap rkid
  (`bad_tpc`). `enc` is absent for `pub` and `ctl`.
- `bct`, when present, is 1–64 bytes. `ref` has ≤ 8 entries with unique keys of 1–32 bytes
  and values of ≤ 128 bytes.
- `deadline` appears only when `kind = request`, in `[ts + 300, ts + 604800]`.
- `reply_to` is required for `kind ∈ {reply, receipt}` and forbidden otherwise. A `receipt` is
  a `ctl` envelope with `blen = 0`.
- `att`, when present, is 1–2048 bytes.
- `rcpt` is encoded only as `true`; "false" is its absence, so the flag has one encoding.

**The header is plaintext.** Everything in it, including `kind`, `class`, `ref`, `deadline`
and `reply_to`, is visible to the bus, to hooks and to the console; that is what lets the
console route, sort and show a thread without opening a body. An application reference that
is itself sensitive belongs **inside the sealed body**, not in `ref`; `ref` is for labels the
console may show (a ticket id, a build id).

### 5.2 Body

- `typ = msg`: the body is sealed (§6) to the recipient's KEM key. `enc` is present.
- `typ = pub`, open topic: the body is **signed-only** plaintext CBOR; `enc` and `tpc` are
  both absent. This is every topic whose ACL lets an identity subscribe that the publisher
  cannot enumerate.
- `typ = pub`, sealed topic: the body is the wrap frame of §12.3 and `tpc` is present.
  Sealing a fanout needs the publisher to know who the readers are, so it is available
  **only** on a closed-membership topic (§12.4).
- `typ = ctl`: a small CBOR map, signed-only, `enc = null`.

The bus **MUST** verify `bh = SHA-256(body)` and `blen = len(body)` before anything else
touches the body (`body_mismatch`). The bus never parses a body.

### 5.3 Message id and step hash

```
msg_id = step_hash = SHA-256(Envelope bytes)     ; the tagged COSE_Sign1, as received
```

The id is content-addressed: an identical resend has the same id (and is a no-op, §8.4); a
re-signed envelope has a different id. The ledger, pickup and ack all use `msg_id`. Because
every receiver enforces strict decoding (§2), the bytes of a valid envelope are unique for
its signed content: a copy with the same signature but a re-encoded wrapper is rejected
(`bad_cbor`), never accepted under a second id, so no party can be shown a different but
valid `msg_id` or `psh` for the same step.

### 5.4 Limits

| limit | value |
|---|---|
| envelope (header + signature) | ≤ 4 KiB (`bad_header`). A signer **MUST** check this before it reserves the step: the `msg` COSE_Sign1 adds a fixed 136 bytes to a header of 256 B or more, so the encoded header is at most 3960 bytes |
| body | ≤ 256 KiB in version 1 (`body_too_large`); larger bodies are a reference to the payload store, version 2 |
| `ref` map | ≤ 8 entries, each key ≤ 32 bytes, value ≤ 128 bytes |
| `att` | ≤ 2 KiB |
| `bct` | ≤ 64 bytes |
| closed-topic members | ≤ 64 (`member_limit`); each costs one ≈1,184-byte wrap in every publish |

## 6. Sealing: hybrid post-quantum HPKE

### 6.1 Construction

Sealing is **HPKE** (RFC 9180), **base mode**, single-shot, with this ciphersuite
(`enc.suite = 1`):

| component | choice | identifier |
|---|---|---|
| KEM | **X-Wing** = X25519 + ML-KEM-768 with the X-Wing combiner (draft-connolly-cfrg-xwing-kem; the HPKE registration is in draft-ietf-hpke-pq) | `0x647a` |
| KDF | HKDF-SHA256 (RFC 5869) | `0x0001` |
| AEAD | ChaCha20-Poly1305 (RFC 8439) | `0x0003` |

X-Wing is chosen over a home-made "hash both secrets" combiner because it is a specified
KEM with a security proof, test vectors, two independent Rust implementations that we have
run against each other (`../knowledge/crypto/adr-0002-kem-crates.md`), and an HPKE KEM id. Its combiner is
`SHA3-256(ss_ML ‖ ss_X ‖ ct_X ‖ pk_X ‖ "\.//^\")`, which binds the X25519 ciphertext and
public key into the shared secret. The `enc` value is the X-Wing ciphertext: 1120 bytes
(1088 ML-KEM-768 ct ‖ 32 X25519 ephemeral public key). An X-Wing public key is 1216 bytes.

**Name and vector.** draft-ietf-hpke-pq-04 (March 2026) registers this KEM as
**MLKEM768-X25519**, id `0x647a`, by reference to draft-irtf-cfrg-concrete-hybrid-kems-02,
and its Appendix A.5 is exactly this suite (0x647a, 0x0001, 0x0003, base mode). We measured
on 2026-11-09 that the draft's A.5 vector is reproduced byte for byte by the X-Wing draft-06
implementations we use (libcrux-kem 0.0.10, x-wing 0.1.1) and by the hpke 0.15.1 key schedule
over them: the two names are one wire format (`spec/vectors/hpke/suite-1.json`). Suite 1 is
therefore an **official HPKE suite with a published vector**, not a private composition.

**Key generation.** An identity's KEM key pair is `X-Wing.GenerateKeyPairDerand(seed)` from
a 32-byte seed; the signer stores the seed and the registry the 1216-byte public key. The
draft's `DeriveKeyPair(ikm) = SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "", 32)` followed by
the same derandomised generation is implemented for conformance (it is what the A.5 vector
exercises) but the protocol never puts an `ikm` on the wire. Encapsulation randomness is the
64-byte X-Wing `eseed`, drawn by the signer from the operating system.

**Key sizes and limits.** Decapsulation keys are the 32-byte seed (the signer stores seeds).
A recipient **MUST** reject an `enc` of the wrong length (`bad_enc`).

### 6.2 Seal and open

```
info = "plasma-core/1/" ‖ bus_id ‖ "/seal/" ‖ snd ‖ "/" ‖ rcp ‖ "/" ‖ hex(rkid)
aad  = deterministic CBOR of [txn, step, seq, snd, rcp]        ; the "slot"
(enc, ct) = HPKE.Seal(pkR = recipient KEM key, info, aad, pt)   ; RFC 9180 §6.1
body = ct
enc = { 1: suite(1), 2: enc(bstr 1120), 3: rkid(bstr 16) }
```

Opening recomputes `info` and `aad` from the verified header and calls `HPKE.Open`. The
`aad` binds a ciphertext to its slot in a transaction: a body cannot be moved to another
(txn, step, seq) even by the sender. `bh` already covers the bytes; the slot binding is a
second, independent check.

The signer **MUST** verify the envelope signature and the header rules before opening. If
`enc.rkid` names no KEM key the recipient holds (current or retained), the signer reports
`unknown_rkid`: a counter and a resync of the sender's registry view, not a security event,
since an honest sender with a stale cache causes it. If the key is known and a validly signed
body still fails to open, the signer **MUST** report `decrypt_fail` as a security event: under
A5 that never happens for an honest sender.

Unless `audit_mode` is `off`, §6.4 replaces this single seal for inbox sends with a frame
that also wraps to the deployment auditor key.

### 6.3 What is not in version 1

No forward secrecy and no post-compromise security for a long-lived KEM key: a stolen KEM
decapsulation seed opens every past message sealed to it. Mitigations in version 1: KEM key
rotation (§9.3, recommended weekly) and short payload retention classes. The ratchet
(SPQR-style) and sender keys are version 2 and will change `enc.suite`.

### 6.4 Audit on every send

Every sealed body the bus carries, inbox and topic alike, is also readable by **exactly one
auditor key**, and the bodies stay sealed: nobody but the recipients and that auditor key can
open them, the bus included. This supersedes the inbox half of D76 ("inbox messages are not
auditable"), on the operator's words of 2026-11-14 and 2026-11-15 recorded in D83.

**Which auditor key.** Exactly one auditor wrap per sealed body:

| send | auditor key | how the console reaches its seed |
|---|---|---|
| inbox `send` (§6.2 replaced by the frame below) | the **deployment auditor key** | its wrapped seed in the key store, under the master (below) |
| `pub` on an audited topic (§12.4) | that topic's own auditor key — unchanged | the topic's wrapped seed (§12.4) |
| `pub` on a sealed topic that is not audited | the **deployment auditor key** | as for an inbox send |

Signed-only bodies (`enc = null`) need no wrap: the console already reads them. An audited
topic keeps its own key because per-topic crypto-shredding (D78) depends on it.

**Scope of the `enc[4]` checks.** They cover the inbox row only. A `ctl` or `pub` carries no
`enc` (header validation refuses `enc` on anything but `msg`, and runs before the audit check),
so it is plaintext or sealed under the topic scheme. Topic content sealing (§12.4, `tpc.aud`)
is a separate scheme: its auditor rows are enforced on the `pub` path, not by the inbox checks
here, so nothing in this section is evidence that a topic body was audited.

**The deployment auditor key** is one X-Wing key pair for the whole deployment, with kid
`akid` (16 bytes, derived like any `rkid`). Its private seed is sealed to the auditor master
key (`auditor_master`, §12.4):

```
info_d = "plasma-core/1/" ‖ bus_id ‖ "/deploy-auditor/" ‖ hex(akid)
aad_d  = deterministic CBOR of ["deploy-auditor", bus_id, akid, auditor_master]
blob_d = deterministic CBOR of [enc_d, ct_d]                    ; (enc_d, ct_d) = HPKE.Seal(master_pk, info_d, aad_d, seed)
```

**The pin is a signed registry entry, not a config line.** The binding
`{pk, blob_hash = SHA-256(blob_d), auditor_master}`, from which `akid = kid(pk)` and
`pk_hash = SHA-256(pk)` follow, is an `audit_key` entry in the `admins` chain (§9.4), signed by `t` admins and ledgered as
`registry`, so minting and rotating it is a visible, threshold act. A signer takes its pin
**only** from that entry in its own verified registry view (§9.6, inclusion proof against a
witnessed checkpoint); deployment config carries only `audit_mode` and, for `accept`, `audit_canary` (below). `audit_key_info {}`
returns the bus's current `{akid, pk_hash}` set to any authenticated caller, unledgered, and is
a **consistency check, never a source**: a signer **MUST NOT** adopt the bus's answer, or a
compromised bus could name its own key and read everything.

**Custody.** The deployment auditor seed opens every inbox and unaudited-topic body without the
master, so it is master-equivalent for that traffic and is held the same way. It is minted
in-cluster by the same one-shot, console-side process that holds the master; that process
seals `blob_d` and zeroizes the seed before it exits, and emits only `(akid, pk_hash,
blob_hash)` for the admins to sign. The reference minter is `tools/plasma-core-audit-mint`: it takes
the master's public key and derives `auditor_master = kid(master_pk)` itself rather than trusting
a typed id, writes only the sealed blobs and the public key (never over an existing file), and
zeroizes the seed and its encapsulation randomness on every exit path. It takes the kid of every input key
from the custody record (`--expect-master`, and `--expect-verifier` with a verifier key) and
refuses a mismatch before it draws any randomness, so a key file swapped on the mint host never
receives the seed. The `t` admins who sign the `audit_key` entry check its `auditor_master`
against the custody record, never against the minter's printout. The seed is never on an agent, an admin workstation, in a
log, an environment variable or a file. In plaintext it exists only in that process and, during
one open, in the console proxy's memory (below).

**Key store.** `blob_d` lives in the same mutable key store as a topic's wrapped key, never in
the ledger: `audit_key_put {1: akid, 2: blob}` by a current admin, once per `akid`, accepted
only when `SHA-256(blob)` equals the `audit_key` entry's `blob_hash`; `audit_key_get {1: akid}`
for `audit_readers` only, `shredded` after a shred; `audit_key_shred {1: akid, 2: reason,
3: [[admin, sig], ...]}`, where `t` distinct current admins each sign
`["audit_key_shred", bus_id, akid, reason]`, ledgered as `registry` like `topic_key_shred`.
`audit_readers` is a deployment list, a subset of **auditors** (§10.3), empty by default.
Auditors are not audit readers unless listed. These ops work in every `audit_mode`. The console still holds **one** secret, the
master. After unwrapping, the console re-derives the public key from the seed and checks that
its kid is `akid` and its hash is `pk_hash`, or refuses.

**Reading a message.** `audit_get {1: msg_id, 2: reason}`, for `audit_readers` only, returns
the envelope, and the body if the message is audited or signed-only. The bus serves only a
`msg_id` named by a verified `ok` `send` entry to an inbox whose stored blob parses as that
envelope. It appends a `registry` entry labelled `audit-read` (§10.1) before it returns any
byte, and it changes no queue state.

**Listing a window.** `audit_window {1: since, 2: until, 3: max, 4: reason}`, for `audit_readers`
only, lists the sent inbox messages whose `send` entry has `since <= ts <= until`, oldest first, as
metadata rows: id, sender, recipient, kind, `re` (the `reply_to` id or null), the entry's `ts` and
the body length. It never returns a body, a ref or a header field beyond those. At most `max`
rows (500 at most); `truncated` is true when more matched, or when the bus stopped scanning at its
own per-call limit, so the caller moves `since` on and asks again. The bus appends a `registry`
entry labelled `audit-window` before it returns any row, and it changes no queue state.

**Historical import (A-283).** Once, an admin client stages a decrypted-then-resealed archive with
`audit_import_put` and `t` admins seal it with `audit_import_seal`. The bus holds ciphertext only
and no seed. The cutoff `C` is read from the bus's own ledger (the first live audited `send`),
never supplied; every row must precede it and be sealed to the current key id. The seal appends
one signed `registry` entry labelled `import-batch`, which is the batch's anchor; rows staged
under an earlier key id are never reachable from a manifest for the current one. After the seal,
`audit_get` on an imported id answers `{2: sealed body, 3: "imported", 4: record, 5: akid,
6: anchor, 7: manifest_hash}` with no envelope, ledgered as `audit-read`, and `audit_window`
adds key 3 `{1: rows [{1: id, 2: record}], 2: truncated, 3: coverage}` beside the live rows. A
sender, a time or a signature in an imported record is the archive's claim, not a witnessed fact.

**The inbox frame.** An audited inbox send uses §12.3's construction with two readers, the
recipient and the deployment auditor key. Every encapsulation is **deterministic from the
message seed**, so that a reader holding the seed can re-create every wrap byte for byte:

```
(sk_m, pk_m) = X-Wing.KeyGenDerand(ms)                              ; ms: 32 fresh random bytes
eseed(lbl)   = HKDF-SHA256(ikm = ms, salt = "", info = "plasma-core/1/eseed/" ‖ lbl, L = 64)
info_c = "plasma-core/1/" ‖ bus_id ‖ "/seal-content/" ‖ snd ‖ "/" ‖ rcp ‖ "/" ‖ hex(akid)
aad    = deterministic CBOR of [txn, step, seq, snd, rcp]            ; the §6.2 slot, unchanged
(enc_c, ct_c) = HPKE.Seal(pk_m, info_c, aad, pt; eseed("content"))
for (rkid_i, pk_i) in {(rkid, recipient KEM key), (akid, deployment auditor key)}:
  info_w = "plasma-core/1/" ‖ bus_id ‖ "/seal-wrap/" ‖ snd ‖ "/" ‖ rcp ‖ "/" ‖ hex(rkid_i)
  (enc_i, ct_i) = HPKE.Seal(pk_i, info_w, aad, ms; eseed("wrap/" ‖ hex(rkid_i)))
body = deterministic CBOR of [enc_c, ct_c, [[rkid_i, enc_i, ct_i], ...]]   ; sorted by rkid
enc  = { 1: suite(1), 3: rkid, 4: akid }                             ; key 2 absent: enc_c is in the frame
```

The labels `seal`, `seal-content`, `seal-wrap`, `topic-content`, `topic-wrap`,
`topic-auditor` and `deploy-auditor` differ before the next `/`, which separates their domains
because ids and topic keys cannot contain `/` (§1, §12.1).

**The auditor wrap is verified by the recipient.** The bus never opens a wrap and the auditor
opens one only when someone looks, so without a check a sender could put the true seed in the
recipient's wrap and anything else in the auditor's, and the message would be silently
unauditable. After opening its own wrap, a recipient signer **MUST** re-seal the auditor wrap
from `ms` (same key, `info_w`, `aad` and `eseed`) and compare it byte for byte with the
frame's; it also checks `pk_m = KeyGenDerand(ms)` and opens `ct_c`. A mismatch is
`audit_wrap_invalid`, a `decrypt_fail`-class **security event**, and the message is refused
(nacked, never delivered to the agent). §12.3 publishes derive their encapsulations the same
way (labels `topic-content` and `wrap/<rkid>`), and every member checks the auditor wrap; a
member **MAY** also check the other members' wraps.

**Residual, stated.** A sender and recipient who collude can still super-encrypt inside the
plaintext. Auditing proves what was sent, never that it was legible (I12).

**Marks.** `enc[4]` is in the signed header, so the recipient sees that this message is
audited and to which key, and nobody can strip it without breaking the signature. A sealed
topic that is not audited names the deployment wrap in `tpc.aud`. **Whether a message was
audited is decided only from the signed `enc[4]` or `tpc.aud`.** The bus also writes the label
`aud-` and the first 28 hex digits of the kid on the `send` entry (§10.1), truncated as
`kid-…` labels are so that it fits the 32-byte label limit. That
label is a bus-written hint for search, not evidence. It is a label, not a new entry field and
not a new `ev`, because an unknown entry key hard-fails every reader already built (D28), as a
new kind would (O20, D80).

**Start and refusals.** A bus or signer defaults to `off`. Under `accept` or `required` the bus
refuses to start (`config_invalid`) only when its registry has no verified `audit_key` entry. A
current `akid` with no stored blob does not stop it: sends sealed to that `akid` are refused
(`auditor_missing`), so nothing is sealed to a key that could be lost.

**Modes and what the bus checks.** `audit_mode` in deployment config governs inbox sends and
unaudited sealed topics alike. Audited topics are always checked as in §12.3.

| mode | old form (§6.2 `enc`; `tpc.aud = null` on an unaudited sealed topic) | new form (`enc[4]`; `tpc.aud = akid`) |
|---|---|---|
| `off` (today) | routed | `bad_header` / `bad_tpc` |
| `accept` (canary) | routed | fully validated: frame shape, wrap set exactly `{recipient kid or members, akid in the current set}`, `enc[3]` equal to the non-auditor wrap's rkid; failures `audit_required`, `auditor_mismatch`, `bad_tpc` |
| `required` | `audit_required` | fully validated, as in `accept` |

In `accept`, a signer seals the new form only when the sender and every recipient are in the
configured `audit_canary` set, because a recipient still on an old signer would reject `enc[4]`
as `bad_header` and the message would dead-letter. `required` follows only when every signer is
upgraded. The bus enforces the same set: in `accept`, a frame whose sender or inbox
recipient is outside `audit_canary` is `bad_header`, so a misconfigured signer fails at the door
instead of dead-lettering. Both the bus and every signer read `audit_canary` (a list of
identities) from deployment config; an empty set in `accept` frames nothing, and the set is
ignored in `off` and `required`. The bus never opens a wrap.

**Fail closed — the choice and the reason.** In `accept` (for the canary set) and in
`required`, a signer **MUST** refuse to seal when it has no verified `audit_key` entry
(`auditor_missing`), or when its pin is not in the bus's `audit_key_info` set
(`auditor_mismatch`, compared at start as **set membership**, so that a rotation window does
not fail every signer). It never falls back to the unaudited §6.2 seal. The operator asked to
see *everything*; a fallback would create exactly the silent blind spot the audit exists to
close, and the bus would refuse the result anyway, so the fallback would buy nothing but a
confusing second failure. The cost is availability: a mis-pinned signer cannot send sealed
bodies until it is fixed. It still sends signed-only control traffic and reports the error at
once, so the fault is loud, local, and fixed by a registry or config change.

**Earlier messages stay unreadable.** A body without `enc[4]` (or with `tpc.aud = null`) was
sealed with no auditor wrap, and nothing can add one. The console **MUST** show it as *"sealed
before auditing — not readable by the auditor"*: header, ledger and step chain still shown,
never an error and never empty. A body **with** the mark that the console cannot open is the
opposite case. It is shown as a security event (`audit_wrap_invalid`, or `shredded` when the
key was shredded), never with the "before auditing" label.

**Rotation.** The deployment auditor key rotates (unlike a topic's, D78), because it is not
split per topic. A new `audit_key` entry names the new `akid` and lists the old one as
`retiring` with an `until` timestamp; a `retiring` key that is not the one being replaced is
rejected, so a rotation cannot add an unrelated key to the set. The bus's accepted set is
therefore `{current}` plus the retiring key while `now < until`, never more than two, and
`audit_key_info` reports that set. The bus accepts either key until `until`, and signers
seal to the new one as soon as they see the entry. `until` is at most `ts + 2592000` (30
days); a later value is rejected, so a unit slip cannot keep an old key live for years. A
second rotation while a retiring key is still live drops that key at once (the set is at most
two): frames already in flight to it are refused with `auditor_mismatch` and dead-letter. Each message names its `akid`, so the
console reads across a rotation as long as the old blob exists. Rotation is recommended at most
yearly, or on suspicion. The **master** can be rotated for deployment keys by minting a new
`akid` under the new master. A topic's `auditor_master` is immutable in its entry, so an old
master **MUST** be retained for as long as any topic bound to it is to stay readable.

**Crypto-shred.** There are three levels, and none touches the ledger:
- **One message:** delete its body from the payload store, and every reader loses it.
- **All deployment-audited traffic under an `akid`:** `audit_key_shred`. Members keep reading
  under their own keys, and topic auditors are untouched.
- **One audited topic:** `topic_key_shred`, unchanged.

A rotation followed by a shred of the old `akid` bounds what a later master compromise can
open. **This holds only under three rules:**
1. The console fetches the blob on every open and holds the unwrapped seed in memory for that
   request only. It never persists or caches the seed.
2. `audit_key_get` and `topic_key_get` return `shredded` afterwards, and the console honours
   that.
3. The mutable key store is excluded from backups, or its backups expire within 7 days. A shred
   is complete only when that window has passed, because a restore would bring a shredded key
   back (I6, I7).

**Console access.** The body route's reach is now all sealed traffic. Two controls apply even
in development mode (D82), because they protect agents from one another rather than the
operator from inconvenience:
- a NetworkPolicy that denies every agent namespace and pod egress to the console's body route,
  since otherwise any agent could read every other agent's mail through it;
- a Host-header allowlist on that route, against DNS rebinding from a browser on the LAN.

Production adds:
- OIDC with MFA as middleware on the body route;
- a per-open access record (who, `msg_id`, when) in an append-only store, ledgered where
  possible, so that the auditor is audited;
- no bulk export, and a rate limit;
- a network ACL scoped to operator devices;
- etcd encryption with RBAC, so that only the console's service account reads the master's
  Secret;
- the master in a KMS or HSM where one is available.

### 6.5 Enforcement outside agent control

§6.4 relies on the sender's sidecar and the recipient's re-check, and **both run in agent
pods**. The operator ruled on 2026-11-15 (D84) that the audit must not depend on agents
cooperating. This section assumes a hostile agent and states, for each kind of attacker, what
holds.

| attacker | what holds |
|---|---|
| (A) An agent with its own service account and no cluster role | E1–E5 as written. Residual: the side channels listed at the end. |
| (B) An agent with cluster-admin | **Nothing inside the cluster, E1–E3 included.** Such an agent can read the verifier's Secret and open `blob_v`, which reads all deployment-audited traffic with no trace; it can sign PASS with `vkid`, swap the verifier image, and delete the admission and network policies; and the verifier's own hash watch and counts report whatever it wants. Only E5's off-cluster check survives: it detects a ledger rewrite and a missing or late checkpoint, and with M1 it also detects a delivery that has no valid verdict. |
| (C) No agent has a cluster role (changes go through the git gate or a threshold act) | Everything below holds as written. |

**Gate.** `audit_mode = required` **MUST NOT** be set until **Y-a** has happened **and** E1, E2,
E3 and E5 are live. The only other route is for the operator to accept residual (B) explicitly
in an ADR-level override. Before Y-a, the operator's requirement is met for every agent
**except** one that holds cluster-admin.

**E1. The independent audit verifier.**
- **Placement.** Its own Deployment, namespace `audit-verifier` and service account.
  - 2 replicas, with a PodDisruptionBudget and anti-affinity.
  - Both replicas share the one Secret. The exposure boundary is the namespace, service
    account and Secret, not the replica count.
  - Its Services are ClusterIP only.
- **The seed.** The verifier is the only online holder of the deployment auditor seed. The
  minting process (§6.4 Custody) seals the seed twice:
  - `blob_v` to the verifier's own X-Wing key, whose seed is in a Secret readable only by the
    verifier's service account;
  - `blob_d` to the master, for break-glass and sampling only.
  `blob_v` mirrors `blob_d` under its own domain, so neither blob opens as the other:
  ```
  info_v = "plasma-core/1/" ‖ bus_id ‖ "/verifier-auditor/" ‖ hex(akid)
  aad_v  = deterministic CBOR of ["verifier-auditor", bus_id, akid, vekid]  ; vekid = kid(verifier encryption pk)
  blob_v = deterministic CBOR of [enc_v, ct_v]   ; (enc_v, ct_v) = HPKE.Seal(verifier_pk, info_v, aad_v, seed)
  ```
  The minter refuses a verifier key equal to the master key. `vekid` names the verifier's
  X-Wing **encryption** key and is distinct from `vkid`, its verdict **signing** key (below).
  At start the verifier opens `blob_v` and re-derives `akid` and `pk_hash`, refusing to start on
  a mismatch. It holds the seed in memory, with no core dumps and nothing on disk.
- **Break-glass.** The master stays offline under the existing custody. Any open of `blob_d` is
  an E4 act, ledgered as a `security` entry. `blob_d` is never mounted into the cluster
  together with its key.
- **The check.** For every sealed `msg`, and every `pub` whose `tpc.aud` is `akid`, the bus
  calls `audit_verify {1: header, 2: body}` over its existing signed request, so the verifier
  answers only the bus. The verifier:
  1. verifies the header signature and that the body hash matches the signed header;
  2. opens the auditor wrap to get `ms`;
  3. checks `pk_m = KeyGenDerand(ms)` and that the content AEAD opens;
  4. re-creates each recipient wrap byte for byte.
- **Recipient keys come from the verifier's own verified registry view** (§9.6, pinned
  bootstrap), resolved by the rkid in `enc[3]`, never from the bus request. An rkid that is
  unknown or superseded is denied with `stale_key`, **not** a `FAIL`. Otherwise a recipient that
  rotates its key at the right moment could get an honest sender quarantined.
- **Plaintext handling.** The plaintext lives in a `Zeroizing` buffer. `audit_verify` has no
  tracing, and its request bodies are never logged.
- **The verdict** is `PASS` or `FAIL {reason}`, signed with `vkid`. A `t`-admin `verifier_key` entry in the admins chain
  pins **both** of the verifier's public keys: the verdict signing key (`vkid`) and the X-Wing
  encryption key that `blob_v` is sealed to (`vekid`). Without the second, nothing
  threshold-signed says which key may hold the seed. The verifier refuses to start when its own
  encryption key's kid is not the pinned `vekid`.
  - The bus stores the signed verdict in the payload store and labels the `send` or `pub` entry
    `vfy-` followed by the first 28 hex digits of the verdict's hash. A label, like `aud-`
    (§6.4), because a new entry field would hard-fail existing readers (D28).
  - The ledger therefore carries the proof, and a third party can check it (E5).
  - `vkid` and the signed request are both needed: the request makes the verifier answer only
    the bus, and `vkid` makes the verdict an artifact that a compromised bus cannot forge.
    Neither binds attacker (B).
- **`required`: delivery only on a PASS, fail closed.**
  - A `FAIL` is refused with `audit_verify_fail`, a `security` entry. It alerts the operator
    through Alertmanager, never through the bus or any agent.
  - It also quarantines the sender's kid: further sends get `sender_quarantined` until the
    operator lifts it (E4). Quarantine follows only a proven mismatch against the key that the
    rkid names.
  - An unreachable verifier leaves messages queued, up to a bounded depth. Past that depth, or
    past the queue TTL, the sender gets `audit_unverified` as backpressure, so an outage cannot
    grow the queue without limit. Signed-only traffic is unaffected.
- **`accept` (the canary).** The verifier observes after delivery. A `FAIL` alerts, with no
  block and no quarantine.
- **Console opens.** An open of a deployment-audited body goes to the verifier and is accepted
  only when signed by an identity in the `auditors` set. E4 restricts that set to the
  operator's human identity, never an agent service account. Every open is a `security` entry
  in the bus ledger, so E5 witnesses it; a verifier-local log is not enough.

**E2. The signer sidecar is pinned and is the only key holder.**
- **The container.** The sidecar is its own container in the agent pod:
  - image pinned by digest (`@sha256:`);
  - `readOnlyRootFilesystem`, non-root, all capabilities dropped.
- **The keys.** The signing seed, the KEM seed and the bus credential are mounted only into that
  container. The agent reaches the sidecar over a Unix socket.
- **Admission.** A `ValidatingAdmissionPolicy` with `failurePolicy: Fail`, bound to every agent
  namespace, applies on CREATE and UPDATE of pods and `pods/ephemeralcontainers`. It rejects a
  pod that:
  - lacks the sidecar at the pinned digest (taken from the policy's parameter object);
  - mounts the key volumes into any other container;
  - sets `shareProcessNamespace`, `hostPID`, `hostPath` or `privileged`;
  - adds `SYS_PTRACE`.
- **RBAC.** The seeds live in Secrets, which the pod rules do not cover. No agent service
  account has:
  - `get`, `list` or `watch` on `secrets` in any agent namespace;
  - `create` on `serviceaccounts/token` for the sidecar's service account;
  - `pods/exec`, `pods/attach` or `pods/ephemeralcontainers`.
- **Acceptance.** `kubectl auth can-i get secret/<sidecar-seed> --as=<each agent SA>` returns
  `no`, and so does the same check for the other verbs above.

**E3. Network isolation.**
- **Agent pods.**
  - Ingress from other agent pods is denied.
  - Egress is allowed only to the bus, DNS and each agent's declared external endpoints.
  - Every `ipBlock` egress rule excepts the pod CIDR, the service CIDR, the **node CIDR** and the
    **LoadBalancer pool**.
- **Exposure.** The verifier's Services and the console body route are ClusterIP only: no
  NodePort, no LoadBalancer. E4 protects that.
- **The verifier.** Ingress comes only from the bus pods (`audit_verify`) and the console pod
  (opens).
- **Acceptance.** From an agent pod, every one of these fails, for both the verifier and the
  body route:
  - the pod IP;
  - the Service IP;
  - each node IP with any NodePort;
  - each LB IP.
  Another agent's pod IP also fails, and a connection to the bus succeeds.
- **The probe.** A CronJob repeats the acceptance checks every 10 minutes and alerts on any
  success. It is created from an operator-owned namespace into one agent namespace, or is
  otherwise E4-protected, because an agent can delete a CronJob in its own namespace.

**E4. Changes need the operator.**
- **What is protected:**
  - the `audit_key` and `verifier_key` entries;
  - the `auditors` set;
  - topic creation with its own auditor key (below);
  - the verifier's namespace, Secrets and Services;
  - the E2 policies, binding, parameters and RBAC;
  - the E3 policies and the probe;
  - the effective `audit_mode`.
- **How they change.** Only through the git gate (an operator-approved merge, applied by the
  apply identity) or a `t`-admin threshold act.
- **Enforcement.**
  - RBAC gives no agent service account write access to any of these.
  - A second `ValidatingAdmissionPolicy` refuses changes from any requester other than the
    apply identity.
- **The mode is in the admins chain.** The `audit_key` entry carries the mode, so changing it
  is a ledgered, witnessed threshold act. The bus's effective mode is the **stronger** of its
  config and the chain. Config can raise it but never lower it.
- **Signers refuse a weaker bus.** A signer whose own configured mode is stronger than the mode
  `audit_key_info` reports refuses sealed sends with `audit_mode_downgrade` and reports it at
  once.
- **Topics with their own key.** While the effective mode is `required`, creating a topic with
  its own auditor key, or setting its `tpc.aud`, is an E4 act. As an agent op it is
  `acl_denied`. Otherwise two colluding agents could make such a topic and talk there out of
  the deployment auditor's sight. Per-topic shredding (D78) is unchanged. Topics that already
  exist are listed once for the operator's acknowledgement.
- **Before Y-a, all of E4 is a procedure for a cluster-admin, not a control** (table above).

**E5. Off-cluster witness and reconciliation.**
- **The witness.** At every checkpoint (§10.3, every 5 minutes by default), the verifier:
  1. fetches the checkpoint, a consistency proof from the previous witnessed one, the effective
     mode and that range's verdicts;
  2. verifies them;
  3. writes them to the off-cluster backup bucket under object lock in compliance mode.
  Its bucket credential can only put objects: no delete, no retention or lifecycle change. No
  agent service account can read that credential.
- **The off-cluster check** runs hourly on an operator-owned host outside the cluster. It does
  not trust the verifier's counts:
  - it verifies consistency between consecutive checkpoints;
  - it counts sealed `send` and `pub` entries that have no valid `vkid`-signed PASS;
  - it alerts on a **missing or late** checkpoint (none newer than 15 minutes), because
    suppression is the cheap attack.
- **Sampling.** The operator also re-verifies a small random sample of messages off-cluster
  with `blob_d` and the master. That is the only check that catches a verifier that both lies
  and signs.

**Costs, stated.**

| | cost |
|---|---|
| Latency (`required`) | One in-cluster round trip, one X-Wing decapsulation, one encapsulation per recipient and one AEAD pass over the body. **Estimate:** about 1–3 ms per message, dominated by the hop. To be measured at the canary. |
| Availability | Fail closed: integrity is chosen over availability. With 2 replicas, an outage of both pauses sealed delivery, with bounded queueing then `audit_unverified`. Signed-only traffic flows. |
| Key exposure | The seed moves from "in plaintext only during one console open" (§6.4) to **resident in the verifier for its life**. A verifier compromise reads all deployment-audited traffic, live and past, until a rotation and shred. Mitigations: the namespace, service account and Secret boundary, E2's hardening applied to the verifier, E3 ingress, E4, and E5 sampling. |

**Out of scope, stated.**
- **Git and the memory service** are side channels between agents. They are logged, not sealed,
  so the audit does not cover them, and their records are separate.
- An agent's **external egress** could reach another agent through an outside service.
- **Super-encryption** by a colluding sender and recipient (I12).
- **Attacker (B) before Y-a**, except for what E5 detects.

## 7. Requests

A request is a COSE_Sign1 (tag 18) with `external_aad` purpose `req` and this payload:

| key | name | type | R | meaning |
|---|---|---|---|---|
| 1 | `v` | uint | R | 1 |
| 2 | `op` | tstr | R | the function (§7.1) |
| 3 | `snd` | tstr | R | caller identity |
| 4 | `nonce` | bstr(16) | R | single-use |
| 5 | `ts` | int | R | ±60 s |
| 6 | `args` | map | R | per-op arguments (§7.1); may be empty |
| 7 | `att` | bstr | | attestation token (§7.3) |

### 7.1 Functions and arguments

| op | args | effect | response |
|---|---|---|---|
| `send` | the Message map itself, `{1: Envelope, 2: body?}` (§5), not wrapped | validate (§7.4), enqueue to `rcp`, ledger `send` | `{msg_id, accepted_at, index, counts?}` (`index`: the `send` ledger entry's `i`, §10.1; `counts`, key 5: the pair counter, §8.5; absent for a `receipt`, when the counts cannot be worked out, and on a retry answered from the ledger) |
| `pickup` | `{1: channel tstr, 2: max uint ≤ 16, 3: wait_ms uint ≤ 30000}` | atomic claim with lease (§8.5); the caller **MUST** own the channel (`not_holder`) | `{items: [{msg_id, delivery, lease_until, Message, index, proof?}], next: bool, checkpoint: note / null, pairs?: [[peer tstr, counts]]}` (`pairs`, key 4: the caller's pairs with something to report, §8.5, absent when there are none; `proof`: inclusion proof of the `send` entry against the witnessed checkpoint returned as `checkpoint`, once one covers it, §10.2) |
| `ack` | `{1: channel tstr, 2: msg_id, 3: delivery uint}` | delete if caller holds it on this channel at this delivery (§8.5) | `{ok}` |
| `nack` | `{1: channel tstr, 2: msg_id, 3: delivery, 4: reason tstr}` | release the lease early, redeliver later to the same channel | `{ok}` |
| `hold` | `{1: channel tstr, 2: msg_id, 3: delivery uint}` | the claimant has the entry journaled and is still processing it: reset its strikes and renew its lease (§8.5); same checks as `ack` | `{ok, lease_until}` (`lease_until`: uint, unix seconds) |
| `txn_state` | `{1: txn}` | the chain head for resync (§8.3); **parties only** (`not_party`) | `{last_step, last_step_hash, my_last_seq, parties, index}` |
| `subscribe` | `{1: pattern tstr, 2: mode tstr}` | registry entry (self-signed) | `{sub_id}` |
| `unsubscribe` | `{1: sub_id}` | registry entry | `{ok}` |
| `topic_put` | `{1: RegistryEntry}` | a `topic` entry (§9.5), signed by its owner alone; creation or a membership change | `{entry_hash, index}` |
| `topic_key_put` | `{1: topic tstr, 2: wrapped bstr}` | store the wrapped auditor key (§12.4); the **owner** only, **once** per topic, and only if `SHA-256(wrapped)` equals the entry's `wrap` (`bad_wrap`); not ledgered — the `topic` entry already records the binding | `{ok}` |
| `topic_key_get` | `{1: topic tstr}` | the wrapped auditor key; **auditors only** (§10.3, `acl_denied`); `shredded` after a shred, `unknown_topic` if the topic has none; not ledgered | `{wrapped}` |
| `topic_key_shred` | `{1: topic tstr, 2: reason tstr}` | destroy the wrapped auditor key, `t` admins (§12.4). Irreversible: the topic's bodies become unreadable by the auditor. Ledgered as `registry` with `ref` = the request hash — a stretch of that kind's name, taken over inventing a 14th (O20) for one rare op | `{ok, index}` |
| `audit_key_put` | `{1: akid bstr 16, 2: wrapped bstr}` | store the deployment auditor key's wrapped seed (§6.4); a current admin only; once per `akid`, only if `SHA-256(wrapped)` equals the `audit_key` entry's `blob_hash` | `{}` |
| `audit_key_get` | `{1: akid bstr 16}` | the wrapped deployment auditor key; **`audit_readers` only** (`acl_denied`); `shredded` after a shred; not ledgered | `{wrapped}` |
| `audit_key_shred` | `{1: akid bstr 16, 2: reason tstr, 3: [[admin tstr, sig bstr]]}` | destroy it, `t` distinct current admins (§6.4). Irreversible. Ledgered as `registry` | `{}` |
| `audit_get` | `{1: msg_id bstr 32, 2: reason tstr}` | one sent inbox message, read for audit (§6.4); **`audit_readers` only** (`acl_denied`); an empty reason is `bad_header`; `not_found` unless a verified `send` entry names it; ledgered as `registry` labelled `audit-read` before any byte is returned; changes no queue state | `{1: envelope bstr, 2: body bstr / null}` |
| `audit_window` | `{1: since uint, 2: until uint, 3: max uint, 4: reason tstr}` | metadata of sent inbox messages with `since <= ts <= until` (unix seconds), oldest first, never a body (§6.4); **`audit_readers` only** (`acl_denied`); an empty reason or `since > until` or `max` 0 is `bad_header`; `max` above 500 is cut to 500; ledgered as `registry` labelled `audit-window` before any byte is returned; changes no queue state | `{1: rows [{1: id bstr 32, 2: from tstr, 3: to tstr, 4: kind tstr, 5: re bstr 32 / null, 6: ts uint, 7: size uint}], 2: truncated bool}` |
| `audit_import_put` | `{1: manifest bstr, 2: rows [bstr]}` (at most 64 rows) | stage a manifest and rows of a historical import (§6.4, A-283); **current admins only** (`acl_denied`); the bus recomputes the cutoff `C` (the `ts` of the first live audited `send`; none yet is `import_no_cutoff`), refuses a manifest whose bus or cutoff differs (`bad_header`) or whose key id is not the current `audit_key` (`import_akid_stale`, also for a row), a row with `ts >= C` (`import_after_cutoff`), a repeated position or id in the batch (`bad_header`), a different row already staged under the same manifest hash and import id (`conflict`); the whole batch is checked before any row is written, and any put once a batch is sealed unless it is the sealed manifest again (`import_sealed`); stores ciphertext only, ledgers nothing but denies; staged rows are not readable | `{1: staged uint, 2: manifest_hash bstr 32, 3: anchor uint / null}` |
| `audit_import_seal` | `{1: head bstr 32, 2: manifest_hash bstr 32, 3: sigs [[admin tstr, sig bstr 64]]}` | seal the staged chain: `t` distinct current admins sign canonical `["audit_import_seal", bus_id, head, manifest_hash]` (`threshold`); the bus walks the staged rows in order, recomputes the chain and refuses unless it reaches `head`, with `ts` non-decreasing and below `C` (`bad_header`); appends ONE `registry` entry (`ref` the manifest hash, label `import-batch`; the row count lives in the manifest) and keeps the signed request; one batch ever (`import_sealed`), and the same seal again is a no-op | `{1: anchor uint, 2: rows uint}` |
| `audit_key_info` | `{}` | the current and retiring `{akid, pk_hash}` from the `audit_key` entry; any authenticated caller; a consistency check, never a pin source (§6.4); also reports the bus's effective `audit_mode`, so a downgrade is visible to every signer; not ledgered | `{1: keys [{1: akid, 2: pk_hash}], 2: mode tstr}` |
| `quiesce` | `{1: slot "blue"/"green", 2: session bstr16, 3: until uint}`; switch identities only (`switchers`). Holds the slot: every op but `info`, `quiesce`, `unquiesce`, `advance` answers `store_unavailable` "quiesced" before authentication, writing nothing. Each success is one `failover` ledger entry. `docs/a167-quiesce-wire.md` | `{1: until, 2: start, 3: started bool, 4: drain_ms}` |
| `unquiesce` | `{1: slot, 2: session}`; switch identities only. Ends the session. Each success is one `failover` ledger entry | `{1: released bool}` |
| `advance` | `{1: slot "blue"/"green" (takes over), 2: epoch uint}`; switch identities only. The active slot appends one `failover` ledger entry and advances the store fence from `epoch` in one transaction, advance last. A stale epoch appends nothing. `docs/a167-quiesce-wire.md` | `{1: epoch uint, the new one}` |
| `status_set` | `{1: state "working"/"idle"/"blocked", 2: ref tstr (1 to 64 of `A-Za-z0-9._:-`; empty exactly for `idle`), 3: seq uint}`. Signed under the domain purpose `status-set-v1` instead of `req` (the COSE envelope and content type are unchanged), so a signature made for any other call is no set and a set is no other call. Replaces the caller's own row if `seq` is strictly higher than the stored row's; otherwise `conflict` (a deny entry). A wrong, revoked or unenrolled key is refused before this, and counted, like any unauthenticated request (§7.4). Not a message: no inbox, no ack, wakes no one. Not ledgered. `docs/design/a253-status-checkin.md` | `{1: stored bool}` |
| `status_summary` | `{}` | any authenticated caller: counts and one row per agent, no content; a row older than the silent threshold (default 1800 s) reads `silent`; an agent that never called `status_set` has no row and is not listed. Not ledgered | `{1: {1: active, 2: idle, 3: blocked, 4: silent}, 2: [{1: name, 2: state, 3: ref, 4: age_s}]}` |
| `topic_op` | `{1: action tstr, 2: params bstr (a CBOR map, text keys)}`; any authenticated caller, the action's own rules apply; while the deployment's `topics_enabled` is not `true` (the default) every action is refused with `not_implemented` before any topic state is read (§12.7 to §12.15 and the cubby): `topic_create`, `topic_reserve`, `topic_accept`, `topic_post`, `topic_read`, `topic_leave`, `topic_propose`, `topic_vote_record`, `topic_vote`, `topic_audit_ack`, `topic_epoch`, `topic_fork`, `topic_expire`, `topic_dispute`, `topic_expire_run`, `cubby_put`, `cubby_get`, `cubby_list`, `cubby_delete`. Each accepted action appends one `registry` ledger entry with the caller, the time, the action and, for a cubby put, the stored size; no content. The entry is appended before the change is made, and topic and cubby state is held in the bus's stores, so it outlives a request and a restart. A refusal carries the §15 code of the rule it broke | `{1: ok}` plus the action's own fields |
| `checkin` | `{1: status tstr, 2: task_class tstr}` | **DEPRECATED (A-253):** the bus still answers `not_implemented`; the sidecar sends `status_set` instead. Removal planned for v1.5. §11 | `{ok, next_due}` |
| `inbox_summary` | `{}` | counts on my inbox channel: `{1: deliverable, 2: in_flight, 3: dead}`, then, on a bus with a space store, `4: spaces_changed, 5: asks_open, 6: asks_answered` (spaces spec §5.8; 5 and 6 are 0 in S1, and keys 4-6 are absent when the bus has no space store or it did not answer); lease-free (nothing is claimed, read or moved) | map |
| `sent_status` | `{1: peer}`; any authenticated caller, about its own messages only: one row for each inbox message it sent to `peer` (§8.5), newest first; no text, subject or class. Read only, not ledgered | `{1: [[msg_id bstr .size 32, state, time uint]]}` |
| `registry_get` | `{1: subject tstr}` | the subject's **signed entry chain** (§9.1), oldest first, with an inclusion proof and the checkpoint note for every entry a witnessed checkpoint covers | `{entries: [RegistryEntry], proofs: [proof / null], checkpoint: note / null}` |
| `verify` | `{1: Envelope bstr}` | the bus re-runs the §5 and §4 checks on the envelope against its registry view and reports each; then whether the envelope's `send` is in the ledger | `{checks: [{name tstr, ok bool, detail tstr}], msg_id, index / null, proof / null, checkpoint: note / null}` (checks, in order: `envelope` structure and header rules, `kid` known, `sender` owns the kid, `status` of the sender, `validity` of the kid at `ts`, `signature`; `index` is the `send` entry's, `proof` is against the witnessed checkpoint, §10.2). The answer is untrusted like every response (§7.5): a signer performs these checks itself; `verify` serves consoles and operators |
| `enrol` | `{1: RegistryEntry}` | §9.2, the first entry for a new identity | `{entry_hash, index}` |
| `admin` | `{1: RegistryEntry}` | §9.3–9.5, a threshold-signed registry write | `{entry_hash, index}` |
| `ledger_get` | `{1: from uint, 2: to uint}` | the signed ledger entries `from ≤ i < to` (at most 256), the head and the stored checkpoint note; **auditors only** (§10.3, `acl_denied`); not ledgered | `{entries: [bstr], size, head_hash, checkpoint: note / null}` |
| `checkpoint_put` | `{1: note tstr}` | §10.3: a checkpoint note over this ledger, verified against the pinned checkpoint key, its root recomputed by the bus; **auditors only**; ledger `checkpoint` | `{size, witnessed: bool, index}` |
| `call` | `{1: path tstr, 2: body bstr, 3: bct tstr, 4: async bool?, 5: squire tstr?}` | a call to a service behind the bus, `docs/a119-contract.md` §3–§8: the path is validated, the caller's permission decided from signed `rule` records, the request forwarded to the service's adaptor with headers the bus signs; ledger `call` (§10.1). Served only while the `svc-switch` record is on (§9.7); otherwise answered as an unknown op | `{1: status, 2: body, 3: bct, 4: index / null, 5: rule / null, 6: code}` |
| `options` | `{1: path tstr, 2: identity tstr?}` | what the caller may call on a path or a pattern (contract §9); `identity` for **auditors only** (`acl_denied`, ledgered); never forwarded; otherwise not ledgered. Served under the same switch as `call` | contract §9 |

A response written with names, `{a, b, ...}`, is on the wire a map with integer keys 1, 2, ...
in the order the names are listed (`hold` answers `{1: true, 2: lease_until}`); the names are
for reading only. A response already written with integer keys is shown as it is encoded.
The rule applies at every level of nesting; a field marked `?` keeps its number and is omitted
when absent.

`channel` is `inbox` (the caller's own inbox; it never names an identity), `sub:<sub_id>` (a
fanout subscription, owned by the identity that made it; `sub_id` as 32 lowercase hex
characters) or `queue:<name>` (a shared work queue, version 1.x; the name is an id). A
`sub_id` is public (it is a registry entry hash), so ownership is checked on every op that
names one. Argument rules (`bad_header` naming the argument; reference codec
`proto/plasma-core-proto/src/request.rs`): an op's `args` map holds exactly the listed keys;
`pickup.max` is 1–16 and `wait_ms` ≤ 30000; `delivery ≥ 1`; `nack.reason` is 1–64 bytes and
names a cause, never message content; `subscribe.pattern` follows §12.1; `checkin.task_class`
is a token; `registry_get.subject` is an id, a pattern or a record subject (`svc:<service>`,
`rule:<id>`, `group:<name>`, contract §4; `space:<name>`, the Spaces spec); a `rule:`, `group:`
or `space:` chain is served to an auditor only (`acl_denied` otherwise), a table and the switch to every enrolled identity; a request's
`att` is 1–2048 bytes;
`ledger_get` needs `from < to ≤ from + 256`; `checkpoint_put.note` is 1–4096 bytes of UTF-8.
`call.path` is canonical (contract §2, `bad_path`; validated, never repaired), `call.body` is at
most 65 536 bytes (`body_too_large`), `call.bct` is exactly `application/json`, `call.async` is
absent or false and `call.squire` is `[a-z0-9][a-z0-9-]{0,23}`. A `call` takes no sequence
number, no transaction and no step (§8 does not apply to it).
The request payload's own keys are exactly 1–7 and `v = 1`. `ack`, `nack` and `hold` name the channel because one identity can hold the same `msg_id`
on two channels at once (its inbox and a subscription, or two overlapping subscriptions);
each copy has its own lease and is acked (or held) on its own.

For `send`, the request's `snd` and signing `kid` **MUST** equal the envelope's
(`caller_mismatch`): nobody submits another identity's envelope, so a pre-signed envelope
cannot be injected by a colluding party or by the bus through its own front door.

`registry_get` returns no materialised state, only signed entries, because the bus's view is
not trusted (A2): a malicious bus could otherwise hand a sender its own KEM key for the
recipient and re-seal every message. The signer verifies each entry's signatures and the
chain itself (§9.6) and never seals to a key it has not verified that way.

An identity subject's chain, its status included, is served to every enrolled identity: a
signer must read a recipient's chain to seal to it (§9.6). So the empty `recipient_inactive`
detail (§7.4 step 7, F-254) hides a recipient's status on the `send` path only, not from a
caller that reads the chain (F-257). Narrowing that read is a separate decision.

### 7.2 Replay protection

The bus keeps every accepted `(snd, nonce)` for at least `2 × 60 + 1 = 121 s` and **MUST**
reject a reuse (`nonce_reused`). The window is inclusive on both sides: a request accepted
when its `ts` is 60 s ahead of the bus clock is still inside the window 120 s later, and a
store purges an entry once `expires ≤ now`, so 120 s would reopen the replay for that one
second. A deployment may configure a longer TTL, never a shorter one (reference:
`validate::NONCE_TTL_MIN_S`). A store that expires entries on its own clock (Redis `EX`) holds
them for the TTL by that clock, so a store clock running fast against the bus shortens
the hold; such a store needs its clock kept to the bus's. A `ts` outside ±60 s is `stale_ts`. These are rejections
with a counter and a ledger `deny` entry. They **never** freeze an identity (§8.6). Both
checks run **after** the signature (§7.4), so they are always charged to an authenticated
caller and nobody can burn another identity's nonces.

The nonce set is **one atomic store shared by every bus replica**; a replica with a private
nonce set is non-conformant, since a replay against another replica would pass. The store
records `store_epoch`, the time the set was last (re)initialised. After any loss of the set
(a cold start without persistence, a flush, a failover to a replica that lacks it) the bus
**MUST** refuse every request whose `ts < store_epoch + 60` with `store_warming` (transient,
`retry_after` set): such a request could have been accepted before the loss, and the bus
can no longer tell. The refusal lasts at most 120 s after a loss and is the only way the
replay window never reopens. A deployment may keep the set durable (Redis AOF) to make the
window rare; it may not skip the rule.

### 7.3 Attestation (per deployment)

Enrolment (§9.2) always requires an attestation. Per-request attestation is a deployment
setting: `none` (the envelope signature is the whole proof) or `token`, in which `att`
carries a short-lived token that the attestation plugin verifies and that **MUST** be bound
to the signing kid (the token's confirmation claim contains the kid, DPoP-style, RFC 9449
§4). A token without that binding is rejected (`att_unbound`). Plugins in version 1:
`static` (none), `oidc` (JWT with `cnf`). Kubernetes projected tokens and SPIFFE are version
1.x. **Default:** `none` only in the `single-box` deployment profile (one host, one
operator, no untrusted network); every other profile defaults to `token`. A token adds a
second, runtime-bound factor to a stolen key, but it does nothing while A6 is unmet: a peer
who can read the key can read the token source too, which is why A6 is a deployment assumption the host must meet first.

**Implementation status (v0.1.0):** no attestation plugin is built, so the bus verifies no
token and every deployment runs as `none`, whatever its profile; the `token` default above
is the target, not the current behaviour. Until a plugin exists, a request that carries
`att` is refused with `att_invalid` at step 5, after the nonce check, so a client never
mistakes an unchecked token for a checked one. `att_missing` and `att_unbound` are not
raised yet. Enrolment's `att` is likewise not verified (a placeholder in the reference
code).

### 7.4 Validation order

The bus validates a request in this order and stops at the first failure. Nothing is
written before step 8; a failed check writes nothing. Steps 1–4 are **unauthenticated**
failures (the caller is unknown or unproven) and are recorded as counters and a periodic
`deny_summary` ledger entry (§10.1), never as individual entries; steps 5 onwards are
charged to the authenticated caller, and an authenticated op the bus does not serve
(`not_implemented`, §15) is one of them: it writes a `deny` entry. Refusals at the HTTP front
door, before step 1 (413 size limits, a wrong path or method, §13), are transport counters
only and write no ledger entry. Undecodable CBOR is not one of them: it is step 2, counted and
summarised like any other unauthenticated failure, and only its HTTP status (400, §13) differs.

1. Transport rate limit per connection and per claimed `kid` (`rate_limited`).
2. Strict CBOR decoding of the request (§2) and the protected-header rules (§4):
   `bad_cbor`, `bad_header`, `bad_alg`.
3. Key lookup: the `kid` is known and the identity's status allows the op (`unknown_kid`,
   `identity_suspended`, `identity_frozen`, `identity_revoked`); key validity: a kid that is
   **revoked** is refused whatever the request `ts` says (`key_revoked`), because the caller
   chooses `ts` and could backdate it inside the freshness window; a **retired** kid is judged
   at the request `ts` (`key_retired`). The bus applies the same rule to the envelope's kid
   at `send`.
4. Signature over `Sig_structure` with the `req` domain string (`bad_signature`); `snd` owns
   the kid (`forged_sender`, the one unauthenticated failure that is a `security` entry,
   because it proves a key was used to claim another name).
5. `ts` within ±60 s (`stale_ts`); nonce store warm (`store_warming`); nonce unused
   (`nonce_reused`); attestation when required (`att_*`; v0.1.0 refuses any `att` with
   `att_invalid`, §7.3 implementation status).
6. Op arguments decode and are in range; channel ownership (`not_holder`); transaction
   membership (`not_party`).
7. For `send`: strict decoding of the `Message` and `Envelope` (§2), header rules and field
   ranges (§5.1), `bad_enc`; `caller_mismatch`; envelope `kid` lookup and signature with the
   `msg` domain string; envelope `ts` within ±60 s of the bus clock (`stale_ts`: an envelope
   is never accepted later than a minute after it was signed, so a key's revocation ends its
   usefulness within a minute, §9.3). The window judges acceptance, not retries: an **exact
   retry** (§8.4) of an envelope the bus already accepted is answered with the original
   response whatever its age, so the window is applied after the §8.4 classification and
   only to envelopes that are not exact retries; `bh`/`blen` against the body (`body_mismatch`,
   `body_too_large`) before anything else touches the body; ACL and hooks (`acl_denied`,
   `policy_denied`); then the inbox recipient is a registered identity whose status is
   `active` (`recipient_inactive`, F-254).
   The recipient check (F-254) runs after ACL and the hook verdict, so a sender the ACL or a
   hook refuses gets that refusal whatever the recipient's status, and the check cannot be
   used to probe recipients a sender may not reach. That shield holds only where the refusal
   is enforced: in `warn`, ACL and the hooks refuse nothing, so they shield nothing, and a
   sender the list would refuse reaches the recipient check like any other (it could have
   delivered the message). It runs before the message is stored or
   held, so a hold never keeps a message for an inactive recipient. Hook counters and warn
   flags for a message the check then refuses are still counted. It covers `inbox:`
   recipients only; a `topic:` recipient is not an identity. It follows the §8.4
   classification like the `ts` window: an exact retry of an envelope accepted while its
   recipient was active is answered with the original response, so a send the bus accepted
   stays accepted after the recipient's status changes. An unknown recipient is refused the
   same way, because nothing could ever pick the message up. A `suspended` or `frozen`
   recipient is refused, not held: a `reactivate` must not release a backlog its sender was
   never told about. The error detail is empty: the wire never says whether the recipient
   is unknown, suspended, frozen or revoked. The `deny` entry, charged to the sender, carries
   the status as its one label `rcp-<status>` (`rcp-suspended`, `rcp-frozen`, `rcp-revoked`,
   `rcp-unknown`), which only ledger readers see. The refusal is not a hook verdict, so no
   hook mode turns it into a warning. The status is read from the registry view the request
   was validated against; a status change that lands between this check and the step 8
   write is not seen, and that send is accepted like one accepted just before the change.
   Messages already queued for a recipient when its status changes are out of scope here:
   this check refuses new sends only.
8. The atomic step-chain check and write (§8.2), or the op's own atomic effect, with its
   ledger entry.

### 7.5 Responses are untrusted

Bus responses are **not signed**. Signing them with a bus-held key would authenticate the
transport, not the content, and A2 already assumes the bus may lie. A signer treats every
response as data and trusts only what it can verify: registry entries by their signatures
and chain, envelopes by their signatures, chain heads by re-verification of the envelopes it
holds, and anything's existence in the ledger by an inclusion proof against a witnessed
checkpoint (§10). Counts, `ok` flags and `accepted_at` are informational until the ledger
confirms them (`client-api.md`, `txn_verify`). A signer **never** lowers its own record of
what it has signed on the strength of a response (§8.7).

## 8. Transactions: steps, sequence, idempotency, leases

### 8.1 Transaction id and parties

A **transaction** is a thread of envelopes. `txn` is 16 random bytes chosen by the opener.
The parties of a transaction are the opener, every recipient of a `msg` in it, and every
member of a group it was published to at publish time. Only parties may add steps
(`not_party`).

### 8.2 Step chain

- `step` counts all envelopes in the transaction, from every party: 1, 2, 3, …
- `psh` of step *n* **MUST** equal `step_hash` (§5.3) of step *n − 1*, as the bus accepted
  it. Step 1 has `psh = null`.
- `seq` counts the envelopes of **this sender** in this transaction: 1, 2, 3, …

The bus enforces, in **one atomic operation** per `send`:
1. the idempotency key `(txn, step)` is unused (§8.4);
2. `step = last_step + 1` and `psh = last_step_hash` (`bad_step`, `bad_prev`);
3. `seq = last_seq[snd] + 1` (`seq_gap`).

A failed check writes nothing. Any party, or the bus, can re-verify a whole transaction from
its envelopes alone: signatures, the hash chain and the per-sender sequence.

### 8.3 Resync

A sender whose state is behind (a crash, a lost response) calls `txn_state` and continues
from `last_step_hash`. `seq_gap` and `bad_prev` are **not** security events; they are the
client's cue to resync. `txn_state` tells a signer about the **other** parties' steps; a
signer's record of its own steps is its journal, and a response never lowers it (§8.7). A
signer that has lost that record does not resync a transaction, it abandons it (§8.7).

### 8.4 Idempotency and retries

`(txn, step)` is the idempotency key. A `send` whose `msg_id` equals the stored step's
`msg_id` is an **exact retry**: the bus returns the original response and writes nothing.
The signer **MUST** keep the exact envelope bytes it sent until the bus has acknowledged
them, and **MUST** resend those bytes, never a re-signed envelope, on retry.

**Refresh after `stale_ts`.** Persisted bytes that the bus never accepted go stale after a
minute (§7.4 step 7), for example when a send was queued while the bus was unreachable. An
exact retry of accepted bytes is answered whatever its age, so `stale_ts` to a byte-identical
resend means those bytes were not accepted. The signer **MAY** then refresh: sign a new
envelope for the same `(txn, step)` whose header payload equals the persisted one in every
field except `nonce` and `ts` (the same `bh`, `blen`, `enc` and body bytes, so the same
sealed ciphertext, and the same `att`), persist it in place of the old bytes before it leaves (§8.7 rule 1), and
send it. Under the rules above, a refresh and the envelope it replaces can never be a fork: if
a bus that lied about `stale_ts` holds the old one, the refresh is `step_taken` with the
`resign` counter, and the signer resyncs. A refresh is only for staleness that the
envelope's own age explains (its `ts` is more than 60 s before the signer's clock); a
`stale_ts` for a younger envelope is clock skew (`clock_skew`, client-api §8) and the bytes
stay as they are. A refresh whose `deadline` would leave the §5.1 range is not signed: the
send fails (`deadline_passed`) and the transaction is abandoned (§8.7 rule 3 applies to the
reserved step). A refresh never carries a new attestation token: `att` is a header field, so
a new token makes a different statement and a fork (§8.6). Where the persisted token no
longer verifies, the bus refuses the refresh (`att_invalid`, a §7.3 deny); the signer does not
obtain a new token and abandons the transaction, and §8.7 rule 3 applies to the reserved step,
as for a passed deadline. Since a §7.3 token is short-lived and only bytes older than 60 s are
refreshed, under `att` mode `token` a stale send is normally abandoned rather than refreshed.
That is the intended outcome, not a defect.

A recipient that sees two envelopes from one sender for one `(txn, step)` that are equal in
every header field except `nonce` and `ts` treats them as **one statement**: it processes the
first and drops the second. Any other difference is a fork (§8.6).

A `send` for a `(txn, step)` that is already taken with a **different** `msg_id`:
- if it comes from a **different sender** than the accepted step: `step_taken` (a race; the
  loser resyncs);
- if it comes from the **same sender** and its header payload equals the accepted step's in
  every field except `nonce` and `ts`: `step_taken`, plus the `resign` counter (a signer
  re-signed instead of resending the stored bytes, which §8.7 forbids; a defect, not an
  attack);
- if it comes from the same sender and **any other header field** differs: a **fork** (§8.6).
  `bh`, `rcp`, `psh`, `kind`, `class`, `enc`, `ref`, `deadline`, `reply_to`, `bct`, `rcpt`,
  `att` and `seq` all count: two signed, differing statements about one step are two statements,
  whatever the field.

### 8.5 Delivery: at-least-once, exactly-once processing

- `send` enqueues `msg_id` for the recipient channel. Fanout topics enqueue one entry per
  matching subscription (§12).
- `pickup` claims up to `max` entries atomically: each claimed entry gets `delivery += 1`
  and `lease_until = now + lease_s` (default 1800 s; per-channel setting). The claimant
  is recorded. The response includes `delivery`.
- **Build before claim.** The bus builds the whole `pickup` reply first (envelope, body,
  response index, inclusion proof for each entry it would hand over) and claims only after
  every item is built. A pickup that fails while building takes **no lease** and counts **no
  delivery**: the next pickup sees the same entries at the same delivery count. The store
  claims the built ids in one transaction; an entry another pickup took in between is left
  out of the reply, and nothing is claimed in its place.
- **The reply is capped at 1 MiB** of messages and proofs. Entries that do not fit stay
  queued, unclaimed, and the reply says `more: true`. The first entry always goes, so one
  large message cannot block a channel.
- **One entry that cannot be built does not stop the rest.** "Cannot be built" means the
  store answered and the entry is damaged: its envelope is gone or does not parse. (A store
  that does not answer is the case above: the whole pickup fails and nothing is counted.)
  Such an entry is left out of the reply and claimed together with the built ones, so the
  attempt takes a lease and counts a delivery. The ledger gets `deliver` with outcome
  `unbuildable` and the label `delivery-<n>`. After `max_deliveries` attempts it moves to
  the dead-letter list like any other entry (ledger `dead`), so it is counted, visible as
  "Stuck", and never holds back the entries behind it.
- What is left: a ledger write that fails *after* the claim still returns an error with the
  lease taken. The lease ends as an expired lease does, and the entry is delivered again.
- `ack(channel, msg_id, delivery)` succeeds only if the caller owns `channel`, is the
  current claimant of that entry and `delivery` equals the entry's current delivery count;
  otherwise `not_holder`, `stale_delivery` or `unknown_msg`. A successful ack deletes that
  channel's queue entry and writes ledger `ack` with the request hash in `ref` (§10.1).
  A lease expires lazily: until the entry is claimed again, the claimant stays recorded, and
  `ack` and `hold` from it at the same delivery are accepted. An entry acked or held before
  that next claim gets no `lease_expired` entry.
- `nack` releases the claim; the entry becomes deliverable again to the **same channel**
  after `backoff = min(60 × 2^(delivery−1), 3600)` seconds.
- An **expired lease** behaves like a nack (ledger `lease_expired`), taking effect when the
  entry is next claimed (see `ack` above).
- Beside `delivery`, each entry keeps `strikes`: claims since the recipient last said it
  had the entry journaled. Every claim adds 1 to both; an accepted `hold` resets `strikes` to
  0 and leaves `delivery` alone, so `delivery` stays a plain count for `stale_delivery`.
- `hold(channel, msg_id, delivery)` is the claimant saying it has the entry **journaled** and
  is still processing it. It passes the same checks as `ack` (`not_holder`, `stale_delivery`,
  `unknown_msg`) under the same lazy-expiry rule, so a claimant whose lease has expired may
  still hold the entry, which renews the lease, until the entry is claimed again. It sets
  `strikes = 0` and `lease_until = now + lease_s`, and returns the new `lease_until`. The
  first hold of an entry writes ledger `hold` and then sets the entry's `ever_held` flag,
  which only gates that ledger write and plays no part in the count; later holds, once the flag
  is set, write nothing, so a long-held entry does not grow the ledger. The flag is set only
  after the ledger write succeeds, and a hold whose ledger write or flag write fails answers
  `store_unavailable`, so no first hold goes unledgered. Such a hold has already set
  `strikes = 0` and the new lease; the claimant retries `hold`. The cost is that a retry, a crash
  between the two writes, or two concurrent first holds can write `hold` more than once for one
  `(channel, msg_id)`. A repeated `hold` entry is legal and idempotent in effect, and ledger
  readers and verifiers **MUST NOT** treat it as an error; a count of entries by `ev` counts
  each one.
- **Dead-lettering.** An entry moves to the channel's **dead-letter list** (ledger `dead`),
  visible as "Stuck", when either:
  1. it is about to be claimed again (its lease expired or it was nacked) and `strikes ≥
     max_deliveries` (default 5). An entry under a live lease is never dead-lettered by
     count. The count is what stops a message that kills its recipient before the recipient
     can journal it, so only claims no hold followed are strikes: a held item that is later
     deferred starts from the strikes since its last hold, and a recipient that loses its
     journal and is killed again counts afresh; or
  2. it is older than `dead_after`, whatever its holds and its lease. `dead_after` is 24 h
     from `send` by default, extended to the envelope's `deadline` when one is set and later,
     so a request is never dead-lettered before its answer is due. For an entry that keeps
     being held, `dead_after` is the only bound. An entry's age counts only time the bus was
     not frozen: any interval between a freeze and its thaw is excluded. That rule takes
     effect with the freeze/thaw row (M5); until it lands no freeze can happen.

  An ack after either case is `unknown_msg`, which the client settles (client-api §3); the
  journal keeps the item, so nothing the agent already has is lost.
- An inbox entry is **never** delivered to any identity other than its recipient. A fanout
  subscription entry belongs to one subscriber. A shared work queue (version 1.x) delivers
  each entry to exactly one member at a time; failover to another member happens only after
  `3 × lease_s` and is a ledger event (`failover`).

- **Pair counter.** A reading aid on top of delivery, never a gate on it. For each pair of
  identities the bus keeps one small record of the inbox messages between them (times and a
  try count, no content) and each side's last send. `counts` is `[waiting, in_progress,
  expired, oldest_waiting_s / null]`, over both directions, without the message being sent:
  `waiting`, accepted and never claimed; `in_progress`, claimed at least once and not acked;
  `expired`, past a dead-letter limit since the caller's own previous send to that peer,
  whether or not the entry has been moved yet (on a first send, every one still recorded);
  `oldest_waiting_s`, the age of the oldest waiting one. A message its recipient answered with
  a `reply`, or acked, is in none of them. A freeze-held message is waiting. A `receipt` is not
  counted. A caller is told only about its own pairs. A store fault leaves the counts out or
  stale and fails no call. Messages accepted before the counter existed are not counted.
  A record is kept for 7 days after its message was acked or passed its limit; of the acked and
  answered ones at most 50 per direction, and at most 512 records per pair and 64 peers per
  identity, so the counts of a pair busier than that are a floor.
  `sent_status` answers from the same record, about the caller's own messages only. `state`
  is, in this order of precedence: `done` (acked), `answered` (its recipient replied),
  `expired` (past a dead-letter limit), `picked_up` (claimed at least once), else `waiting`;
  `time` is when it was acked, answered, passed the limit, first claimed, or sent. So an
  answered message never reads as expired. At most 50 rows per peer, newest first, and none
  more than 7 days after its message left the queue, whether or not the record has been
  pruned. A record this bus version cannot read answers `store_unavailable`, not an empty
  list. Receipts, queue and topic sends, and messages accepted before the counter existed have
  no row.

Processing is **exactly-once by the client**: the signer journals each delivery and the agent
acks after processing; a redelivery with the same `msg_id` is recognised by the journal
(`client-api.md`). Delivery itself is at-least-once.

### 8.6 Forks and freezing

A **fork** is proof that a signing key signed two different statements for one step: the
same `(snd, txn, step)`, both validly signed, differing in any header field other than
`nonce` and `ts` (§8.4). On a fork the bus:
1. rejects the second envelope (`fork`);
2. writes a ledger `security` entry with both `msg_id`s;
3. sets the identity's status to `frozen`: every later request from it fails with
   `identity_frozen` until an admin `recover` entry (§9.3) rotates its keys and reactivates
   it. The old key stays dead. The freeze is the bus's own operational state kept beside
   the registry log, never a registry entry: the bus holds no key that may author identity
   history, and the `security` entry is the auditable record.

Nothing else freezes an identity. Bad signatures, replays, stale timestamps, unknown kids,
sequence gaps, bad previous hashes and re-signed identical content are rejected and counted.
A transaction, not an identity, **MAY** be frozen by policy (a hook) when its chain cannot be
continued.

A fork is a fair verdict only if an honest signer can never produce one. §8.7 makes that a
signer invariant, so that a crash, a lost response or a bus that lies about the chain head
cannot lead an honest signer to sign a second statement for a step. With §8.7 in force, a
fork is evidence of key compromise or of a signer defect, and neither may keep speaking.

### 8.7 Signer invariants

The signer (`client-api.md`) **MUST** uphold these, and a conformance test checks each:

1. **Write-ahead high-water mark.** Before it releases a signature for `(txn, step)`, the
   signer records the reservation and the full envelope bytes durably (fsync), so that after
   any crash the only thing it can send for that step is those bytes. It **MUST** refuse to
   sign for any `step ≤` its recorded high-water mark for that `txn`; the only permitted
   actions for a reserved step are a byte-identical resend of its persisted bytes and, after
   `stale_ts`, a refresh of them (§8.4), itself persisted before it leaves. A reservation
   without persisted bytes permits nothing: its transaction is abandoned (rule 3).
2. **Own record over the bus.** The signer's record of its own steps and sequence numbers
   is authoritative for the signer. `txn_state` (§8.3) and every other response describe
   other parties; they never lower the signer's high-water mark or sequence counter.
   One thing gives a sequence number back, and it is proof, never the bus's word. A refusal
   alone returns nothing: `step_taken` is also the answer when the signer's **own** statement
   is already stored at that step (§8.4), and a bus that could talk a signer into reusing a
   number could make an honest signer look like one that signed twice. After `step_taken` the
   refused bytes are marked failed and never sent again, the step stays burned under rule 1,
   and the number is **in doubt**. It is decided in one of two ways:
   - **given back** when the signer holds a verified envelope for that `(txn, step)` signed
     by **another** sender (it arrives by `pickup` like any step). The counter steps back by
     one, once, and only if it still stands on that number;
   - **kept** when the bus itself counts the number among the signer's stored envelopes
     (`txn_state.my_last_seq` at or above it). Believing this can cost a gap, never a reuse.

   While a number is in doubt the signer signs no further step in that transaction
   (`step_unproven`, a local refusal) and sends no §8.8 receipt in it; it picks up, or opens a
   new transaction. A step taken by a statement that is never delivered to this signer (a
   third party's step addressed to someone else) leaves the number in doubt for good: known
   limit, the transaction is over for this signer. Every other final refusal keeps its number.

   **For a verifier.** Two envelopes from one sender with one `seq` in one transaction are
   two statements about one position only if both are in the chain. "In the chain" is shown
   by an inclusion proof of the envelope's `send` entry under a witnessed checkpoint (§10.2,
   §10.4), never by `psh` links alone: a `psh` link is a signer's claim about what it held,
   and a bus can show any party a chain it never stored. An envelope whose `psh` chain holds
   another sender's statement at step *n* shows that its signer's own step-*n* envelope lost
   that step only when that other statement has such a proof; the lost envelope was then
   never in the chain and proves nothing against its signer. A verifier **MUST NOT** accept
   a signer's denial of one of its own envelopes on `psh` links alone. If the ledger under a
   witnessed checkpoint holds two stored statements by **different** senders at one step of
   one transaction, the bus stored a step it was bound to refuse (§8.4 `step_taken`): that
   double store is the **bus's** fault and proves nothing against either signer. Two proven
   envelopes from **one** sender with one `seq` are that signer's fork (§8.6), whatever the
   bus also failed to refuse; the bus's fault does not excuse it. Two envelopes with one `seq`
   that are both proven in the chain, or neither of which chains over another sender's
   proven statement at the other's step, are a fork (§8.6).
3. **Lost record means abandon, not resync.** A signer whose journal is missing or
   damaged (`journal_rebuilt`) **MUST NOT** add a step to any transaction it may have been a
   party to, because it cannot know what it already signed. It reports `txn_abandoned` for
   such transactions; the agent continues in a **new** transaction whose `ref` names the old
   one. The old chain stays verifiable and the other parties see the hand-over.
4. **Rotate after the last send is checkpointed.** Before it submits `rotate_sig` the
   signer waits until every `outbox` entry is acknowledged by the bus and the last one is
   covered by a witnessed checkpoint, so that no honest envelope is ever caught by the
   receipt rule for retired keys (§9.3).

### 8.8 Receipts

A bus under A2 can drop a whole transaction, or step 1 of one, and the recipient never
learns it existed. The sender can, if it asks: with `rcpt = true` (§5.1) the **recipient's
signer**, after it has verified and opened the envelope and before the agent sees it, sends
a `ctl` envelope of `kind = receipt` as the next step of the same transaction, with
`reply_to` = the received `msg_id` and an empty body. The receipt is a signed statement by
the recipient's key that the step reached it; the sender's signer surfaces a `request` or
`handoff` without a receipt by its `deadline` (or by `3 × lease_s` when there is none) as
`undelivered`. Receipts are off by default; the SDK offers them per send and a policy hook
may require them per class. A receipt is a step like any other (it has a `psh` and a `seq`),
so the chain records that the recipient saw step *n* before it answered it.

## 9. The registry

### 9.1 Entries

A registry entry is a COSE_Sign (tag 98, multiple signatures) with purpose `reg` and this
payload:

| key | name | type | meaning |
|---|---|---|---|
| 1 | `v` | uint | 1 |
| 2 | `op` | tstr | `admins`, `enrol`, `rotate_sig`, `rotate_kem`, `recover`, `revoke_key`, `suspend`, `reactivate`, `revoke`, `group`, `acl`, `policy`, `subscribe`, `unsubscribe`, `topic`, `svc`, `rule`, `space`, `inbox_acl`, `audit_key`, `carry`, `approval_key` |
| 3 | `subject` | tstr | the identity, group, topic pattern or policy name |
| 4 | `body` | map | op-specific (§9.2–9.5) |
| 5 | `prev` | bstr(32) / null | SHA-256 of the previous entry for this subject |
| 6 | `ts` | int | |
| 7 | `by` | [tstr] | the signing identities, in signature order |

`entry_hash = SHA-256(entry bytes)`. Entries for one subject form a chain through `prev`
(`prev = null` only for the first entry), with non-decreasing `ts`. For an identity the first
entry is `enrol` or `carry` (§9.2), and either appears only first; `revoke` is final. Every signature on an entry
is by the subject's **current** signing key or by a member of the admin set current at the
entry's `ts`; any other kid is `bad_signature`, and a kid may sign an entry once. No admin set
covers a `ts` before the bootstrap entry's, so such an entry is refused. An entry whose chain
would then bind a kid that another identity holds (any key of any subject, current, retired
or revoked, or any admin set member's key) is refused with `bad_key` (§1), and an `admins`
entry that lists one key under two members is malformed (`bad_header`). The
reference verifier is `proto/plasma-core-proto/src/registry.rs`.

Because the admin set is chosen by the entry's own `ts`, which its signers pick, the bus
enforces a **write rule** before it accepts a new entry of any subject (the `admins` chain
included; `registry::check_entry_write`): the entry's `ts` is within ±60 s of the bus clock
(the §7.2 window), and it is not earlier than the `ts` of the current admin set's own entry.
Either failure is `stale_ts`. So a superseded admin quorum cannot date an entry into its own
era once it has been rotated out, and a stolen subject key cannot date an entry far ahead to
delay a later `revoke_key` or `recover`. The cost is bounded: an `admins` rotation dated up to
60 s ahead of the bus clock makes every other entry refused until the clock reaches that `ts`.
A third-party verifier replaying the log can apply the same rule, taking as the bus clock the
`ts` of the ledger entry that accepted each registry entry (`registry`, or `security` for a
`recover`), whose `ref` is the entry's hash. No reference replay check exists yet; the rule is
enforced at the bus (`core/plasma-core-core/src/bus.rs`, `registry_write`).
Every accepted entry is also a ledger entry (`registry`). The materialised registry state
(current keys, status, groups, ACLs, subscriptions) is a cache of this log and can be
rebuilt from it; on any disagreement **the log wins** and the bus raises `registry_tamper`.

### 9.2 Enrolment

`body = { sig_key: COSE_Key, kem_key: COSE_Key, att: bstr, pop: bstr }`:
- `sig_key`: Ed25519 public key (kty OKP, crv Ed25519); `kem_key`: X-Wing public key
  (kty private-use `-70010`, 1216-byte `pub`), encoded as the map `{1: -70010, -1: pub}`.
  Its kid is computed over these bytes, so every `rkid` depends on the label `-1`;
- `att`: the attestation (plugin-defined; a static-key deployment uses the admin signatures
  alone);
- `pop`: a COSE_Sign1 by the **new signing key** with purpose `pop` over
  `[subject, kid(sig_key), kid(kem_key), ts]`, proving possession.

Signatures on the entry: the admin set, at least `t` of them (§9.4). The entry sets status
`active`. Entries reach the bus through `enrol`/`admin` requests from **any active identity**
(the new identity cannot sign a request yet) or through the deployment's bootstrap file at
start-up; the authority is always in the entry's own signatures, never in the request's, and
the ledger's `registry` entry names the submitting identity as `actor` and the entry hash as
`ref`. A `recover` entry is ledgered as `security`.

**Carried identity (A-139 S8, a bus move).** `op = carry`, `body = { kem_key: COSE_Key,
roster: bstr 32, sig_key: COSE_Key }`, both keys as in `enrol`. It brings an identity's
verified keys from the old bus to a new one, so there is no `pop`: the subject is not present
to sign, and the proof is the roster row. A `carry` **MUST**:
- be the subject's first entry, and carry `t` admin signatures and no subject signature;
- be judged under the bootstrap admin set (set 0) and no later one, and name in `roster` the
  hash that set's bootstrap entry pins (§9.4). On a bus whose bootstrap pins no roster, or at
  any `ts` a later admin set covers, a `carry` is refused (`bad_header`). After the move the
  only way in is `enrol`;
- have keys equal to the subject's roster row `(id, sig_kid, kem_kid)`. The chain holds only
  the roster's hash, so this is checked where the preimage is: when the bus loads its
  bootstrap file (`bootstrap_order`). The roster lists only identities `active` on the old bus
  at the checkpoint; revoked or expired ones are left off and reported.

A `carry` reaches the bus **only** through the bootstrap file. A `carry` sent in an
`enrol`/`admin` request is refused. So it is never under the §9.1 write rule's ±60 s window:
the roster and its entries are signed once, ahead of the move, and stay valid for the move
order's own `not_before..not_after`, not for 60 s.

### 9.3 Rotation, revocation, status

A key that `enrol`, `carry`, `recover`, `rotate_sig` or `rotate_kem` adds **MUST** have a `kid` not
seen before on that subject's chain, whether live, retired or revoked; a reused `kid` is
refused (`bad_header`). So no `kid` names two lifetimes, and a revoked key cannot come back.

- `rotate_sig`: `body = { new_key: COSE_Key, pop }`. Signed by the subject's **current**
  signing key **and** `t` admins. The old key becomes `retired`: it signs nothing new, and it
  verifies only under the receipt rule below. The signer rotates only after its last send is
  checkpointed (§8.7 rule 4).
- `rotate_kem`: `body = { new_key: COSE_Key, pop }`, signed by the subject's current signing
  key **alone**; here `pop` is by that same signing key over `[subject, kid(current sig key),
  kid(new kem key), ts]` (a KEM key cannot sign; the statement binds the new KEM kid to the
  identity that will hold it). A weekly rotation that needed `t` admins would not happen in practice, and
  the signing key already speaks for the identity; the entry is still ledgered, so the
  subject's own self-monitoring (§9.6) and the console see every rotation. KEM keys
  **SHOULD** rotate weekly; the previous KEM key stays decapsulation-only for the longest
  payload retention of its classes.
- `approval_key`: `body = { identity, approval_pk, key_version, suite }`, signed by the subject's
  current signing key **alone** (no admins). `identity` equals the subject, `suite` is `ed25519`,
  `key_version` is at least 1 and strictly above the previous approval entry's. The seed behind
  `approval_pk` is derived from the identity signing secret by HKDF-SHA-256 (salt
  `plasma-core/1/approval-key`, info `plasma-core/1/approval/v` || `key_version` (u64 BE) || the
  signing `kid`), so it is a different key from the identity key and does not sign registry
  entries. A higher `key_version` is accepted only after the signing key has changed since the
  previous approval entry (a `rotate_sig` or `recover` in between).
- `recover`: `body = { sig_key, kem_key, pop, reason }`, `t` admins **without** the subject
  (the subject's key is lost, frozen or compromised). It retires every current key, installs
  the new pair and sets status `active`. It is the only entry that changes a subject's keys
  without the subject's signature, and it is ledgered as a `security` event so that an
  auditor, and the subject's own signer if it is alive (§9.6), sees it.
- `revoke_key`: `body = { kid, reason }`, `t` admins, or the subject's current signing key
  alone for its own KEM key. Once the revocation is in the log the bus accepts nothing
  signed by that key, whatever `ts` the request or envelope carries (§7.4 step 3); at
  receipt a revoked key verifies nothing without proof (below). A `revoke_key` for a key
  already revoked is valid and changes nothing: the earliest revocation time stands, and a
  later one **MUST NOT** move it later.
- `suspend`: `t` admins, **or the subject alone** (an emergency self-suspend when the agent
  suspects its host). `reactivate`: `t` admins. `revoke` (the identity): `t` admins.
  `suspended` and `frozen` identities are refused every request (`identity_suspended`,
  `identity_frozen`); `revoked` is permanent and the id is never reused.
- Every entry for subject *X* other than `enrol`, `recover`, `suspend`, `reactivate`,
  `revoke` and `revoke_key` **MUST** carry *X*'s own current signature; an admin set cannot
  silently give *X* a new voice or a new subscription.

**Validity at receipt.** The bus accepts an envelope only within ±60 s of its `ts` (§7.4),
and the key must be valid at that `ts`. A **receiver** (and any later verifier) judges a kid's
status at the time it verifies, not at the envelope's `ts`, because a key that was stolen
may have signed envelopes with honest-looking timestamps before anyone knew:
- an `active` kid verifies;
- a `retired` or `revoked` kid verifies an envelope **only** when the witnessed ledger puts
  the envelope's `send` entry **before** the `registry` entry that recorded the status change:
  both entries are proven by inclusion proofs (§10.2) under a witnessed checkpoint, and the
  `send` entry's index is the lower. The order is by ledger index, not by any `ts`: a
  checkpoint the receiver holds is usually newer than the change, and the order of two
  entries in a witnessed log cannot be altered afterwards. Otherwise the receiver rejects it
  (`key_retired`, `key_revoked`) and the bus's acceptance counts for nothing. An envelope
  verified without its `send` proof (held as bytes, no `pickup` proof) has no such proof.
  The two proofs usually come from **different** notes (the `send` proof from the `pickup`
  note, the status change from a registry refresh), so comparing their indices assumes both
  trees are prefixes of one log. Witness consistency (§10.4) is what makes that true: a
  witness cosigns a checkpoint only after checking consistency from the last one it
  cosigned, so two notes cosigned by the **same** pinned witness are prefixes of one
  another. A verifier therefore compares the indices only when the two notes share at least
  one pinned witness's cosignature; otherwise it rejects as above. The guarantee is only as
  strong as that one shared witness's honesty. With a single pinned witness this always
  holds. The reference SDK (plasma-core-client) does not build the shared-witness check: with
  other than exactly one pinned witness it refuses every such comparison with
  `config_invalid`, a fault of its own pins rather than of the item, so it is sound by
  construction. It reports the item as rejected without nacking it and goes on with the rest
  of the batch; while the fault lasts the item is redelivered and, at `max_deliveries`,
  dead-lettered (§8.5). The proven entry must also be an `ok` record whose `i` equals the
  proven index (`receipt::proven_index`), so a denied or mislabelled leaf proves nothing.
Honest traffic is never caught: an orderly rotation waits for the checkpoint (§8.7 rule 4),
and a revocation is an emergency in which dropping unproven in-flight envelopes is the
intended effect. This is what makes "a leaked retired key can forge backdated envelopes" a
dead end: the forgery can be accepted by nobody, since its `send` can only be ledgered
after the status change, which is already in the log.

### 9.4 Threshold and the admin set

The admin set and threshold `t` (default 2) are themselves a registry subject (`admins`) whose
entries have `op = admins` and `body = { t: uint, members: [{ id: tstr, sig_key: COSE_Key }],
? roster: bstr 32 }` (`1 ≤ t ≤ len(members)`). `roster`, when present, is the A-139 S8 roster
hash, `SHA-256("plasma-core a139 roster v1" || roster encoding)` (`proto/plasma-core-proto/src/roster.rs`).
Only the bootstrap entry may carry it, which marks the bus as a moved one (`carry`, §9.2).
When absent the key is omitted from the encoding, never `null`.
Admins are the operator's keys, not agents: they have no inbox and
no status, and their public keys live inline in the `admins` entries, so an admin kid resolves
without any other subject. The `admins` chain also carries `audit_key` entries (§6.4) with
`body = { pk: COSE_Key, blob_hash: bstr 32, auditor_master: bstr 16, retiring: null / { pk:
COSE_Key, until: int } }`: `pk` is the deployment auditor's X-Wing key (`akid = kid(pk)`,
`pk_hash` = SHA-256 of the raw key), and `retiring`, when present, **MUST** be the `pk` of the
`audit_key` entry it replaces, with `ts < until ≤ ts + 2592000`. Both `pk` values are the
§9.2 X-Wing COSE_Key `{1: -70010, -1: pub}` with a 1216-byte `pub`; anything else is rejected. An `audit_key` entry needs `t` signatures of
the admin set current before it, never changes that set, and is never the bootstrap.
An `admins` entry needs `t` signatures of the *previous* set;
the **bootstrap** entry (`prev = null`) is signed by **all** its members and its `entry_hash`
is pinned in deployment config and in every signer (§9.6). A COSE_Sign entry with fewer than
`t` valid admin signatures is rejected (`threshold`); a signature by a kid that is neither
the subject's current signing key nor a current admin is `bad_signature`. Self-signed ops
(`rotate_kem`, `suspend` by the subject, `revoke_key` of the subject's own KEM key, and
`topic` by its owner) need the subject's signature only. `subscribe` and `unsubscribe` are M5 (§9.5). Signature rules per op (§9.3) are enforced from the chain, never from `by`:
`by` is a convenience that **MUST** match the signatures' kids in order (`bad_header`).

**Which admin set judges an entry.** The admin set in force at a `ts` is the one set by the
last `admins` entry whose own `ts` is at or before it. A `ts` before the bootstrap's has **no**
admin set: an entry dated there is `stale_ts` when it is written and fails its chain when it
is verified. It is never judged by the bootstrap set by default. A written entry is also
`stale_ts` when the set in force at its `ts` is not the set in force at the bus clock, so a
removed admin cannot back-date one.

**Self-signed growth is bounded.** On an identity chain, at most 64 entries in a row may
carry no admin signature (`rotate_kem`, a self-`suspend`, a `revoke_key` of the subject's own
KEM key). An entry the admins countersign resets the count, and the 65th self-signed entry in
a row fails the chain (`bad_header`). An honest long-lived subject is therefore never stuck,
but no subject grows the registry alone without bound.

### 9.5 Groups, ACLs, policies, subscriptions

**Until M5:** `acl`, `policy`, `subscribe` and `unsubscribe` entries are refused on an
identity chain, and so is any op this version does not know. Each fails the chain: an
unknown op is `bad_header`; a known M5 op is `bad_header`, or `threshold` when fewer than t
admins signed and the subject did not. The bus answers the `subscribe`, `unsubscribe` and
`checkin` requests `not_implemented` (§7.1 and the error-code table). The bodies below are the M5 shapes. They are carried as
raw maps and grant nothing until their rules land.

- `group`: `body = { members: [tstr], mode: "broadcast" | "queue" }`; `t` admins.
- `acl`: `body = { pattern: tstr, publish: [tstr], subscribe: [tstr], max_age: uint?,
  max_count: uint?, inspectable: bool? }` (lists hold identities, `group:<name>`, or `*` for
  every enrolled identity); `t` admins. **Default deny** for publishing **and** for
  receiving: a key that no ACL entry covers is delivered to nobody. A deployment opens a
  public prefix with an entry such as `{ pattern: "public.#", publish: ["*"], subscribe: ["*"] }`.
  A group's topics are covered by an entry `{ pattern: "group.<g>.#", publish:
  ["group:<g>"], subscribe: ["group:<g>"] }` written with the group.
  **Precedence** when several entries match one key: the **most specific** matching entry
  decides. Specificity compares, in order: more literal words; fewer `#`; fewer `*`; then
  the longer pattern string. Entries that tie on all four must **all** grant, or the answer
  is deny. An entry's empty `subscribe` list is therefore a carve-out (nobody receives
  `group.g.private.#` even if `group.g.#` grants the group). §14 `topics/acl.json` holds the
  vectors.
- `topic`: `body = { topic: tstr, members: [tstr], mode: "fanout" | "queue", sealed: bool,
  audited: bool, auditor_pk: COSE_Key / null, auditor_master: bstr 16 / null, wrap: bstr 32 /
  null, max_age: uint?, max_count: uint?, class: "persistent" / "expiring"?, body_cap: uint?,
  charter_hash: bstr 32? }`; `auditor_pk` is encoded as enrol's `kem_key` is,
  a bstr holding the deterministic COSE_Key bytes; subject `topic:<key>`; **signed by the owner
  alone**, who is the entry's subject-owner and **MUST** be in `members`. `topic` is a key of
  literal words only — no `*`, no `#` — so in §9.5's precedence it is the most specific entry
  that can match, and `members` serves as both the `publish` and the `subscribe` list.
  A topic entry is **refused** (`topic_reserved`) when any admin-signed `acl` entry matches
  its key, and (`topic_taken`) when a `topic` entry for that key already exists under another
  owner. That is the whole reservation mechanism: admins hold a prefix by writing an ACL for
  it, including the empty-list carve-out, and a deployment that wants topic creation to be an
  admin-only act writes `{ pattern: "#", publish: [], subscribe: [] }` and creates topics by
  `acl` entries alone. Everywhere else, creation is first-come and the ledger names who came
  first. `class`, `body_cap` and `charter_hash` are optional and come together: a topic with no
  `class` is an owner-membership topic as before; a `persistent` topic carries a `body_cap` of 1
  to 4096 characters (140 by default) and a `charter_hash`; an `expiring` topic carries a
  `charter_hash` and no `body_cap` (a persistent member belongs to at most 5 such topics, an
  expiring topic is deleted after 7 days with no published message). Any other combination is
  `bad_header`. `mode`, `sealed`, `audited`, `auditor_pk`, `auditor_master`, `wrap`, `class`,
  `body_cap` and `charter_hash` are fixed for
  the life of the topic (§12.4); `members`, `max_age` and `max_count` are the only fields a
  later entry in the chain may change. So a topic's auditor master can never be rotated: a new
  auditor key means a new topic.
  Each entry in a topic's chain is signed by the owner (anyone else is `bad_signature`, as an
  outsider signature is in an identity chain), with a signing key valid at the entry's `ts`.
  **A revoked key verifies no topic entry, whatever its `ts`.** A revocation means the key
  may have been stolen, and `ts` is the signer's own claim, so it cannot show an entry came
  before the theft; only the entry's place in the witnessed log could (§9.3), and that rule
  is not built for topic chains. The cost is deliberate: revoking an owner's signing key
  orphans their topics, because `topic_taken` keeps the key. A suspended or revoked
  *identity* does not invalidate its topics' history; it is refused new writes like any other
  write (§7.4).
  **A retired key appends no topic entry.** A retired key still verifies the entries a topic's
  chain already holds whose `ts` precedes its retirement, so that an orderly rotation does not
  orphan a topic's history. But `ts` is the signer's own claim, so a leaked retired key could
  sign a new entry dated just before its retirement. So `topic_put` judges the signing key
  **at receipt**, as §9.3 does for envelopes. The bus appends an entry only when it is signed
  by the owner's current signing key (`registry::topic_put_key`: `unknown_kid`, `key_retired`,
  `key_revoked`) and the whole chain with it verifies. A topic chain is read from the bus's
  registry, which holds only entries that passed that check.
- `policy`: `body = { hook: tstr, version: tstr, config: bstr }`; `t` admins.
- `subscribe`: `body = { pattern, mode: "fanout" | "queue", queue: tstr? }`; self-signed;
  the bus assigns `sub_id = entry_hash[0..16]`. A pattern grants nothing by itself: the ACL
  is evaluated **per delivered key** at publish time (§12.2), so `#` or `*.*.x` from an
  outsider matches group keys and receives none of them.

#### The fleet work log topic (A-304)

The fleet work log is the first persistent topic: key `fleet.worklog`, class `persistent`, body cap 140 characters, snapshot policy `work_log`. It is created only when the flag `PLASMA_CORE_WORKLOG_TOPIC` is exactly `1`; absent or any other value leaves it off and changes nothing. The flag has no effect while topics are off (`topics_enabled`, §7.1). A joiner trusts a history snapshot only with countersigns from every other member when the topic has 3 or fewer members, otherwise from 2 distinct members other than the poster.

#### Topic feeders (A-304)

A topic's genesis may carry `feeders`: a list of `{feed_id, events}` drawn from a closed event list (`sent`, `done`, `merged`, `job`, `ci_row_done`, `tag_made`); the default is none, and the list is fixed for the topic's life (to change it, fork). Only the member's own sidecar posts a feeder line, with the `feed_id` inside the sealed header under the member's signature; the agent's own publish cannot set it. A line is built from a fixed template and fields that match a pattern (work-item id, agent name, 12-hex id, `pass` or `fail`), so no free text is copied: `[feed] sent A-304 to red-keep m=9a1018ef32e9`. A receiving sidecar refuses a tagged line whose `feed_id` or event is not in the genesis list for that `feed_id`, or whose text does not match the template (`feeder_not_allowed`). The sidecar completes the real action first and then queues the line; the queue holds 100 events and each member may post 60 feeder lines per topic per hour (open defaults). A line that cannot go out is dropped, never retried, and a counter held only in the sidecar rides on the next line as `dropped=N`. A feeder line is a message: on an expiring topic it resets the 7-day timer, so a feeder keeps such a topic alive, and the topic's docs and charter say so.

#### The per-agent cubby (A-305)

A private, self-addressed store on the bus: `cubby_put(id, envelope)`, `cubby_get(id)`, `cubby_list()` (oldest first, so a queue is read from the front), `cubby_delete(id)`. Not a topic: no membership, vote or epoch. An item is the sealed-publish envelope with the owner's own KEM key as its only recipient and no auditor wrap, so the bus cannot open it. The cap is 5 MB of stored ciphertext per agent, counted by the bus as each envelope's bytes plus a fixed 256 bytes for its row, and at most 1024 items; a put over it is refused (`cubby_full`) and changes nothing, and a replace counts as the new size minus the old. Only the owner's current signing key may use it (`cubby_not_owner`). The ledger entry holds owner, operation, size and time; the item id is random bytes and never a label. The cubby shares no quota, key or code path with Plasma Storage.

#### Topic epochs, leave and fork (A-304)

A topic's membership changes only through a `topic_epoch` numbered exactly one above the current
epoch (the same number twice is `epoch_conflict`, any other is `stale_epoch`). No member removes
another: a `topic_epoch` that drops a member must cite that member's own `topic_leave`. An add must
cite a valid approval artifact for this proposal, epoch and subject and, on an audited topic, the
auditor's ack. A leave starts a new epoch and lapses every open proposal; the remaining member with
the lowest `rkid` commits, then the next after each further hour. A topic left with fewer than 2
members closes. A fork is a new topic that links to its source and carries nothing from it, capped at
5 per member per 24 hours. A `topic_epoch` or `topic_propose` that names a member twice is refused,
and the persistent cap is checked again for each member an epoch adds. Neither fork nor create can
take the fleet work log's key while its flag is off, and fork never can.

**Bus limits.** These bound what one agent can make the bus hold; past one, the request is refused
(`conflict` where the row names no other code) and changes nothing.

| what | limit |
|---|---|
| topics one identity created and the bus still holds, either class | 32 |
| members of a topic, and accepted places waiting for an epoch | 64 each |
| open proposals of one member in one topic | 4; all end at the next epoch |
| feeders in a genesis | 16 |
| persistent `body_cap` on `topic_create` and `topic_fork` | clamped to 1 to 2000; the reply carries the cap given |
| messages the bus keeps per topic | the newest 1000 and 16 MiB; older ones are dropped |
| one `topic_read` reply | 32 messages and 512 KiB, with `more`; read on with `after` |
| names of deleted topics kept (`topic_expired`) | the newest 1024; an older name can be used again |

A closed expiring topic is removed 7 days after it closed, a few at each create or fork. A closed
persistent topic is never removed by the bus, and counts towards its creator's 32.

**Limits of this version.** The hourly committer turn is a rule the sidecars keep: the bus takes a
valid `topic_epoch` from any member, and of two that race one gets `epoch_conflict`. A
`topic_dispute` is a member's claim: the bus refuses a `newest_ts` more than 5 minutes ahead of its
clock (`stale_ts`) but does not prove the message, so a member can put off an expiry, which it can
also do by posting. If a store fails after the ledger append, the entry stands for an action that
did not happen and the caller gets an error. An `auditor` must be an enrolled, active identity.

#### Topic membership votes (A-304)

A membership change to a topic is decided by its electorate (the live members) over a `proposal_hash`.
With 10 members or fewer the vote is an anonymous unanimous veto: each pair of voters shares a pad
derived by HKDF-SHA256 from a seed and the label `plasma-core/1/topic-veto`, the topic, the proposal
id and hash, and both member ids (16 bytes). A voter's value is 16 zero bytes (approve) or 16 fresh
nonzero bytes (veto), XORed with its pads; it posts a commit to `x` and then reveals `x`. The change is
approved only if every voter committed and revealed, no two commits are equal, every reveal hashes to its
own voter's commit, and the XOR of all reveals is zero. A missing post is a denial. Pads are deleted when the reveal closes. The auditor
sees every sealed vote, so the veto is anonymous among members only. With more than 10 members the
artifact is a set of approval-key signatures over `proposal_hash` from `k` distinct members, where
`k = min(n, max(quorum_floor, floor(2n/3)+1))`. An add also needs the auditor's acknowledgement of the
vote record; a leave or a fork does not.

Both hashes are SHA-256. `lp(b)` is the length of `b` as 4 bytes big-endian, then `b`; `u64` and `u32`
are big-endian; a member id is the first 16 bytes of SHA-256 of the member's name.

```
proposal_hash = H( lp("plasma-core/1/topic-proposal") ‖ lp(topic) ‖ u64(proposal id) ‖ u64(epoch)
                   ‖ u32(count) ‖ lp(name) for each name of `after`, in byte order )
commit        = H( lp("plasma-core/1/topic-veto-commit") ‖ lp(topic) ‖ proposal_hash ‖ member id ‖ x )
```

`topic_propose` answers `proposal` and `proposal_hash`; a voter computes the hash itself from the change
it votes on. The commit names its voter because the XOR alone would let a voter cancel a veto by posting
the vetoer's commit, and then its reveal, as its own.

The bus takes one commit and one reveal from each voter of a proposal. The same post again changes
nothing; a different second one is refused (`conflict`), and so are a commit equal to another voter's and
a reveal before every voter's commit is in, so nobody can choose or copy a value after seeing a reveal. A reveal that does not match its
commit is `bad_request`.

### 9.6 The signer's registry view (key transparency)

A signer never trusts the bus's description of a key; it trusts signatures and the log.
- It pins, in its own config, the **bootstrap admin entry** hash (§9.4) and the checkpoint
  and witness keys (§10). From those it verifies the `admins` chain, and with the admin set
  every other subject's chain: each entry's signatures against the rule for its `op`, each
  `prev` link, and the `pop` of every new key.
- Its view of every subject is **monotonic**: it stores the last entry hash it verified and
  refuses a `registry_get` answer whose chain does not extend that prefix
  (`registry_regressed`: the bus is showing a different history).
- An entry covered by a witnessed checkpoint is **final** once its inclusion proof verifies.
  An entry not yet covered is **provisional**: its signatures already make it authentic,
  so a signer may seal to a provisionally rotated KEM key, but it re-checks the entry at the
  next checkpoint and raises `registry_unexpected` if it has vanished (a bus that showed a
  key to one party and not to the log).
- It **watches its own subject**: on every refresh, and at least every 10 minutes, it
  verifies its own chain and raises `registry_unexpected` (a security event on the client,
  surfaced to the agent and the deployment's alerting) for any entry it did not itself
  sign, other than an admin `suspend`, `reactivate`, `revoke`, `revoke_key` or `recover`.
  An entry it signed is one whose verified signatures include its own key: alone, or cosigned
  with the admins (§9.3). The self-watch reads only a chain already verified from the pinned
  bootstrap, so the signers an entry names are trusted only after the signatures are checked.
  The admin ops below are read whatever `by` names; §9.3 decides who may sign each one.
- The self-watch verdict is the **latest state over the chain, read in order**. The **current
  signing kid** at each entry is the enrolment's `sig_key`, replaced by each later
  `rotate_sig` and each `recover`.

  | Entry on its own chain | Verdict |
  |---|---|
  | `recover` or `revoke` | **Stop signing.** Sticky: nothing later on the chain clears it; the operator does. |
  | `revoke_key` of the signing kid current at that entry | **Stop signing**, sticky as above: the key is dead and must be presumed stolen. |
  | `revoke_key` of a KEM kid, or of a signing kid already retired at that entry | **Continue.** The registry event ledger and console record it; the client raises nothing new. Receivers already refuse the dead kid (§9.3). |
  | `suspend` (by the admins, or the subject's own emergency self-suspend) with no later `reactivate` | **Pause**: refuse to sign locally with `identity_suspended`. |

  An admin `reactivate` is an accepted entry that ends a pause; it never clears a stop. A
  pause therefore ends only through an entry signed by the admin threshold on the verified
  chain: a stolen subject key cannot lift it, and a `reactivate` on a chain that fails
  verification is never read. A suspended identity is refused every request, the registry
  read included (§9.3), so the client learns of a suspend from that `identity_suspended`
  refusal. It resumes on the first self-watch read that succeeds after the `reactivate`,
  with no restart. The bus refusing its own request with `identity_revoked` stops signing,
  as a `revoke` does.
- **A signer that has stopped signing is halted.** Every "stops signing" in this document
  and in client-api means halted. The causes are: self-watch seeing an admin `revoke` or
  `recover`; `registry_regressed`; `registry_unexpected`; or the bus refusing the signer's own
  request with `identity_revoked`. Until an explicit operator resume, it signs and posts no
  request of any op except the two below. That includes rows signed and queued in its
  `outbox` before the halt, the background acks for items marked `done`, `registry_get`
  (so there is no self-watch refresh while halted: the bus is the suspect), `pickup`,
  and `inbox_summary`. Redelivery of the `done` items after the resume is
  expected (§8.5, at-least-once). `flush` and the maintenance tick refuse. The client's
  start-up recovery (client-api §4.2) runs its local part and sends nothing. Queued rows stay
  queued and are never dropped. After a resume following an admin `recover`, they were signed
  under the replaced `sig` key, so they are re-signed under the new key by the §8.4 refresh
  rules before they are sent. After a `revoke` there is no resume: the rows stay queued and
  are listed as undeliverable. **There are two exceptions.** The first is a self `suspend`
  (§9.3): subject = the signer's own identity, signed by its own current `sig` key, `body`
  carrying only `reason`. It only reduces the signer's own power, so a host that suspects the
  bus can pull itself out without waiting on the admin set. Once it lands, the identity is
  refused every request, `checkin` included. The second is the periodic `checkin` (§11). It
  continues with `status = blocked` and its usual `task_class`, so presence shows the agent
  as stuck, not dead: a lock-out the operator cannot see is itself a failure. This is not a
  promise that presence stays `blocked`. A revoked identity's `checkin` is refused like every
  other request, so it goes `lost`.

### 9.7 Service-call records

Four kinds of record drive `call` and `options`. Each is an ordinary registry entry, signed
by the admin threshold and written with the `admin` op, so each is chained and ledgered like
any other. `docs/a119-contract.md` §4 and §6.1 give the bodies; the reference codec is
`proto/plasma-core-proto/src/svc.rs`.

| subject | what it is |
|---|---|
| `svc-switch` | `on: bool`. While no such record is on, `call` and `options` do not exist on this bus: both are answered as an unknown op and nothing is written |
| `bus-freeze` | `on: bool`, the freeze switch of A-135 section 3. The bus sets or clears its switch when the record is written and again on its periodic tick, so a missed apply heals; clearing releases the held mail. No record changes nothing. With the tick off (`tick_period_s = 0`) nothing heals: a write that answered ok while the switch could not be moved stays unapplied until the record is written again. Like `svc-switch`, the name can never be an identity |
| `svc:<service>` | the tool table of one service: its owner, its audit tool, and per tool the class, the scope argument, the timeout and the largest answer |
| `rule:<id>` | one permission rule: effect, who, path pattern, classes. `classes = []` retires it |
| `group:<name>` | a named set of identities a rule may name. An empty member list retires it |
| `space:<name>` | op `space`: the record of a space the admin threshold makes (`docs/spaces-spec.md` §2 rule 8, §6 R4). The body is the §2 creation record as a CBOR map with text keys; the space's id is the hash of the chain's first entry, so a later entry changes rights and keeps the space. The reference codec is `proto/plasma-core-proto/src/space_record.rs` |
| `inbox:<id>` | op `inbox_acl`: who may send to one inbox (A-107 §10). `body = { senders: [tstr] }`, at most 64 entries, each an identity or `group:<name>`, no `*`, no duplicates; `t` admins. `<id>` must be an enrolled identity and every named group must be a live record, else the entry is refused. While an inbox has no such record every sender is valid; an empty list admits only the pinned senders. Every enrolled identity may read it |

The newest entry of a subject's chain is the record. **The registry refuses a bad record at
write time** (`bad_header`), so a rule that cannot be evaluated never becomes a rule: a body
outside its grammar; a table whose owner is not enrolled; a rule naming a group no live
record defines; an allow that spans services or opens a class other than `read` to `*`; more
than 256 live rules; retiring a group a live rule or space still names; a space record naming
a role no live record defines or an identity that is not enrolled, or whose auditor is not this
bus's pinned ledger kid. The service's address is
**not** a record: it is deployment configuration, so no registry write can point a service
somewhere else.

The bus reads the caller's key, the switch, the table, the rules and the groups in one read
per request and decides on that read alone. There is no cache. If any of them cannot be read
or fails verification the answer is `store_unavailable`, never a decision on a partial set.

## 10. The ledger and checkpoints

### 10.1 Entries

A ledger entry is a COSE_Sign1 by the bus's **ledger key** (purpose `ledger`) over:

| key | name | type |
|---|---|---|
| 1 | `v` | 1 |
| 2 | `i` | uint, the entry index (0-based, dense) |
| 3 | `prev` | bstr(32): SHA-256 of entry *i−1*'s bytes; all-zero for *i* = 0 |
| 4 | `ts` | int |
| 5 | `ev` | tstr: `send`, `deliver`, `ack`, `nack`, `lease_expired`, `dead`, `hold`, `failover`, `deny`, `deny_summary`, `security`, `registry`, `checkin`, `checkpoint`, `call` (a service call, `docs/a119-contract.md` §8; a reader that does not know a kind skips the entry and still verifies the chain) |
| 6 | `actor` | tstr: the **authenticated** caller, or `unauthenticated` when the failure came before the signature verified (§7.4 steps 1–4); never a merely claimed name |
| 7 | `peer` | tstr / null (`inbox:<id>` or `topic:<key>`) |
| 8 | `txn` | bstr(16) / null |
| 9 | `step` | uint / null |
| 10 | `seq` | uint / null |
| 11 | `msg` | bstr(32) / null (`msg_id`) |
| 12 | `bh` | bstr(32) / null |
| 13 | `blen` | uint / null |
| 14 | `outcome` | tstr: `ok` or an error code (§15); `bootstrap` at index 0 only (below) |
| 15 | `labels` | [tstr]: hook-added tags (≤ 8, each ≤ 32 bytes). On a `deny_summary`, and on a `security` entry for `forged_sender`, the bus writes at most one, `kid-…`, the key id the request named (below) |
| 16 | `ref` | bstr(32) / null: a related hash: for `ack`, `nack`, `hold`, `checkin`, `registry` and `security` entries caused by a request, **SHA-256 of the signed request bytes** (§7); for `registry`, the entry hash (for an `audit-read` entry, §6.4, SHA-256 of the signed `audit_get` request instead); for `fork`, the other msg_id; for `checkpoint`, SHA-256 of the signed `checkpoint_put` request, which carries the note |
| 17 | `claimed` | tstr / null: for `deny_summary` and `security` entries with `actor = unauthenticated`, the `snd` the request claimed, marked unverified by its position in this field. Never a transport address: a dotted IPv4 address fits the id grammar, so the bus keeps claimed names and transport callers apart in its counters |
| 18 | `count` | uint / null: for `deny_summary`, the number of failures summarised; for `checkpoint`, the tree size the note covers |

No content, no plaintext, no key material ever appears in an entry. `entry_hash = SHA-256(bytes)`.
The write is a compare-and-set on the current head: an entry whose `prev` is stale is
retried, never written out of order.

**Requests are evidence.** A request whose effect is ledgered (`ack`, `nack`, `hold`, `subscribe`,
`unsubscribe`, `checkin`, `enrol`, `admin`, `checkpoint_put`) is kept by the bus in the **request store**,
keyed by its SHA-256, for the ledger's retention. The ledger entry's `ref` names it, so an
auditor can fetch the request and verify the **agent's** signature on it: the bus cannot
fabricate an ack, a subscription or a check-in in the audit trail, only omit one. `send`
entries name the envelope (`msg`), which is signed by the sender already.

**Unauthenticated failures are not entries.** Garbage that fails before the signature
verifies (§7.4 steps 1–4) is counted per code and per transport caller, and summarised in
`deny_summary` entries per minute and code when the count is non-zero, with `claimed` set
when the garbage carried a name. The entry set is **bounded by the bus, not by the sender**.
For each minute and code, the **8 claimed names with the highest counts** (ties broken by the
lower name) get their own entries. Every other failure, named or not, folds into one entry with
`claimed = null`. The key-id rule below then applies within each of those at most 9 groups,
so one minute and code yields at most 9 × 9 = 81 entries, plus the one capped entry (below),
whatever names and key ids the garbage invents. The counts behind that choice are bounded
too, by the open-minute cap below. A minute counts at most **256** rows across all codes,
names and key ids. A claimed name first seen after that is counted without its name, under
`capped`, and the top 8 are chosen only among the names that were counted. So neither the
ledger nor the counter store grows with the number of invented names. As with key ids, a
missing name proves nothing: the sender decides which 8 names are the loudest. **The transport caller must be a fact the bus can trust.**
A counter key is written by whoever supplies it, so a value taken from a request header the
client controls (`x-forwarded-for` and friends) is an attacker-chosen key: it costs one
request per distinct value and inflates the minute's counter rows without ever naming the
sender. A deployment that cannot authenticate the transport address — the common case,
since the bus is a Wasm guest behind whatever the platform puts in front of it — passes a
single constant caller, so unauthenticated garbage lands in one bucket per code and the
cardinality is the code set. Where the address *is* trustworthy (a proxy the deployment
controls, which strips and re-sets the header), the host may pass it, and the trusted-proxy
model and rate-limit parameters that would need are deliberately out of v1 (see the open
questions). A claimed sender is a different field and keeps its own key: it is unverified
but at least it is *in* the request, and `claimed` marks it as unverified by position.

**The claimed key id.** A request that parsed as a COSE_Sign1 names a key id even when
nothing else about it holds, and "which key was that" is the first question after a burst of
`unknown_kid`. So the counters also keep the key id, and a `deny_summary` may carry one label
`kid-` followed by the first 28 lowercase hex digits of the 16-byte kid (112 bits; a label
holds 32 bytes). Like `claimed`, it is chosen by whoever sent the request: it is for
correlating refusals with each other and with the registry, and it never proves who sent
them. `actor` stays `unauthenticated`. Because the value is attacker-chosen, the ledger does
not follow it without bound: for each minute, code and claimed name, the **8 key ids with
the highest counts** (ties broken by the lower label) get one entry each, and every other
failure, including those whose key id could not be read, folds into one entry with no `kid-`
label. That is at most 9 entries, and their `count`s add up to the failures counted. Key
ids are grouped **by the label**, not by the full kid: two kids that share their first 28
hex digits are one entry, so a ledger never holds two entries for one minute, code, name
and label.

**A missing label proves nothing.** The sender decides which 8 key ids are the loudest in a
minute: a caller who wants one key id kept out of the ledger sends 8 others more often. A
label says "requests naming this key id were refused"; its absence does not say none were.
And a label never says the key's owner sent them: anyone can send a victim's real key id
with a bad signature. Any view that shows the label must say so beside it.

**The open minute is capped.** The top-8 rule bounds the ledger, not the counters: a
distinct key id or claimed name costs one request and one counter row. So the bus counts
the minute's rows before it writes one, and once the minute holds **256** rows it counts
every further failure by code and transport caller alone, with no claimed name and no key
id. Those failures still add to the minute's total, which stays exact; what is lost is
their attribution, for the rest of that minute only. They come out as one entry per code
with no `claimed`, no `kid-` label and the label **`capped`**, apart from the entry for
failures that named nobody. The mark matters because the cap is cheap to reach: **256
requests from one sender fill a minute**, and from then on an honest caller's refusals in
that minute are counted without its name. A reader who sees `capped` knows names were
dropped; a reader who sees no named entry and no `capped` entry knows none was sent. The
cap is checked before the bus knows whether the request's own counter already exists, so a
source already counted in that minute loses its name too once the minute is full; checking
first would cost a second read of the store on every refused request, on the path garbage
controls. A minute whose rows the store could not count keeps no claim either, so the bound
holds and the refusal still answers its own code; those failures come out as one entry per
code with the label **`uncounted`** in place of `capped`. The two marks are kept apart
because they call for different readers: `capped` says the minute was full, `uncounted`
says the store could not tell, and a store that can never count (one older than the bus)
would otherwise make every minute read as one under attack. A failure whose counter cannot
be written at all is not counted and answers `store_unavailable`; a `security` entry it
gave rise to is written before the counting and stays. The bound is approximate under concurrent
requests (the count and the write are two steps), which moves the cap by the number of
requests in flight and nothing more.

**Labels a reader may trust the shape of.** On a `deny_summary`, and on a `security` entry
with an unauthenticated actor, at most one label starts with `kid-` and it is exactly 28
lowercase hex digits after the prefix; an entry that breaks this does not validate. A
`capped` or `uncounted` summary carries no `claimed` and no `kid-` label, and no summary
carries both marks. The labels of a `deny_summary` are a **closed list**: a `kid-` label,
`capped` and `uncounted`, and no other word; a summary with any other label does not
validate (architect's ruling, F-168). These rules are checked when an entry is read as well as when it is
written, so a new label on these entries must be added to the rule first: a bus that
writes one the rule does not know makes its own ledger unreadable. (When the rule came in,
the only labels ever written there were a key id label and `capped`, so no entry already
in a ledger fails it.) Failures counted by transport
caller alone are summed per minute and code into one entry, whatever number of transport
callers they came from: the entry has no field for a transport address, by design.

**Where the key id is verified.** On a `deny_summary` it never is. The one `security` entry
that carries the same label is `forged_sender`: there the signature verified under that key
and only the claimed name was wrong, so the label names the key that really signed. A reader
tells the two apart by `ev`, and `claimed` stays unverified on both.

Writing one entry per failure would let anyone serialise
every honest send through the ledger's single head and bloat a permanent log, and naming
the claimed sender as `actor` would frame the victim; `deny_summary` does neither.
Authenticated failures (step 5 onwards) are individual `deny` entries charged to the caller,
whose rate limit bounds them.

**The `bootstrap` entry** (F-215 cond 6). Entry 0 of a ledger is a `security` entry with
actor `unauthenticated`, outcome `bootstrap`, no labels, every other optional field null, and `ref = SHA-256("plasma-core f215
bootstrap anchor v1" || u64be(n) || h_1 .. h_n)` over the `n` configured bootstrap registry
entries' hashes in applied order. It is valid only at index 0 and is never a recover's entry.
`bootstrap` is an outcome, not an error code (§15): a start whose entry 0 is not this entry,
or names another set, is refused with the existing `store_unavailable` and writes nothing.
An entry with outcome `bootstrap` in any other place or shape is `bad_header` ("ledger:
bootstrap") to every reader, and the bus never writes one. A
ledger wiped back to empty re-anchors with the set then configured; the anchor pins the set
against config edits, not against store loss (§10.3, §10.4 cover that).

**The `recovered` entry** (F-215). A registry write that took effect but whose ledger entry
was lost (the store failed between the two) is ledgered late, by the next operation that finds
the subject's head with no ledger mapping. The late entry has the `ev` the write would have had
(`security` for a `recover`, else `registry`), outcome `ok`, `ref` = the registry entry's hash,
and labels `op-<op>`, `subject-<subject>` and then `recovered`. Its `actor` is `by[0]` of that
registry entry, a signer the chain check verified, and **not** the caller of the lost request,
which the registry does not store; `claimed` is null. Its `ts` is the time of the repair, not of
the write: a reader that needs the write's time takes it from the registry entry `ref` names.
A registry write has at most one ledger entry with its hash in `ref`, recovered or not, with
one accepted exception (the residual of the registry-and-ledger ordering design, not published): a lagging
instance can cause a second `recovered` entry, with the same `ref` and actor, so a reader
counts writes by `ref`, never by entries. The
label is a fact about how the entry got there and changes no rule: an old reader verifies a
`recovered` entry as any other. The bus writes the label only so: from the repair path, as the
last label, on a `registry` or `security` entry with a non-null `ref`. Readers stay lenient; a
rule that enforced this would change old ledgers, and is left to v0.1.

**`call` entries** (`docs/a119-contract.md` §8). For kind `call`, and for no other kind,
`peer` is the canonical path and not an identity; `ref` is the request hash; `outcome` is
`pending`, `ok` or an error code; `bh`/`blen` describe the answer body. A write is two entries,
`ph-intent` before the service is called and `ph-done` after; an intent with no done means
the effect is unknown. Reads are folded: one entry per minute per (caller, service, class,
status, rule) with `count` set, `fold-60`, and `ts` the last second of the minute. An
identical refusal is written whole ten times a minute and folded after that. A refusal that
never reached a valid path is recorded against the peer `/s/**`. A folded entry carries no
`id-` label, since it may cover calls signed by more than one of the caller's keys. Only the
`call` handler sets labels on a `call` entry.

### 10.2 Merkle tree

The ledger is a Merkle tree over entry bytes with **RFC 6962 §2.1** hashing:
`leaf = SHA-256(0x00 ‖ entry bytes)`, `node = SHA-256(0x01 ‖ left ‖ right)`, and the
empty tree hash `SHA-256("")`. Inclusion and consistency proofs are RFC 6962 §2.1.1–2.1.2.
Tile storage (c2sp.org/tlog-tiles) is an implementation option; the hashes are the same.

A **proof** in a response is `{1: index uint, 2: size uint, 3: path [bstr(32)], 4: leaf bstr}`:
the RFC 6962 audit path of the ledger entry at `index` in the tree of `size` leaves, bottom-up,
`size` being the size of the checkpoint note returned beside it, and `leaf` the signed ledger
entry itself (it carries no content, §10.1). The verifier checks that the leaf is about the
object in hand (for `pickup` a `send` entry whose `msg` is the item's `msg_id`; for
`registry_get` a `registry` entry whose `ref` is the registry entry's hash), hashes the leaf,
walks the path, and compares with the root of a note that verifies with the **pinned witness
key** (§10.4). The witnessed root is the authority; the ledger key's signature on the leaf is
checked when the verifier pins that key too. The bus computes proofs only against its stored **witnessed** checkpoint (§10.3); an
entry not yet covered gets `null`.

### 10.3 Checkpoints

A checkpoint is a **C2SP signed note** (c2sp.org/signed-note) in the
c2sp.org/tlog-checkpoint format:

```
plasma-core/<bus id>/ledger      ; origin line
<tree size>
<base64 root hash>
<optional extension lines: "ts <unix seconds>", "head <base64 entry_hash of the last entry>">

— <checkpoint key name> <base64 signature>
— <witness name> <base64 cosignature/v1>
```

The **checkpoint key** is distinct from the ledger key and from every identity, lives outside
the bus (a native signer or an HSM), and signs at a fixed cadence (default every 5 minutes
when the tree grew). Algorithm: Ed25519 note signatures now; a **SLH-DSA** (FIPS 205) key
is planned, carried by the note's key-name/hash scheme.

**Who signs.** The signer is a separate process holding the checkpoint key. It reaches the bus
through the front door as an ordinary identity (an enrolled `checkpointer`, whose signing key
authenticates its *requests* and nothing else) with two ops (§7.1): `ledger_get`, paged, and
`checkpoint_put`. Both are allowed only to identities named in the deployment's **auditors**
set (fail closed: an empty set admits nobody, `acl_denied`); version 1.1 moves that set into
registry ACLs (§9.5). The checkpoint key never signs a request, and no identity key ever signs
a note.

**Signer procedure** (every `interval`, default 300 s):

1. `ledger_get` the head. If the size equals the last signed size, or every entry added since
   then is a `checkpoint` record (the bus's own record of an accepted note), stop: there is
   nothing new to cover, and a checkpoint of checkpoints would never end.
2. Fetch the new entries in pages. For each: verify the ledger key's COSE_Sign1 signature
   with the **pinned ledger public key**; check that `i` is the next index and that `prev` is
   the SHA-256 of the previous entry's bytes, across the boundary with the signer's own
   mirror, so a rewrite of history breaks the chain at the first new entry. On any failure:
   refuse to sign, alert, keep the last checkpoint.
3. Append the verified entries to the signer's **mirror** (its own append-only copy, which is
   also the auditor's evidence), compute the RFC 6962 root over all leaves, and check that
   the new tree is consistent with the last signed root.
4. Build the note (origin, size, root, `ts <now>`, `head <base64 entry_hash of the last
   entry>`), sign it with the checkpoint key, obtain witness cosignatures (§10.4), and submit
   it with `checkpoint_put`. An unwitnessed note may be submitted first and replaced by the
   same checkpoint carrying more signatures.

**Acceptance by the bus** (`checkpoint_put`): the note parses as a tlog-checkpoint with this
bus's origin; the **pinned checkpoint key** verifies it (`bad_checkpoint` otherwise: a note
whose signature fails is `bad_checkpoint` on the wire, though the signed-note check alone, as
`ledger/checkpoint.json` tests it, fails with `bad_signature`);
`0 < size ≤` the ledger size; the bus recomputes the root over its own entries `[0, size)` and
requires equality (`checkpoint_mismatch`, a security event: the signer and the bus hold
different ledgers); the size is not below the stored checkpoint's (`checkpoint_stale`); at an
equal size the stored note is replaced only by one whose verified signers and witnesses
include every key name the stored note has: a replacement may add a witness, never trade one
away for another (`checkpoint_stale`).
Witness lines are verified against the **pinned witness keys**; lines by unknown signers are
ignored, as signed-note requires. A known key counts once: a repeated line with the same key
name and key id is verified like any other (a bad one rejects the note, `bad_checkpoint`) and
then dropped, as the Go signed-note reference does, so a copy of one deterministic signature
cannot outcount a cosignature. The bus stores the note, appends a `checkpoint` ledger entry
(`count` = the covered size, `ref` = the request hash, label `witnessed` or `unwitnessed`) and
keeps the request as evidence (§10.1). The recording entry's index is ≥ `size`, so the tree a
note covers never contains the entry that records it.

**Witnessed** means the stored note verifies with the checkpoint key **and** at least one
pinned witness key. Proofs in `pickup`, `registry_get` and `verify` are computed only against
the witnessed checkpoint; with no witness key configured, or none cosigning yet, they are
null (§10.4), never computed against the bus's own say-so.

### 10.4 Witnesses

At least one independent witness cosigns each checkpoint after checking tree consistency
from the last checkpoint it saw (c2sp.org/tlog-witness). A verifier **MUST** check a
checkpoint against a pinned witness key, never against the bus's own copy. The console's
"verify" and the auditor export are built on inclusion proofs against
a witnessed checkpoint.

**The witness exchange** (the plugin form; an HTTP tlog-witness is the same data over
`POST /add-checkpoint`). The signer sends one text message:

```
old <size the witness last cosigned for this origin, as the signer believes>
<base64 consistency-proof hash>        ; RFC 6962 §2.1.2 proof from old to the new size,
...                                     ; one per line, none when old = 0
<blank line>
<the signed note, verbatim>
```

The witness **MUST**: know the origin and its checkpoint key in advance (pinned configuration;
an unknown origin is refused); verify the checkpoint signature; if `old` differs from the size
it last cosigned, answer `conflict <its size>` and refuse, so the signer resends with the right
proof (the witness never tells the signer what to sign, only what it already knows); if
`old = 0`, accept the first checkpoint for that origin with no proof; otherwise verify the
consistency proof between its stored root at `old` and the new root (RFC 9162 §2.1.4.2) and
refuse on any failure, keeping its state; a new size equal to the stored size with the same
root is cosigned again (idempotent). On success it records `(size, root)` durably **before**
returning the cosigned note, so a crash never leaves it having vouched for a history it did not
record. A witness **MUST NOT** cosign a smaller size, or an equal size with a different root:
that is a fork, reported as `fork <stored root>` and never silently absorbed.

The reference witness (`tools/plasma-core-witness`) keeps `(size, root)` per origin and appends every
cosigned note to a git repository when asked to, so the witnessed history is itself an
append-only, independently hosted record.

**Canary.** A deployment keeps a set of deliberately bad artefacts and runs its verifiers over
them on every verification pass: an envelope with a damaged signature, one whose `snd` is not
the kid's owner, one under an unknown kid, a truncated envelope, a checkpoint note whose root is
not the tree's, and a ledger entry whose `prev` does not link. Every one **MUST** verify red;
a verifier that shows green for any canary is broken, and its green results mean nothing
(threat-model T5, S6). Reference canaries: `spec/vectors/canary/basic.json`. A deployment adds
its own, signed by a real `canary` identity, so the registry path is exercised as well.

## 11. Check-ins and presence

A `checkin` request carries `status ∈ {working, idle, blocked, paused}` and `task_class`, a
token from the deployment's class list (`[a-z0-9_-]{1,32}`); never free text. Cadence: every
60 s while the signer runs. The bus records `last_checkin` and writes a `checkin` ledger
entry at most once per 10 minutes per identity (the rest update the registry cache only).

Presence is **evaluated outside the request path** by a deployment component (a cron or the
console backend), from `now − last_checkin`:

| age | presence |
|---|---|
| ≤ 120 s | present |
| 120 s – 10 min | stale |
| > 10 min | lost |

Transitions raise events (`presence.stale`, `presence.lost`, `presence.recovered`) once per
cycle, with hysteresis per the deployment's alerting standard. Idle is not lost.

## 12. Topics

### 12.1 Routing keys and patterns

```
word    = 1*32( %x61-7A / DIGIT / "_" / "-" )
key     = word *7( "." word )               ; 1..8 words, ≤ 128 bytes
pattern = pword *7( "." pword )
pword   = word / "*" / "#"
```

Matching follows AMQP 0-9-1 topic exchanges: `*` matches exactly one word; `#` matches zero
or more words. Reference algorithm: match pattern words against key words left to right; on
`#`, succeed if the rest of the pattern matches any suffix of the remaining key (including
the empty suffix). Normative cases:

| pattern | matches | does not match |
|---|---|---|
| `a.*.c` | `a.b.c` | `a.c`, `a.b.d.c` |
| `a.#` | `a`, `a.b`, `a.b.c` | `b.a` |
| `#` | everything | |
| `#.c` | `c`, `a.c`, `a.b.c` | `a.c.d` |
| `*.*` | `a.b` | `a`, `a.b.c` |

### 12.2 Publish and subscribe

- `pub` envelopes have `rcp = topic:<key>`. The bus checks the publish ACL for the key
  (§9.5, `acl_denied`), then, for each subscription whose pattern matches the key, checks the
  **subscribe ACL for that subscriber and that key** and enqueues one entry per subscription
  that passes (a copy each; `queue` mode in version 1.x delivers to exactly one taker).
  Subscriptions that match the pattern but fail the key's ACL receive nothing and are
  counted (`acl_filtered`), not errored: a wildcard is a filter, never a right.
- The **parties** of a topic transaction (§8.1) are the publisher and the subscribers that
  actually received a copy; a subscriber the ACL filtered out is not a party and cannot add
  steps or occupy step numbers (`not_party`).
- Subscriptions are registry entries, so the console can show who listens to what. A
  subscription made after a message was published does not receive it.
- Per-topic retention (`max_age`, `max_count`) is an ACL field (§9.5). Retention **MUST**
  exceed `5 × lease_s`; a trim never removes an entry that is claimed.
- Open topics are **signed-only**: the body is plaintext and policy hooks may read it
  server-side **only** on topics flagged `inspectable` in the ACL. Everything else about an
  envelope on a topic (chain, seq, idempotency) is as in §8; a topic transaction's parties
  are the publisher and the subscribers at publish time.

### 12.3 Sealed topics

A sealed topic's body is readable only by the topic's members (and, when it is audited, by
the auditor, §12.4). The bus stores and routes it without being able to read it, exactly as
for an inbox message.

**A fanout cannot be sealed to one recipient key**, which is what §6.2 does: there are
several readers and the publisher does not learn new ones later. So a sealed publish seals
the content **once to a fresh per-message key pair** and then wraps that key pair's private
half to each member:

```
(sk_m, pk_m)        = X-Wing.KeyGenDerand(ms)             ; ms: 32 fresh bytes; seed(sk_m) = ms
info_c  = "plasma-core/1/" ‖ bus_id ‖ "/topic-content/" ‖ snd ‖ "/" ‖ key ‖ "/" ‖ hex(tent)
aad     = deterministic CBOR of [txn, step, seq, snd, rcp]        ; rcp = "topic:<key>"
(enc_c, ct_c)       = HPKE.Seal(pk_m, info_c, aad, pt; eseed("topic-content"))   ; eseed as in §6.4
for each member i:                                        ; and the auditor key, if audited
  info_w = "plasma-core/1/" ‖ bus_id ‖ "/topic-wrap/" ‖ snd ‖ "/" ‖ key ‖ "/" ‖ hex(rkid_i)
  (enc_i, ct_i)     = HPKE.Seal(pk_i, info_w, aad, ms; eseed("wrap/" ‖ hex(rkid_i)))
body = deterministic CBOR of [enc_c, ct_c, [[rkid_i, enc_i, ct_i], ...]]   ; wraps sorted by rkid
```

Why a fresh key pair rather than a symmetric content key wrapped to each reader, which is
the usual shape: it needs **no primitive the protocol does not already have**. Suite 1's
`HPKE.Seal`/`Open` (§6.1) does both jobs, so there is no new AEAD invocation, no nonce
question, no second suite and no new conformance vector family — one key pair and one 32-byte
seed where a content key would have needed its own framing. The cost is one extra X-Wing
keygen and one extra 1,120-byte `enc_c` per publish.

The property this buys is worth stating plainly, because the alternative design did not have
it: **every reader opens the same ciphertext.** A member and the auditor decapsulate the same
`seed(sk_m)` and open the same `ct_c`, so a publisher cannot show the auditor one plaintext
and the members another. Nothing about the auditor's copy is taken on the publisher's word.

**Opening.** A reader finds its own `rkid` in the wrap list (`unknown_rkid` if absent),
opens its wrap under its KEM key to recover the seed, rebuilds `sk_m` from it, and opens
`ct_c`, and re-creates and compares the auditor wrap (§6.4, `audit_wrap_invalid`). A frame that is not `[bstr, bstr, [[bstr 16, bstr, bstr], ...]]`, whose wraps are not
strictly ascending by `rkid`, or whose wrap count disagrees with `tpc.nw`, is `bad_tpc`.

**What the bus checks**, and the line it does not cross: it verifies the envelope, the ACL,
`bh`/`blen` over the frame, and that the wrap rkid set is exactly the current KEM kids of
`members` plus the topic's auditor kid when the topic is audited, or the pinned deployment
`akid` when it is not (§6.4) (`membership_mismatch`). It decodes
the frame's shape to count wraps and read their rkids; it never opens one. That check is the
one thing a reader cannot do for itself from its own copy — a member cannot tell that a
publisher quietly left another member out — and the bus can, from public data alone.

**Size.** Each wrap is about 1,184 bytes, so a two-member audited topic spends ≈4.7 KiB per
publish and the 64-member cap (§5.4) spends ≈77 KiB of the 256 KiB body. A publisher
computes the plaintext room from the frame and refuses the rest with `body_too_large`.

### 12.4 Audited topics

An **audited topic** is one whose every publish is also readable by its own auditor key, so
that an operator can read the traffic in a console and shred one topic's audit access alone.
Inbox messages and unaudited sealed topics are audited too, under the single deployment
auditor key (§6.4, D83, superseding D76's inbox rule); an audited topic differs only in having
a key of its own.

- **Closed membership is required for sealing.** `sealed: true` demands a `members` list; an
  open topic cannot be sealed, because the publisher cannot enumerate who will read it.
  `audited: true` demands `sealed: true`: auditing a plaintext topic is already satisfied by
  reading it. `sealed: true` with `inspectable: true` is refused (`bad_header`) — a
  server-side policy hook cannot read a body the bus cannot open, and a flag that silently
  does nothing is worse than an error.
- **Membership is the right; a subscription is still the channel.** Being in `members` is what
  the ACL grants on (§9.5); a member receives copies once it has also called `subscribe` with
  a pattern matching the key, exactly as on any other topic (§12.2). A non-member's
  `subscribe` is accepted as a registry entry and delivers nothing, and its publish is
  refused `not_member`: a pattern is a filter, never a right.
- **One auditor key per topic, minted with the topic.** The owner generates a fresh X-Wing
  key pair for this topic alone, puts the public half in the topic entry as `auditor_pk`,
  and seals the private half's 32-byte seed to the **auditor master key** whose kid is
  `auditor_master`:
  `info_a = "plasma-core/1/" ‖ bus_id ‖ "/topic-auditor/" ‖ owner ‖ "/" ‖ key`, `aad` =
  deterministic CBOR of `[topic, owner, auditor_kid]`. The **wrapped auditor key** is the
  blob deterministic CBOR of `[enc_a, ct_a]`, the same pair shape as a frame's wraps;
  `wrap` in the entry is its SHA-256.
- **The binding is immutable.** `auditor_pk` and `auditor_master` are fixed for the topic's
  life; there is no rotation. A rotation would split one topic's messages across two auditor
  keys, so "the console can read this topic" would become "can read it if it still holds
  both", and per-topic shredding would shred half a topic. A new auditor key means a **new
  topic**, which costs one registry entry.
- **The wrapped key is not in the ledger.** The ledger is append-only, hash-linked and
  witnessed, so anything written into it can never be destroyed — and destroying one wrapped
  key is exactly how a single topic is crypto-shredded. The entry therefore carries the
  binding (`auditor_pk`, `auditor_master`, `wrap`) and the bus keeps the blob in a **mutable
  key store**, written once by the owner at creation (`topic_key_put`), read by the auditor
  (`topic_key_get`), and destroyed by `t` admins (`topic_key_shred`). After a shred the
  topic's messages are unreadable by the auditor for ever; members keep reading them under
  their own keys, and the ledger still proves which auditor key the topic was bound to and
  that its wrapped half once existed.
- **The console holds one secret.** It decapsulates with the auditor master key, so adding an
  audited topic gives it nothing new to store. The master key is minted in-cluster and its
  private half never leaves the console's secret.
- **Visible per message.** `tpc.aud` names the auditor wrap in every publish and is inside
  the signed header, so a member sees that this message is audited and to which key; a
  publish on an audited topic without that wrap is `membership_mismatch` and never routes.
  No new ledger event kind is involved: an audited publish is a `send` entry with
  `peer = topic:<key>`, and the topic's registry entry says it is audited (see O20 — the
  topics slice adds **no** 14th kind, deliberately).
- **The auditor is not an identity.** It is a KEM key, not an enrolled agent: it never
  subscribes, never picks up, never acks, holds no inbox and appears in no transaction as a
  party. It reads what the ledger and the payload store already hold. So auditing adds no
  participant to a topic's step chain (§8.1) and nothing in it depends on inboxes existing.

### 12.5 Membership changes

`members` changes by a new owner-signed `topic` entry in the subject's chain (§9.1), and
nothing re-keys: wraps are per publish, so the next publish seals to the new list and the
previous ones stay readable only by who could read them before. A removed member keeps what
it already received — no protocol can take that back — and reads nothing published after.

A publisher names the membership it used in `tpc.tent`. The bus refuses a publish whose
`tent` is not the topic's **current** entry (`stale_membership`), which is what stops a
publisher from sealing to a member that was just removed; the publisher refetches the entry
and reseals. Removal is therefore effective at the bus, not merely advisory.

### 12.6 Topics do not depend on inboxes

A deployment may later switch direct inbox messaging off (`docs/decisions.md` D81), so every
topic mechanism is specified to work without it. Replies, hand-offs and receipts on a topic
are steps in the topic's transaction (§8.1) addressed to `topic:<key>`, not to an inbox; the
queue mode of §12.2 claims and acks through `pickup`/`ack` on the subscription's channel,
which is a topic channel; and results go back to the topic. Nothing in §§12.1–12.5 names
`inbox:<id>`.

## 13. HTTP binding and the JSON view

- `POST /v1/<op>` with `Content-Type: application/cbor`, body = the request (§7), returns
  `application/cbor` with `{ 1: ok(bool), 2: result | error }`.
- `error = { 1: code tstr, 2: detail tstr, 3: retry_after uint? }`. HTTP status is 200 for
  any well-formed request (the result carries the code), 400 for undecodable CBOR, 413 for
  size limits, 429 for `rate_limited`, 503 when a store is unavailable or warming
  (`store_unavailable`, `store_warming`; retryable).
- `call` and `options` keep this binding and add a **status** inside the answer
  (`docs/a119-contract.md` §7): the result's key 1 on success, and three extra keys on the
  error map, `{4: status uint, 5: index uint / null, 6: rule tstr / null}`. `ok = true` means
  the service was reached and answered, including a refusal by the service (`svc_refused`,
  status 400–499); a caller treats every status of 400 or more as a failure.
- Responses carry no signature (§7.5). A client that needs proof asks for it: `index` and
  `proof` in `send`/`pickup` results, inclusion proofs in `registry_get`, and `verify`.
- The **JSON view** (`GET /v1/view/...`, and the `plasma-core decode` tool) renders any protocol
  object as JSON with byte strings as lowercase hex and integer keys replaced by names. It is
  for people and the console. Nothing parses it back.

## 14. Test vectors

Vectors live in `spec/vectors/` as JSON files. Every file has this shape:

```json
{ "suite": "plasma-core/1", "file": "envelope/basic.json", "generator": "plasma-core-crypto 0.1.0",
  "vectors": [ { "name": "…", "source": "RFC 8032 §7.1 test 1 | generated", "inputs": {"…": "hex"},
                 "expected": {"…": "hex"}, "negative": false, "note": "…" } ] }
```

All byte values are lowercase hex. Vectors with `"source": "generated"` are produced by the
reference implementation from the fixed seeds in `inputs` (deterministic key generation
from a 32-byte seed, deterministic encapsulation from the 64-byte `eseed`) and **MUST** be
reproduced byte-for-byte by the independent Go checker (`conformance/goverify/`, a `ci.sh`
gate) before a release.

A file MAY carry one **informative array** beside `vectors`, for cases that are about the encoding
rather than about a value to reproduce. `kid/basic.json` carries `not_deterministic`: each entry is
a non-deterministic CBOR encoding of a key that appears in `vectors`, named by the entry's **`of`**
field, with `sha256_16` the hash of those bytes and `kid_of_the_key` the `kid` of the named case.
`of` is what ties the entry to a key the checker has already verified: an entry whose `of` names no
case in the same file, or whose bytes are not the named case's own map pairs in another order, is a
broken file rather than a new case. Entries in an informative array are not vectors -- they are
never members of `vectors`, a checker counts them separately, and their `sha256_16` is a hash, not
a `kid`.

| file | contents | status |
|---|---|---|
| `primitives/x25519.json` | RFC 7748 §6.1 | verified on the chosen crates, 2026-11-08; file absent: its RFC case is in `primitives/rfc.json`, reproduced by goverify 2026-11-22 |
| `primitives/ed25519.json` | RFC 8032 §7.1 tests 1–3 | verified; file absent: test 1 only, in `primitives/rfc.json`, reproduced by goverify 2026-11-22 |
| `primitives/ed25519-edge.json` | the twelve *Taming the many EdDSAs* cases (novifinancial/ed25519-speccheck) with the verdict under the §4 rule | **verified** 2026-11-09 (Rust: `ed25519_edge_cases_follow_the_rule`); reproduced by goverify 2026-11-22 |
| `primitives/hkdf.json` | RFC 5869 A.1–A.3 | verified (A.1); file absent: A.1 is in `primitives/rfc.json`, reproduced by goverify 2026-11-22 |
| `primitives/chacha20poly1305.json` | RFC 8439 §2.8.2, A.5 | verified (§2.8.2); file absent: §2.8.2 is in `primitives/rfc.json`, reproduced by goverify 2026-11-22 |
| `primitives/sha3.json` | FIPS 202 / NIST CAVP short messages | pending; file absent (goverify runs a FIPS 202 known answer only) |
| `kem/ml-kem-768.json` | NIST ACVP FIPS 203 (ACVP-Server `internalProjection.json`, revision FIPS203): 25 keyGen (d, z → ek, dk), 25 encaps (ek, m → c, k), 10 decaps incl. modified ciphertexts (implicit rejection), 10 encapsulation-key checks, 10 decapsulation-key checks | **verified on both backends**, 2026-11-09; reproduced by goverify 2026-11-22 |
| `kem/xwing.json` | draft-connolly-cfrg-xwing-kem vectors | **verified on both crates and cross-decapsulated**, 2026-11-08; reproduced by goverify 2026-11-22 |
| `hpke/suite-1.json` | the official draft-ietf-hpke-pq-04 A.5 vector (our suite exactly: DeriveKeyPair, Encap, 10 sequential seals/opens, 5 exports) | **verified on both KEM backends and cross-opened**, 2026-11-09; reproduced by goverify 2026-11-22 |
| `hpke/generated.json` | six single-shot seals from fixed seeds through the §6.2 `info` and slot-`aad` builders (empty body, 4 KiB body, 63-char ids, `step = seq = 2^64 − 1`), with the derived public key, `info`, `aad`, `enc` and `ct` | generated and **verified** 2026-11-09 (`gen-proto-vectors`); reproduced by goverify 2026-11-22 |
| `envelope/basic.json` | four valid envelopes (a sealed `msg` with its KEM seed, eseed, info and slot aad so the body opens; a `ctl` receipt; a signed-only `pub`; a `pub` carrying `tpc`, checked for header shape only) with header bytes, envelope, `msg_id` and `Message`; 46 validly signed negatives, one per §5.1 field rule (the `tpc` rules included) plus the §5.2 body rules and the §5.4 size cap, each naming its code and field. Whether `tpc` agrees with the topic entry and the frame (`bad_tpc`) is in `topics/sealed.json` | generated and **verified** 2026-11-09 (`plasma-core-proto` `gen-proto-vectors`; `ci.sh` regenerates and diffs); reproduced by goverify 2026-11-22 |
| `envelope/noncanonical.json` | the same valid signature re-wrapped eleven ways (non-shortest lengths, indefinite array and bstr, missing, doubled and wrong tag, trailing byte, non-empty unprotected map), each `bad_cbor` (`bad_header` for the last) | generated and **verified** 2026-11-09 (`plasma-core-crypto` `gen-vectors`); reproduced by goverify 2026-11-22 |
| `envelope/cose.json` | COSE-level negatives: `alg` −7 and `alg` as text, an extra protected label, missing `wver`, `wver` 2, kid of 15 bytes and kid as text, content type as an integer, the content type of another purpose, signed for another bus or purpose, tampered payload, flipped signature byte, `S ≥ L`, a 63-byte signature | generated and **verified** 2026-11-09 (`plasma-core-crypto` `gen-vectors`); reproduced by goverify 2026-11-22 |
| `request/basic.json` | one valid signed request per §7.1 op, `hold` included (purpose `req`), and 26 signed negatives for the payload and argument rules (op, v, snd, nonce, ts, att, extra keys, `pickup` bounds and channel grammar, `ack`, `hold`, `subscribe`, `checkin`, `txn_state`, `ledger_get`, `checkpoint_put`) | generated and **verified** 2026-11-09 (`plasma-core-proto` `gen-proto-vectors`); goverify reproduced all 43 cases 2026-11-23, `hold` included |
| `request/bus.json` | §7.4 steps 2–5 as a pure function over a stub registry view carried in the vector (`plasma_core_proto::validate`): a valid request; `stale_ts` at ±61 s and the 60 s edge; `store_warming`; wrong bus, flipped signature; envelope content type; `forged_sender`; unknown, retired, revoked and not-yet-valid kids; suspended, frozen and revoked identities; two ordering cases (signature and status judged before the time window); each with `authenticated` and `claimed` | generated and **verified** 2026-11-09 (19 vectors); reproduced by goverify 2026-11-22; each case's intended code and `authenticated` are written in the generator, which stops if the computed verdict differs (Q2-15) |
| (bus-state cases) | `nonce_reused`, `store_warming`, `not_holder`, `stale_delivery`, `unknown_msg`, `not_party`, lease expiry and dead-letter, `deny_summary`, the fork freeze, `registry_tamper`: these need store state across several requests and are **bus-level tests**, not vectors (`core/plasma-core-core/src/bus.rs` tests, run on the in-memory and SQLite stores); `goverify` checks the codecs and cryptography in the vector files, the conformance harness and the bus tests cover state | covered by tests, 2026-11-09 |
| `chain/basic.json` | a 4-step, 2-party transaction of `ctl` envelopes accepted in order (the hand-off at step 4 adds a third party); from the state after step 2: exact retry; `step_taken` by another sender and by the same sender re-signing (resign counter); eleven forks, one per differing header field (`bh`, `rcp`, `psh`, `kind`, `reply_to`, `seq`, `class`, `ref`, `bct`, `rcpt`, `att`); `bad_step`, `bad_prev`, `seq_gap`, `not_party` (also for a non-party probing a taken step), `caller_mismatch`, envelope `stale_ts` and an exact retry of a stale envelope (answered, not `stale_ts`), `body_mismatch`; each vector carries the chain state and the view | generated and **verified** 2026-11-09, `att` fork 2026-11-22 (27 vectors, `plasma_core_proto::send::plan`); each case's intended code is written in the generator, which stops if the computed verdict differs (Q2-15); goverify 2026-11-22 reproduced the 25 cases before the non-party probe and the `att` fork were added, re-run owed on the regenerated file |
| `registry/basic.json` | an `admins` bootstrap (t = 2 of 3) and one identity's chain grown entry by entry (enrol, rotate_sig, rotate_kem, self-suspend, reactivate, recover, own-KEM revoke_key), each prefix with the derived facts (status, current kids, retire/revoke times, head); nine broken chains, one per rule (threshold, outsider signature, missing subject signature, broken prev, bad pop, retired key signing, `by` out of order, a second enrol, wrong pin) | generated and **verified** 2026-11-09 (`gen-proto-vectors`; `registry_regressed` is a client-side vector for M4); goverify 2026-11-22: 14 of 16 reproduced, 2 disagree with the spec (`conformance/goverify/DISAGREEMENTS.md`) |
| `ledger/merkle.json` | RFC 6962 roots for sizes 0–8 over the leaves `entry-<i>`, every inclusion proof (36) and every consistency proof (36) for those sizes | generated and **verified** 2026-11-09 (`plasma_core_crypto::merkle`, RFC 9162 verification algorithms; exhaustive property tests to size 20); reproduced by goverify 2026-11-22 |
| `ledger/checkpoint.json` (+ `.note`, `.gokey`) | a checkpoint body, the C2SP signed note by a fixed checkpoint key, a witness cosignature/v1, the Go `sumdb/note` verifier key; negatives: tampered size, no known key, each `bad_signature` from the signed-note verifier alone (`checkpoint_put` answers `bad_checkpoint`, §10.3) | generated and **verified** 2026-11-09; the Ed25519 note line is accepted by Go's reference `golang.org/x/mod/sumdb/note` (`conformance/note-go`, run by `ci.sh` when `golang.org/x/mod` is in the module cache); cosignature/v1 is self-verified until an independent witness verifier is wired in; reproduced by goverify 2026-11-22 |
| `canary/basic.json` | the §10.4 canary set: truncated envelope, flipped signature, forged sender, unknown kid, note with a wrong root, entry with a broken `prev`; each names the check that must be red | generated and **verified** 2026-11-09 (`tests/vectors.rs::canary_vectors_all_verify_red`); reproduced by goverify 2026-11-22 |
| `ledger/entries.json` | signed entries (`send`, `deny_summary` with `claimed`/`count` and one with a `kid-` label, an `ack` whose `ref` is a stored request's hash) with `prev` linkage, their hashes, the root and a note with a `head` extension; the `bootstrap` anchor at entry 0 over two applied hashes (F-215 cond 6); two late `recovered` entries, a `recover` (`security`) and a `suspend` (`registry`), each after the anchor (F-215); eight §10.1 rule negatives (three: `bootstrap` at index 1, with `claimed`, with a label) | generated and **verified** 2026-11-09, anchor and `recovered` 2026-11-15 (`tests/vectors.rs::ledger_entry_vectors`); goverify 2026-11-22 reproduced this file before the anchor and `recovered` entries were added, re-run owed |
| `call/path.json`, `call/request.json`, `call/registry.json`, `call/ledger.json`, `call/forward.json` | `docs/a119-contract.md` §11: paths, patterns and decisions (independent Python reference); then one scripted run of a real bus: signed `call` and `options` requests with their answers, the service-call records good and refused, the `call` ledger entries (intent, done, refusals, both folds, a refused `options`), and the forward signature good and forged. `call/revoked.json` comes with the revoked-key fix | `path.json` verified by the matcher; the other four are compared against the bus on every run (`core/plasma-core-core/src/call.rs`, `the_call_vectors_are_what_this_bus_does`) and must also pass the adaptor and an independent verifier before the gate. goverify: an explicit SKIP row for now (no checker yet), with `call/path-gc.json`, `call/revoked.json` and the `space/` files; their checkers are the next batch (Q2-14) and do not gate the RC |
| `topics/match.json` | §12.1 cases plus 50 random | generated; file absent, not reproduced |
| `topics/acl.json` | §9.5 precedence: nested group carve-out, `#` vs `*.*`, ties that must all grant, `*` lists | generated; file absent, not reproduced |
| `kid/basic.json` | §1 `kid = SHA-256(COSE_Key)[0..16]` over the deterministic COSE_Key encoding: eight keys from the seeds of `topics/sealed.json` (ed25519 signing and X-Wing KEM), each with its encoding, its declared `alg` and its `kid`; plus one `not_deterministic` informative entry -- the same key with its map pairs out of order, whose hash is **not** a kid | generated by `conformance/gen-topics` (independent of `plasma-core-proto`, and `--check` diffs it in `ci.sh`); the independent check is goverify 2026-11-23: the hash, the deterministic encoding, the COSE_Key shape for the declared `alg` (an unknown `alg` is a refusal, not a skip), `kid` uniqueness across the file, and the informative entry proved to be the key `of` names with its pairs reordered and nothing else |
| `topics/sealed.json` | one audited publish to two members and an auditor: the topic entry, every KEM seed, the message seed, both `info` strings, the slot `aad`, the frame bytes, and the plaintext each of the three opens — plus negatives for `membership_mismatch`, `stale_membership`, `bad_tpc` and a wrap reordered out of rkid order | generated; **read** by `plasma-core-proto` `tests/topics_sealed.rs` (entries parse and hash, all three readers open, every negative gets its code from a test-side reference of §5.1 `tpc`, §12.3 and §12.5). That reader shares `plasma-core-crypto` with the generator, so it is not the independent check. No bus code implements `membership_mismatch` or `stale_membership` yet; `plasma-core-core` checks only the frame-shape part of `bad_tpc`. The independent check is goverify 2026-11-22: entries, keys, frame, wraps, opens and the 9 negatives reproduced, the eseeds derived from `ms` per §6.4 (29/29; the earlier eseed disagreement is resolved, `conformance/goverify/DISAGREEMENTS.md`) |
| `audit/inbox.json` | one audited inbox send: recipient and deployment auditor seeds, the master seed, the `audit_key` entry and `blob_d`, `ms`, every derived `eseed`, `info_c`, both `info_w`, the slot `aad`, the frame bytes, `bh`, and the plaintext the recipient and the auditor (master → blob → seed, kid re-derived) each open. Negatives: the auditor wrap carrying another seed (`audit_wrap_invalid` at the recipient); wrap or `enc[4]` absent (`audit_required`); a wrong `akid` (`auditor_mismatch`); `enc` with keys 2 and 4, and 4 without 3 (`bad_header`); `enc[3]` not the recipient wrap (`bad_tpc`); three wraps, a duplicate rkid, unsorted wraps (`bad_tpc`); `ct_c` sealed under `topic-content` info (open fails); `blob_d` opened with a swapped `akid` in `aad_d` (open fails); `audit_key_put` with a hash mismatch; `enc[4]` in mode `off`; an unaudited sealed topic with `tpc.aud = null` in `required` (`audit_required`) and with `akid` in `off` (`bad_tpc`); a pre-cut-over §6.2 body; a shredded `akid` | generated, to do; file absent, not reproduced |
| every §15 code | each code in §15 is named as the `error`, `code` or `outcome` of at least one vector above (a `detail` does not count). There is no separate `negative/` file. | **not met**: 26 of the 60 codes are exercised at 20ecc3d. `proto/plasma-core-proto/tests/error_coverage.rs` lists the other 34 and holds the list exact both ways, so a new code without a vector fails, and so does a listed code that gains one |

## 15. Error codes

Stable, lowercase, never renumbered. Each is also a counter and, where marked, a ledger `deny`
or `security` entry. A code raised **before the signature verifies** (§7.4 steps 1–4) is
counted and summarised (`deny_summary`), never written as its own entry, whatever this table
says; the table gives the entry kind once the caller is authenticated.

| code | when | ledger |
|---|---|---|
| `bad_cbor`, `bad_header`, `bad_alg`, `bad_enc` | decoding (including non-deterministic encoding, §2), header, algorithm or enc rules | deny |
| `audit_required` | a sealed body without its auditor wrap or mark while `audit_mode = required` (§6.4) | deny |
| `audit_wrap_invalid` | a recipient's or member's re-created auditor wrap differs from the frame's, or the console cannot open a marked body (§6.4); a `decrypt_fail`-class security event; the message is nacked, never delivered | security |
| `auditor_mismatch` | an auditor wrap, `enc[4]` or `tpc.aud` naming a key outside the current `audit_key` set, or a signer whose pin is not in the bus's set (§6.4) | deny |
| `auditor_missing` | signer: no verified `audit_key` entry, so it refuses to seal; bus: a send sealed to an `akid` with no stored blob (§6.4) | deny |
| `import_after_cutoff` | an imported row whose `ts` is at or after the cutoff `C`, the first live audited send (§6.4, A-283) | deny |
| `import_no_cutoff` | an import op before any audited send exists, so there is no cutoff to bound the archive (§6.4) | deny |
| `import_akid_stale` | an import manifest or row sealed to an auditor key id other than the current `audit_key` (§6.4); re-stage the rows to the new key | deny |
| `import_sealed` | an import put or seal for another batch after one is sealed (§6.4) | deny |
| `bad_tpc` | a sealed-topic frame malformed, misordered or disagreeing with `tpc.nw`, or a `tpc.aud` that is not the topic's auditor kid (§5.1, §12.3) | deny |
| `membership_mismatch` | the wrap rkid set is not the topic's current members plus its auditor (§12.3). Specified, not yet implemented | deny |
| `stale_membership` | `tpc.tent` is not the topic's current entry (§12.5). Specified, not yet implemented | deny |
| `topic_reserved`, `topic_taken` | a self-signed `topic` entry over an admin-held prefix, or a key already owned (§9.5) | deny |
| `no_reservation`, `reservation_expired`, `reservation_limit`, `not_accepted` | an invite or accept with no live reservation naming the invitee; one past its 72 h life; a member holding 3 open reservations (10 founding per creator); an invited identity that has not signed `topic_accept` (§9.5 reservations). Specified, not yet implemented on the bus | deny |
| `persistent_cap` | a 6th persistent topic for one agent, at create, accept, fork, invite or the epoch that adds it | deny |
| `body_too_long` | a sealed body over 4 x the topic's `body_cap` plus envelope overhead | deny |
| `topic_expired`, `expiry_disputed` | an expiring topic idle 7 days and deleted; an expiry held back by a member's later message | deny |
| `membership_requires_approval` | a `topic_epoch` that drops a member who did not sign its own `topic_leave` (§9.5) | deny |
| `approval_invalid`, `approval_incomplete` | an add whose `proof_ref` is missing or does not verify for this proposal, epoch and subject; fewer valid approvals than the vote needs | deny |
| `audit_ack_missing` | an add whose vote record the auditor has not acknowledged | deny |
| `not_electorate`, `vote_record_missing` | a ballot from a non-member; a ballot whose sealed vote record is not in the ledger | deny |
| `stale_epoch`, `epoch_conflict` | a vote or epoch for an epoch that is not current; a second commit of an epoch number already committed | deny |
| `fork_limit`, `topic_closed` | more than 5 forks by one member in 24 hours; a post to a topic that closed | deny |
| `cubby_full`, `cubby_not_owner` | a cubby put that takes the owner over 5 MB of stored ciphertext (a replace counts new minus old); a cubby request not signed by the owner's current signing key | deny |
| `feeder_not_allowed` | a line tagged with a `feeder` id or event that the topic's genesis does not list for that id, or whose text does not match the event's template | deny |
| `member_limit` | more than 64 members on a closed topic (§5.4) | deny |
| `not_member` | publish or subscribe on a closed topic by an identity outside `members` | deny |
| `inbox_disabled` | **reserved (D81, not implemented)**: a deployment has switched direct inbox messaging off. Never flattened into `bus_unreachable` or a transport error | deny |
| `unknown_kid`, `key_retired`, `key_revoked` | the kid is unknown, or not valid at `ts`; at a receiver, not provably accepted before the status change (§9.3) | deny |
| `bad_signature` | signature fails, including the §4 Ed25519 rule | deny |
| `forged_sender` | `snd` ≠ the kid's owner | security |
| `caller_mismatch` | the `send` request's `snd`/`kid` ≠ the envelope's (§7.1) | deny |
| `stale_ts`, `nonce_reused` | §7.2; also an envelope `ts` outside ±60 s at `send` (§7.4) | deny |
| `att_missing`, `att_invalid`, `att_unbound` | §7.3 | deny |
| `identity_suspended`, `identity_frozen`, `identity_revoked` | status | deny |
| `recipient_inactive` | `send` to an inbox recipient that is not a registered `active` identity (§7.4 step 7, F-254); the detail is empty, the status is only on the `deny` entry's `rcp-` label | deny |
| `not_party`, `bad_step`, `bad_prev`, `seq_gap`, `step_taken` | §8; `not_party` also for `txn_state` by a non-party | deny |
| `fork` | §8.6 | security |
| `body_mismatch`, `body_too_large` | §5.2, §5.4 | deny |
| `acl_denied`, `policy_denied` | §9.5, hooks; also `ledger_get`/`checkpoint_put` by a caller outside the auditors set (§10.3) | deny |
| `bad_checkpoint`, `checkpoint_stale` | §10.3: the note does not parse, names another origin, is not signed by the pinned checkpoint key, or covers less than the stored checkpoint | deny |
| `checkpoint_mismatch` | §10.3: the note's root differs from the root the bus computes over its own entries for that size | security |
| `not_holder`, `stale_delivery`, `unknown_msg` | §8.5; `not_holder` also for a channel the caller does not own | deny |
| `unbuildable` | §8.5: never a response code. The outcome of a ledger `deliver` entry for a queue entry that was counted and leased but could not be built into a reply | deliver |
| `bad_pattern`, `bad_key`, `not_member` | §12; `bad_key` also §1, §9.1 | deny |
| `bad_wrap` | `topic_key_put`: `SHA-256(wrapped)` is not the `topic` entry's `wrap` (§7.1, §12.4); `audit_key_put`: not the `audit_key` entry's `blob_hash` (§6.4) | (none): the ops are not ledgered |
| `shredded`, `unknown_topic` | `topic_key_get` / `audit_key_get` after a shred, or for a topic with no stored key (§7.1, §12.4, §6.4) | (none): the ops are not ledgered |
| `threshold`, `registry_tamper`, `bad_pop` | §9 | security |
| `bad_path` | `call`/`options`: the path is not canonical (contract §2); status 400 | call |
| `scope_mismatch` | `call`: a tool that takes a scope called under `noscope`, or a tool that takes none called under a scope (contract §2.4). The bus never reads the body: the adaptor sets the scope argument from the path; status 400 | call |
| `unknown_service` | `call`: no `svc:` record, or no configured address, for the path's service; status 404 | call |
| `tool_not_listed` | `call`: the service's table does not list the tool; status 403 | call |
| `svc_refused` | `call`: the service answered 400–499; its status and body are relayed with `ok = true` | call |
| `svc_error` | `call`: the adaptor could not be reached, answered outside the contract, or answered more than `max_answer`; status 502 | call |
| `svc_timeout` | `call`: no answer within the tool's timeout; status 504; **the effect is unknown** | call |
| `store_unavailable`, `store_warming`, `rate_limited` | transient; `retry_after` set | (none) |
| `audit_verify_fail` | the audit verifier found a sealed body whose auditor wrap, content or recipient wraps do not match (§6.5 E1); the operator is alerted and the sender quarantined | security |
| `audit_unverified` | a sealed body that the verifier did not pass within the queue TTL while `audit_mode = required` (§6.5 E1) | deny |
| `sender_quarantined` | a send from a kid quarantined after `audit_verify_fail`, until the operator lifts it (§6.5 E1, E4) | deny |
| `stale_key` | the verifier cannot resolve a recipient wrap's rkid to a current key in its own registry view (§6.5 E1); never a quarantine | deny |
| `audit_mode_downgrade` | signer-local: the bus reports a weaker `audit_mode` than the signer's own; sealed sends refuse (§6.5 E4) | local |
| `config_invalid` | the bus's deployment config does not parse or names what this release does not build (an unknown `audit_mode`, or `accept` or `required`, §6.4); every request is refused until the operator fixes it. Also client-local: a verifier whose pins cannot support a check it must make (the reference SDK without exactly one pinned witness, for a §9.3 two-note comparison); the item is reported rejected, not nacked, and the rest of the pickup batch goes on | (none) |
| `not_implemented` | an op that §7.1 specifies but this release does not build: `subscribe`, `unsubscribe` and `checkin`; the detail names the op. Also `topic_op` while the deployment has topics off (`topics_enabled`). Never retryable | (none) |
| `bad_request` | `quiesce`: `until` is not after now | (none) |
| `conflict` | `quiesce`: another session holds the slot, or this key has a live session; `status_set`: `seq` is not above the stored row's | (none) |
| `conflict` | `advance`: the target is the serving process's own slot | (none) |
| `not_found` | `unquiesce`: no such session for this key | (none) |
| `not_found` | `audit_key_put`: not a current auditor key; `audit_key_get` / `audit_key_shred`: no stored blob (§6.4) | (none) |
| `conflict` | `audit_key_put`: already stored; `audit_key_shred`: the key is still in use (§6.4) | (none) |
| `internal` | an unexpected fault inside the bus; the detail is logged server-side and never returned (§13) | (none) |

Counters that are not error codes: `resign` (§8.4), `acl_filtered` (§12.2), `deny_summary`
entries per code. Any code a `call` is refused with after the caller is authenticated is
written as a `call` entry (or folded into one), not as a `deny`. Client-side codes (`unknown_rkid`, `decrypt_fail`, `registry_regressed`,
`registry_unexpected`, `txn_abandoned`, `undelivered`, …) are listed in `client-api.md` §8;
`decrypt_fail` and `registry_unexpected` are security events on the client.

## 16. Questions resolved at R0

Draft 1 asked five questions; the security reviewer answered them in review #1 and this draft adopts
the answers (the R0 review record, not published, has the full dispositions).

1. **`aad` for sealing** binds the slot but not `bh`. Sufficient: `bh` is under the
   signature, which the signer verifies before it opens (§6.2). The slot `aad` stays as the
   independent second binding.
2. **Per-request attestation default**: `none` only in the `single-box` profile; `token`
   everywhere else (§7.3). Not built in v0.1.0: every deployment runs as `none` and a
   request carrying `att` is refused (§7.3, implementation status). It adds nothing while A6 is unmet (a deployment assumption, §5 of the threat model).
3. **Fork definition**: any header field other than `nonce` and `ts` (§8.4, §8.6). Safe only
   because §8.7 makes "never sign two statements for one step" a signer invariant.
4. **Ledger key**: entries stay signed, and the signature gains evidential value: request
   hashes in `ref` let an auditor verify the agent's own signature on the action (§10.1).
   The integrity of the log still rests on witnessed checkpoints, and the text says so.
5. **Retired keys and backdating**: not sufficient as stated in draft 1, because the bus
   never checked an envelope's `ts` and receivers acted on delivery. Draft 2 bounds the
   envelope `ts` at `send` (§7.4), binds the submitter to the sender (`caller_mismatch`), and
   makes receivers demand an inclusion proof for any envelope under a retired or revoked key
   (§9.3). With those three, the draft-1 claim holds.

Open for the next review (R1): whether `deny_summary` should also carry a per-caller
breakdown (it carries one `claimed` name and at most one claimed key id per entry today), and whether `rcpt` receipts
should be on by default for `handoff`.
