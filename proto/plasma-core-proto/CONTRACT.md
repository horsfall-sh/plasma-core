# CONTRACT: plasma-core-proto

The protocol's objects and their rules, as pure functions of bytes, a registry snapshot and
the clock. The bus (Wasm), the signer and the SDK all use this one implementation, so a rule
is enforced the same way at every end (spec/protocol.md §1, §5, §7, §9, §10, §12.1).

## Promises
1. The envelope header (`header.rs`) round-trips byte for byte, with its keys sorted. Every
   field rule refuses with an error naming that field, never its value (threat model I5).
   Proof: `roundtrip_is_byte_stable_and_sorted`, `every_rule_names_its_field`,
   `envelope_basic_vectors`.
2. `msg_id(envelope)` is content-addressed. A copy with the same signature but a re-encoded
   wrapper is refused. Proof: `message_codec_is_strict`, `envelope_basic_vectors`.
3. `check_body` refuses a body whose length or hash disagrees with `blen`/`bh`
   (`body_mismatch`) or that exceeds `MAX_BODY` (`body_too_large`). Proof: `body_checks`.
4. Requests (`request.rs`): every op in §7.1 round-trips, and a forbidden argument is refused
   with its field named. Proof: `every_op_round_trips`, `rules_name_their_field`,
   `request_basic_vectors`, `request_bus_vectors`.
5. `validate::authenticate` and `time_window` implement §7.4 steps 2-5. Each `Reject` carries
   a §15 code, says whether the caller had authenticated by then, and records the *claimed*
   sender, never as `actor`. Proof: `request_bus_vectors`, `every_code_used_here_is_in_the_spec`.
6. `send::plan` decides a send's verdict and its plan of writes without touching a store.
   The bus executes the plan. Proof: `request_bus_vectors` (no unit test in `send.rs`).
7. Registry entries: `admins`, `enrol`, `rotate_sig`, `rotate_kem`, `recover`, `revoke_key`,
   `suspend`, `reactivate` and `revoke` are typed and chain-verified (§9.3-9.4), proof of
   possession binds subject, both kids and ts, and `entry_hash` = SHA-256 of the signed bytes.
   Proof: `admins_bootstrap_enrol_rotate_suspend`, `pop_binds_subject_kids_and_ts`,
   `registry_basic_vectors`, `chain_basic_vectors`.
8. Ledger entries are content-free, hash-linked and signed with purpose `ledger`. Every event
   kind is in the spec. Proof: `sign_parse_verify_roundtrip`, `rules`, `every_ev_is_in_the_spec`,
   `ledger_entry_vectors`.
9. Checkpoints are C2SP signed notes. The Ed25519 path is cross-checked against Go's
   `x/mod/sumdb/note` (`conformance/note-go`). Proof: `sign_verify_and_cosign`,
   `checkpoint_vectors`, `canary_vectors_all_verify_red`.
10. Topic keys and patterns follow §12.1: ≤ 8 words, each word ≤ 32 B of `[a-z0-9_-]`,
    ≤ 128 B in total, with `*`/`#` matching. Proof: `normative_cases_from_the_spec`, `grammar`.
11. `topic` registry entries (§9.5) are typed (`Body::Topic`) and round-trip byte for byte.
    `validate` refuses one whose subject is not `topic:<topic>` with a literal key, that is
    not signed by its owner alone, whose owner is not a member, with duplicate members or
    more than 64, that is audited but not sealed, whose `audited` disagrees with the auditor
    fields, or whose `auditor_pk` is not an X-Wing COSE_Key. Proof:
    `a_topic_entry_round_trips_through_its_signed_bytes`,
    `a_topic_entry_breaking_a_field_rule_is_refused`, `audited_must_agree_with_the_auditor_fields`.
12. `verify_topic_chain` checks a topic's own chain (subject `topic:<topic>`) against its
    owner's verified identity state: each entry links to the one before and is no older, is
    signed by that owner alone with a signing key usable at the entry's `ts`, and changes
    nothing but `members`, `max_age` and `max_count`. A revoked key verifies no entry at any
    `ts` (§9.5). Anyone but the owner signing, or a malformed owner key, is `bad_signature`.
    Proof:
    `a_topic_chain_verifies_and_only_its_members_and_limits_change`,
    `a_topic_chain_breaking_a_rule_is_refused`.
13. The `tpc` header (key 22) is decoded and encoded as `{1 suite, 2 tent, 3 nw, 4 aud}` with
    exactly those four keys. It is refused (`bad_header`, naming `tpc` or `tpc.<field>`) on any
    `typ` but `pub`, with a suite other than 1, or with `tent` or `aud` not 16 bytes. Proof:
    `a_pub_with_tpc_round_trips_and_tpc_is_only_for_pub`, `a_malformed_tpc_is_refused_on_decode`,
    `envelope_basic_vectors`.

## Inputs
- Envelope ≤ 4 096 B (`MAX_ENVELOPE`). Body ≤ 262 144 B (`MAX_BODY`). Request ≤
  `MAX_REQUEST` (envelope + body + `att` + 1 KiB).
- Identity ids ≤ 63 B, tokens ≤ 32 B (`id.rs`). `ref` ≤ 8 entries, key ≤ 32 B, value ≤ 128 B.
- Deadline 300-604 800 s ahead. Request `ts` within ±60 s of the bus clock (`TS_WINDOW_S`).
- `pickup.max` ≤ 16, `pickup.wait_ms` ≤ 30 000, ledger page ≤ 256 entries.
- A `RegistryView` (trait) supplied by the caller: the bus builds it from the entry log, a
  signer from its own monotonic view (§9.6).

## Outputs
- Parsed values, encoded bytes, ids and hashes, `Reject { code, … }` and send plans. No I/O,
  no clock reads (the caller passes `now`), no randomness, no store writes.

## Errors
| error | cause | the caller should |
|---|---|---|
| `bad_cbor` | not deterministic CBOR, or undecodable | refuse; the sender has a codec bug |
| `bad_header` | a field breaks its rule (the payload names the field) | refuse; fix that field |
| `bad_alg` / `bad_signature` | alg is not −8, or the signature or key fails §4 | refuse; never retry with another key |
| `bad_enc` | `enc` is missing, wrong for `typ`, or the wrong length | refuse |
| `body_mismatch` / `body_too_large` | `bh`/`blen` disagree, or over `MAX_BODY` | refuse; the sender re-reads the body |
| `Reject.code` (any §15 code) | a §7.4 step failed | return the code to the client; count or ledger it as §7.4 says |
| `internal` | a crypto-layer failure no input should cause | report it as a bug |

## Owner
The maintainers own this module, and anyone may propose a change in a pull request. A change to
`## Promises`, to an `## Inputs` bound or to an error code needs a reviewer other than the author (see [CONTRIBUTING.md](../../CONTRIBUTING.md)) and a matching `spec/protocol.md` change in the same
commit.

## Not promised
- `group`, `acl`, `policy`, `subscribe` and `unsubscribe` registry bodies are carried as raw
  maps (`Body::Other`) with no field rules yet (M5).
- `topic_taken`, `topic_reserved` and `stale_membership`: they need the whole registry or the
  bus's current entry, so the bus decides them, not this crate.
- That a topic's owner is still active: `verify_topic_chain` checks keys, not the owner's
  status, on purpose (§9.5). The bus refuses a write from a suspended or revoked identity as
  it does any write.
- A topic whose owner's signing key was revoked: its chain no longer verifies, and nothing
  here recovers it. Judging a revoked key by the entry's place in the witnessed log (§9.3)
  would, and is not built.
- The sealed-topic frame (§12.3) and `bad_tpc`: specified, not built. Whether `tpc` agrees with
  the topic entry (`suite`, `aud`) and the frame (`nw`) needs both, so that check comes with the
  frame. `stale_membership` on `tent` is the bus's (see above). Over 64 members is refused as
  `bad_header` here; the bus reports `member_limit`.
- That checkpoint cosignatures (cosignature/v1) are checked by an independent verifier: they
  are only self-verified.
- That an error's payload text is stable. Match on `code()`, never on the message.
