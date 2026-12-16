# A-283: inbox audit (protocol §6.4), design delta

Base: `6900ce7`. Governing records: `docs/adr/0001-00-inbox-audit.yaml` (the MUST lines) and
`spec/protocol.md` §6.4 and §6.5. §6.4 already fixes the frame, the modes, the pin and the key
store ops. This note states only what is missing from the code, and what §6.4 leaves open.

## What exists and what is missing

| piece | at 6900ce7 |
|---|---|
| Signer seal and recipient re-check (`sdk/plasma-core-client/src/audit.rs`, `signer.rs`) | built |
| `audit_key` registry entry, pins, rotation window (`proto`, `audit_akids`) | built |
| Bus checks on `enc[4]` frames for inbox `msg` | built |
| `audit_mode` accept/required in bus and sidecar | refused, `config_invalid` |
| `audit_key_put` / `_get` / `_shred` | `not_implemented` |
| Mutable key store | none (no `topic_key_*` handler either) |
| Auditor body read | none |

## Build

1. **Key store.** New `KeyStore` trait in `store/plasma-core-store` (mem, sql, turso, conformance):
   `put_once`, `get` (present, shredded, absent), `shred`.
2. **Three ops** on it, as in §7.1 (callers and `shred` wire form under "Key custody" and
   "Rotation and shred"). They work in every mode, `off` included.
3. **Read op** `audit_get {1: msg_id, 2: reason}` (new in §7.1).
4. **Modes.** Lift the `config_invalid` refusal in the bus and in `resolve_audit`. Default `off`.
   The bus refuses to start under `accept` or `required` only with no verified `audit_key` entry.
   A current `akid` with no stored blob does not stop it, or a restart between signing a new
   entry and the `put` would leave no running bus to put to; sends to that `akid` are refused.
5. **Docs and spec** text that says "not built". The same commit adds the `audit_get` row to
   the §7.1 table and moves `auditor_missing` in §15 from `local` to a bus refusal (both tables
   are checked against the code).
6. **Reader list.** New deployment list `audit_readers`, a subset of `auditors`, default empty.

No build touches the fleet's config. Turning the mode on is a separate apply.

## Key custody

The bus holds only `blob_d`, the auditor seed sealed to the auditor master key. It never holds
the seed or the master, and never opens a frame. The minter and the console proxy are the only
places the seed is in plaintext (§6.4). The verifier's copy, `blob_v` (§6.5), is a second holder
of the same seed. It is not stored or served by this build, and **its reads do not pass through
`audit_get`, so they leave no `audit_read` entry**.

## Read path

`audit_get` returns the signed envelope and, for an audited or a signed-only message, the body.
Audited bodies stay sealed; the console opens them. Returning signed-only bodies makes this the
logged read for them, since the console has no body view today.

Only `audit_readers` may call it or `audit_key_get`. `auditors` is not enough: that list already
gates `ledger_get` and `checkpoint_put`, so using it would give every member body reads on
upgrade, with `audit_mode` still `off`. The console proxy's identity is the expected member.

Order: check the caller, check the reason, find the message, keep the signed request (it carries
the reason), append the ledger entry, then return bytes. If the append fails, nothing is
returned. No ack, nack, lease or queue state changes.

"Find the message" is strict, because envelopes share the blob store with signed requests and
other hash-keyed rows. The `msg_id` must be named by a verified `ok` `send` entry to an inbox,
and the stored blob must parse as that envelope. Anything else is refused and ledgered, and no
bytes are returned.

Ledger entry: `ev = registry`, `actor` = auditor, `peer` = the inbox, `msg` = the message,
`labels = ["audit-read"]`, `ref` = SHA-256 of the signed request. No new kind and no new entry
key, so existing readers keep working (O20, D28). This follows the `topic_key_shred` precedent.

A message sent before enablement returns its envelope only. It was sealed with no auditor wrap
and **stays unreadable to the auditor for good**.

## Rotation and shred

Rotation is as in §6.4: a new `audit_key` entry, the old `akid` retiring for at most 30 days.
`audit_key_put` for the new blob runs right after the entry is signed. Until the blob is stored,
the bus refuses sends sealed to that `akid` (`auditor_missing`), so no message is sealed to a
key that could be lost. The caller of `put` is a current admin: the content is already fixed by
the `t`-signed `blob_hash`, and auditors get no write path.

`audit_key_shred` carries `3: [[admin, sig], ...]`: `t` distinct current admins each sign
`["audit_key_shred", bus_id, akid, reason]`.

Shred deletes the blob and leaves a tombstone in the backed-up store, so a later `put` cannot
bring the key back. A shred is complete only when **every** copy of the seed is gone: the key
store blob, its backups, the minter's output file, and `blob_v` if a verifier holds it.

## Cost per message

Computed from the frame layout, not measured.

| | today (§6.2) | audited (§6.4) |
|---|---|---|
| body bytes for plaintext `n` | n + 16 | about n + 3530 |
| header `enc` | about 1.14 KB | about 40 B |
| net bytes per message | | **about 2.4 KB more** |
| sender | 1 encapsulation | 1 keygen, 3 encapsulations |
| recipient | 1 decapsulation | 2 decapsulations, 1 keygen, 1 encapsulation |
| bus | no crypto | no crypto |

- `blen` is capped at 256 KiB, so the largest inbox plaintext falls by about 3.5 KB. A send that
  fits today can be refused under `required`.
- Each audit read adds one ledger entry and one stored request.
- Bodies have no expiry in the bus today, so every audited body stays readable until its payload
  is deleted or its key is shredded. §6.3 recommends short retention classes.

## Enablement (not part of this build)

§6.5 says `audit_mode = required` **MUST NOT** be set until Y-a has happened and E1, E2, E3 and
E5 are live, or the operator accepts residual (B) in an ADR-level override. This build gives the
ability only. It also does not build the §6.5 E4 rules (mode carried in the `admins` chain,
`audit_mode_downgrade`), so under it the mode is deployment config alone.

## Review round 1 (red-keep)

Settled: the read is an `ev = registry` entry labelled `audit-read`; `shred` carries `t` admin
signatures; `required` stays behind §6.5. No console view in this build.

Recorded, not built here: reading `blob_v` leaves no `audit_read` entry.
