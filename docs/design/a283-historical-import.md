# A-283: one-time historical import of the old bus archive, design note

Design only. No code, no archive bodies read. Governing records: `docs/adr/0001-00-inbox-audit.yaml`
(parent) and the delta `docs/adr/0001-01-historical-import.yaml`. Base: the 6.4 audit design at
`611b35ce` (`docs/design/a283-inbox-audit.md`, `spec/protocol.md` §6.4, §10.1).
Order: Hand `e0d8e4380635`.

## The rule it serves

Varys must read records from before 2026-12-16 18:28Z through its **own** access: `audit_get` and
`audit_window`, as an `audit_readers` member, each read ledgered. No backdoor, no export Job, no
second reader. So the old records have to live inside the Core audit record, marked for what they
are.

## What the archive is, and what that rules out

The A-200 nightly archive is JSONL on the PVC `example-ns/bus-archive`. A row is
`ts, from, to, kind, msg_id, order id, ask, body` (schema from the order; the design reads no row).
It was written by the old bus. Three consequences:

1. **Its `msg_id` is the old bus's id, not a Core `msg_id`.** Core's id is `SHA-256(envelope
   bytes)` (§5.3). The two never collide and the old one proves nothing in Core.
2. **There is no sender signature to carry over.** A row is a copy of what the old bus said. An
   imported record must therefore never pass for a signed Core envelope, and no one may sign
   one on the sender's behalf.
3. **The signed ledger cannot take back-dated rows.** §10.1 entries are dense, `prev`-chained and
   Merkle-covered; an insert before the head changes every later hash and every witnessed checkpoint.

So imports go in a **separate import store** with its own chain, and the signed ledger gets exactly
**one anchor entry per batch**, appended at the head, on the day of the import.

## Store

`import_rows`, a new keyed store beside the blob store (`KeyStore` pattern: mem, sql, turso,
conformance). It is not the envelope blob store, so the strict `audit_get` lookup of the 6.4 design
cannot be fed an imported row by mistake.

| field | content |
|---|---|
| `import_id` bstr(32) | `SHA-256("plasma-core/1/import-id" ‖ source_msg_id)`. The key. |
| `origin` | the constant `imported` |
| `source_file`, `source_line` | the archive file name and 1-based line |
| `source_sha256` | SHA-256 of the raw line bytes, exactly as read |
| `ts`, `from`, `to`, `kind`, `order`, `ask` | as the archive row, `ts` marked **claimed by the archive, not witnessed** |
| `source_msg_id` | the old id, kept as text for the reader to cross-check against the archive |
| `body_ct`, `akid` | the sealed body and the auditor key id it is sealed to (below) |
| `state` | `staged` or `sealed` |
| `row_hash` | the chain value (below) |

### Dedupe by msg_id

The unique key is `source_msg_id`. Cases, in the order the importer meets them (files in name
order, lines in order):

- same `source_msg_id`, same `source_sha256` (a nightly file that overlaps the previous one): a
  **duplicate**, skipped and counted.
- same `source_msg_id`, different `source_sha256`: a **conflict**. The first stays, the later is
  not stored, and both `(file, line, sha)` pairs go in the batch report (one `conflict_with` note for the kept row, one `conflict` note for the dropped row, each with the sha-256 of its line). Nothing is merged.
- a row with `ts` at or after the cutoff `C`, or no usable `ts`: **refused** and counted. `C` is
  **not a constant**. Audit mode was off at the 6.4 apply, so sends between 2026-12-16 18:28Z and
  the first audited send have an envelope only and no readable body; a fixed 18:28Z cutoff would
  lose those rows. `C` is the `ts` of the **first live audited `send` entry** in the signed ledger
  (the first send whose envelope carries an auditor seal), read by the bus and not supplied by
  the caller. The importer and the bus both enforce it: the bus refuses any `audit_import_put`
  row at or after `C` (`import_after_cutoff`), whatever the file says. Until the first audited
  send exists `C` is undefined and `put` and `seal` are refused (`import_no_cutoff`). The
  18:28Z-to-`C` range is thus imported from the archive where the archive has it; where it has
  no row the coverage line shows the gap (below). `C` is written in the manifest.
- a body over the 256 KiB cap, or a row missing a field: **refused** and counted, never
  silently trimmed.

The batch report lists counts for stored, duplicate, conflict, refused-late, refused-bad and
oversize. The anchor carries those counts, so a short import is visible.

## Bodies, sealed to the auditor key

The importer needs only the **public** auditor key. It has no bus path, so an admin client reads the
`audit_key` entry for the current `akid` (`audit_key_info`, which verifies the entry's signatures and
the key hash against the pinned deploy value) and writes the public COSE_Key to a file for the Job. The
importer recomputes the key id from that file and refuses to run unless it equals the pinned `akid`
it is given. The source is the verified registry entry; this note names no value. It holds no seed. Each body is sealed with a single-recipient HPKE (X-Wing) seal:

```
info = "plasma-core/1/" ‖ bus_id ‖ "/import-body/" ‖ hex(akid)
aad  = deterministic CBOR of ["import", import_id, source_sha256]
```

The aad binds the ciphertext to its row. The `info` label is new and differs from `seal-content`,
so an imported ciphertext cannot be replayed as a live frame, or the reverse. The bus never
holds a seed, never opens a body and stores ciphertext only. `audit_get` returns it sealed and the
console opens it, as it does for a live audited body.

Where the importer runs is the one custody question. It reads plaintext bodies once and so is
**trusted like the minter**; the plaintext already exists in the archive, so no new plaintext
rests anywhere. It runs as an operator-started one-shot with no network path to Varys; the
bus-archive PVC mount and the run itself need a Hand order, red-keep PASS and sauron's apply. A body
sealed to an `akid` that is later shredded is gone, the same as a live one; the runbook says so.

## Ordering and the hash chain

Rows are put in a fixed order, `(ts, source_file, source_line)`, so any rerun on the same input
produces the same sequence. A claimed `ts` does not become a ledger position.

```
row_hash[0] = SHA-256("plasma-core/1/import-chain" ‖ canonical(row 0))
row_hash[i] = SHA-256(row_hash[i-1] ‖ canonical(row i))
```

`canonical(row)` is the deterministic CBOR of every field above except `state` and `row_hash`.

**Stage, then seal.** `audit_import_put` writes rows as `staged`; they are not readable.
**Who holds which key.** The importer Job holds **no bus key at all**. It reads the archive PVC
and the public auditor key, and writes one **staged file** (sealed rows, manifest, chain head) to
a scratch volume. A current admin, from an admin client, uploads that file with
`audit_import_put` and signs with the admin key already held by that client; no admin key is
placed in the Job, so nothing needs revoking after it. The put signature is over the file's
manifest hash, so a swapped file is refused. Sending the same staged file again is free: a row is keyed by `(manifest_hash, import_id)` and a repeat carries the same bytes. `audit_import_seal` refuses, with `import_akid_stale`, any manifest whose `akid` is not the
**current** `akid` at seal time, and `put` refuses rows sealed to another `akid` the same way (so a rotation
between put and seal forces a re-seal of the bodies, never a mixed batch).

**Sealing the batch.** `audit_import_seal` needs `t` distinct admin signatures (the same threshold as
`audit_key_shred`) over `["audit_import_seal", bus_id, head, manifest_hash]`. On a valid set it
recomputes the chain over the whole staged set in the fixed order, checks that it equals the claimed
head, marks every row `sealed`, and appends the anchor.

**Rotation and re-seal.** A staged row is keyed by `(manifest_hash, import_id)`, and the `akid` is in the manifest, so a row sealed to a stale
`akid` is never reached by a manifest for the current one. After a rotation the importer runs again against the new key, `put` stores the new rows beside
the stale ones, and `seal` walks only the new manifest's positions. The stale rows stay unreadable
(no sealed manifest points at them) and are never served.

**The anchor** is one `ev = registry` entry, labelled `import-batch`, with `ref = manifest_hash`
(the rows sealed are the manifest's `count`: the ledger allows an entry `count` only on `deny_summary` and `checkpoint`, found by the first build test). It adds no event kind and no entry field (the parent ADR's rule,
and readers built today keep working). The manifest, stored beside the rows, names: the chain
head, each source file with its SHA-256 and row counts, the cutoff, the `akid`, and the six counts
above. The anchor is witnessed by the next checkpoint like any entry, so the batch cannot be
changed after sealing without a failing proof.

**Idempotent rerun.** After the seal, `audit_import_put` and `_seal` with the same manifest are a
no-op that returns the existing anchor index. A different manifest is refused `import_sealed`.
There is one batch: the cutoff fixes the archive set, so a second batch has no input. A late file
found later needs its own ADR delta.

## Reading, and what Varys sees

`audit_get {1: id, 2: reason}` accepts an `import_id` as well as a live `msg_id`. The 32-byte
spaces do not overlap in practice (both are SHA-256 outputs under different prefixes) and the bus
checks the live path first, then the sealed import rows, and refuses anything else as before.
For an imported row the reply is **not an envelope**:

```
{origin: "imported", record: {ts, from, to, kind, order, ask, source_file, source_line,
 source_sha256, source_msg_id}, body: sealed, akid, anchor: ledger index, manifest_hash}
```

A client **must** branch on `origin` and never run signature verification on it. The ledger entry
for the read is the normal `audit-read` entry, with `peer` = `to`, `msg` = the `import_id`,
`ref` = the signed request; only `audit_readers` may call. `audit_window` lists imported rows in
a separate result array tagged `origin`, never interleaved with live rows as if one set.

## Varys's coverage line

`audit_window` (and the console view) states, from stored facts and not from the caller's guess:

```
live:     from <first live send ts> to now, N sends, checked against the witnessed ledger
imported: <earliest> to <cutoff>, M rows, from K archive files, anchor #<index>, manifest <hash12>;
          S duplicates, C conflicts, L refused, O oversize; timestamps are claimed by the archive
```

The two are never added together. Between the last imported row and the first live send the line
shows the gap in minutes, so a hole is visible and not assumed away.

## Handling notes (red-keep round 1)

- **Who rechecks file hashes:** the admin client recomputes each `source_sha256` and the manifest
  hash from the staged file and the archive before signing the put, and `seal` signers do the
  same against the manifest; the bus checks the chain, not the archive, since it cannot see it.
- **No plaintext on disk or in logs:** the importer streams each body into the seal and writes
  only ciphertext to the staged file; its logs hold counts, file names and line numbers, never a
  body, `ask` or `order` text; no temp file holds plaintext.
- **`peer` for imported rows:** the `audit-read` entry's `peer` is the row's `to` (as a label
  only, never a verified identity); `msg` is the `import_id`.
- **`audit_window` reply:** imported rows come under a **new top-level reply key**
  (`imported`, a separate array) and do not appear in the live `rows` array, so a client that
  knows only live rows ignores them.

## Threats

- *A forged or edited archive.* The importer cannot prove the archive is what the old bus sent. The
  import proves only "these bytes were in the archive at import time", which is what `source_sha256`
  and the anchor say. The coverage line says "imported", never "verified".
- *Imported row passed off as live.* Closed by the separate store, the `origin` field, the
  different `info` label and the aad.
- *Hidden rewrite after sealing.* The anchor is in the witnessed ledger and the manifest names every
  file hash; a changed row breaks the chain head.
- *Over-reading.* Unchanged: `audit_readers` only, reason required, ledgered before any byte.
- *Importer compromise.* It can seal chosen text and so misstate history. It needs `t` admins to
  seal, and the manifest is reviewable against the archive file hashes beforehand.

## Costs, and not decided here

- One ciphertext per row: about 3.5 KB over the body (the 6.4 table) is an upper bound; the
  archive size is unknown to this note, and the rows count is the input to a storage check.
- Not built: the importer, the two ops, the `origin` reply field, the coverage line. Each is a
  separate build behind Hand's ruling, then red-keep PASS, then sauron's apply.
- Open for Hand: where the importer runs and who starts it; whether Varys's `audit_readers`
  enrolment waits for the seal; the archive's actual size and oldest file (read by the importer, not by
  this design).

## Build notes (A-283 import build)

What the build did differently from the sketch above, so the record matches the code:

- **Storage.** Rows, positions, the manifest and the sealed record live in the existing blob store
  under domain-separated keys (`row_key`, `position_key`, `manifest_key`, `sealed_key`), not a new
  `import_rows` store. The blob store is write-once, which is why the row key carries the manifest hash: every stage seals the bodies afresh, so a re-stage after an upload that broke off is a new manifest and never meets the earlier partial rows as a `conflict`.
  A row is reachable only through the sealed manifest's position index, so an unsealed or stale row
  cannot be read, and `audited_message` needs a ledgered `send`, so no import can be served as an envelope.
- **Rows carry `seq`**, their 0-based chain position, so the seal can walk `0..count` without a scan.
- **Put signature.** `audit_import_put` is an ordinary signed request by one current admin; its signature
  covers the manifest and the rows. The seal is the threshold act.
- **One batch.** A repeat of the sealed manifest returns the existing anchor; any other manifest is `import_sealed`.
  The ledger append and the sealed-record write are two steps; a crash between them leaves the batch
  unsealed, and the next seal appends a second anchor. This is noted for red-keep as an accepted gap
  for a one-shot, and the runbook checks the ledger for an `import-batch` entry before a retry.
- **Cutoff.** The bus finds `C` by a full ledger scan once per call; the importer takes it as an input
  and the bus refuses a manifest whose cutoff differs. Times are Unix seconds; the importer reads the
  archive `ts` as seconds, milliseconds (by size) or RFC 3339.
- **Importer.** `tools/plasma-core-import`: pass 1 dedupes, refuses and counts holding no body; pass 2 re-reads
  each kept line, checks its hash again, seals it with a fresh random seed, zeroizes body and seed, and writes
  `rows.bin` (length-prefixed canonical rows) and `manifest.cbor`. `--dry-run` prints the counts and the
  per-file row counts and writes nothing, which is how the archive's size is measured before any put.
  Output is ciphertext only; logs hold counts, file names and line numbers.
- **Client.** `Signer::audit_import_put`, `audit_import_seal` and `audit_get_imported`; the existing
  `audit_get` reports an imported reply as malformed, so a live-envelope reader is never fed one.

## Review

For red-keep: the delta `docs/adr/0001-01-historical-import.yaml` alters one parent MUST (the strict
`audit_get` lookup) and adds the rest.
- **Fix 1 (after the adversarial review).** The importer applies the bus's label rule (`from`, `to`,
  `kind`: printable ASCII, 1 to 128 bytes) and counts a failing line as `refused_bad`; the rule is one
  function, `plasma_core_proto::import::label_ok`. The row key is `(manifest_hash, import_id)`. A conflict
  report carries both rows with their line shas. `audit_import_put` checks the whole batch (parse,
  key, cutoff, labels, a repeated position or id, a different row already staged) before it writes any
  row. `audit_import_seal` checks the signature threshold before it answers `import_sealed` or the repeat
  anchor. `parse_rfc3339` rejects an hour above 23, a minute above 59, a second above 60 and an offset
  outside `±23:59`.
