# ADRs as the system of record (fleet standard v1, W-19)

An ADR is the written spec of a decision. Whoever builds, tests or reviews reads the ADR to learn what was meant; they do not have to read the code. Files are YAML, one per decision, in the project repo:

- `docs/adr/NNNN-00-slug.yaml` is the parent ADR; `NNNN-01-slug.yaml`, `NNNN-02-...` are its sub-ADRs (ids `ADR-<project>-NNNN-NN`; the file name's NNNN-NN matches the id). A plain `ls` sorts a parent and then its subs. `docs/adr/INDEX.yaml` lists each parent with its subs.
- `0000-00-template.yaml` and `0000-01-sub-template.yaml` are the templates; `schema.json` (parent) and `schema-sub.json` (sub) are the JSON-Schemas of the parsed files. They are documentation for other tools: `tools/adr-validate.py` does not read them, and `tests/test-adr-validate.sh` only checks that they are JSON and that their evidence pattern matches the validator's.
- `tools/adr-validate.py` checks them (Python 3 standard library only). It runs on the build service, never in a pod (FLEET rule 2): `adr-validate.py docs/adr`, and `adr-validate.py --index docs/adr > docs/adr/INDEX.yaml` regenerates the index.

## Sub-ADRs
Any change to ONE design that is not a full replacement (an adjustment, a drift correction, an amendment, an extension) is a sub-ADR of that parent, not an edit to the parent and not a new unrelated ADR. Sub keys: `id, title, status, parent, sub, change_kind, what_changes, why, implementation, date, deciders, sources, spec[, consequences]`. `change_kind` is adjustment, drift-correction, amendment or extension; `what_changes` says which parent MUST lines it adds or alters; `spec` holds the full MUST lines it adds or alters. The effective spec is the parent plus its subs in order. `superseded` is only for a full replacement: write a new parent and set `superseded_by` on the old one. The validator checks that a sub's parent exists, that sub numbers run 01..NN with no gaps, and that INDEX.yaml matches.
- `tools/adr-migrate.py SRC DEST [--kind NNNN-NN=KIND]` moves ADRs written in the first layout (ids without `-00`, subs with the parent keys) to this layout, into a new directory, then you run `adr-validate.py --index` and `adr-validate.py` on it. It reads and writes files only; the author reads each sub's `what_changes` and `why` (old decision and backstory text) and sets `--kind` where `adjustment` is wrong.
- `tools/adr show NNNN [DIR]` prints the effective spec (parent + live subs, in order); `tools/adr ls [DIR]` lists the files.
- Contracts come from ADRs: an order cites the ADR ids it builds against (`ADR-<project>-NNNN-NN`), and its Done-when is derived from those ADRs' MUST lines. `adr-validate.py --cites FILE...` is the warn-only lint (exit 0) that names an order file citing no ADR id. Wiring it into bus.py, the order template and the W-17 contract classes is proposed wording only; the lead approves where it lands.

## Format
The status block comes first, in this order: `id, title, status, superseded_by, supersedes, implementation, date`. Then `context, deciders, sources, decision, spec, consequences, alternatives`. The YAML is a strict subset (see the header of the validator): 2-space indents, full-line comments, quote any value containing `: ` or ` #`, text blocks with `|`, lists as block `- item` or one-line `[a, b]`.

## Status rules (the validator enforces these)
- `status` is one of proposed, accepted, implemented, partially-implemented, not-implemented, superseded, deprecated, rejected.
- `superseded` needs `superseded_by` (an existing ADR that lists this id in its `supersedes`); any other status has `superseded_by: null`.
- `implemented` needs `implementation.status: implemented` and at least one evidence line; `partially-implemented` needs `partial` and evidence; `proposed` and `not-implemented` need `not-implemented`.
- An evidence line names a repo@sha, a `job=<id>` result, or a PASS id. Evidence is added when the thing lands, by the PM pass, not by the builder claiming its own work.
- `spec` lines each carry MUST or MUST NOT (a builder can implement it, a tester can check it). Only a `rejected` ADR may have none.

## Build-crew step (proposed wording for FLEET/class text; the lead approves where it lands)
1. Every architecture or code order cites the ADR ids (NNNN-NN) it builds against; its Done-when is derived from their MUST lines.
2. A change ships its ADR in the same RC: a new parent, a sub-ADR of the design it adjusts, or (full replacement) a new parent that supersedes (mark the old one `superseded` and set both sides).
3. Reviewers check the ADR against the change: does the spec say what the code does, is the status honest, does the validator job pass.
4. Do not edit an accepted ADR to change its meaning; supersede it (full replacement) or add a sub-ADR (adjustment).
