# ADRs as the system of record (fleet standard v1, W-19)

An ADR is the written spec of a decision. Whoever builds, tests or reviews reads the ADR to learn what was meant; they do not have to read the code. Files are YAML, one per decision, in the project repo:

- `docs/adr/NNNN-slug.yaml` (NNNN matches the id's number), plus `docs/adr/INDEX.yaml` (id, title, status, superseded_by).
- `docs/adr/0000-template.yaml` is the template; `docs/adr/schema.json` is the JSON-Schema of the parsed file.
- `tools/adr-validate.py` checks them (Python 3 standard library only). It runs on the build service, never in a pod (FLEET rule 2): `adr-validate.py docs/adr`, and `adr-validate.py --index docs/adr > docs/adr/INDEX.yaml` regenerates the index.

## Format
The status block comes first, in this order: `id, title, status, superseded_by, supersedes, implementation, date`. Then `deciders, sources, context, decision, spec, consequences, alternatives`. The YAML is a strict subset (see the header of the validator): 2-space indents, full-line comments, quote any value containing `: ` or ` #`, text blocks with `|`, lists as block `- item` or one-line `[a, b]`.

## Status rules (the validator enforces these)
- `status` is one of proposed, accepted, implemented, partially-implemented, not-implemented, superseded, deprecated, rejected.
- `superseded` needs `superseded_by` (an existing ADR that lists this id in its `supersedes`); any other status has `superseded_by: null`.
- `implemented` needs `implementation.status: implemented` and at least one evidence line; `partially-implemented` needs `partial` and evidence; `proposed` and `not-implemented` need `not-implemented`.
- An evidence line names a repo@sha, a `job=<id>` result, or a PASS id. Evidence is added when the thing lands, by the PM pass, not by the builder claiming its own work.
- `spec` lines each carry MUST or MUST NOT (a builder can implement it, a tester can check it). Only a `rejected` ADR may have none.

## Build-crew step (proposed wording for FLEET/class text; the lead approves where it lands)
1. Every architecture order cites the ADR ids it builds against.
2. An architecture change ships its ADR in the same RC: a new ADR, or a new one that supersedes (mark the old one `superseded` and set both sides).
3. Reviewers check the ADR against the change: does the spec say what the code does, is the status honest, does the validator job pass.
4. Do not edit an accepted ADR to change its meaning; supersede it.
