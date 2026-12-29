# Changelog

All notable changes to plasma-core are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html), with one rule on top: **MAJOR is
the wire version.** A release that changes the wire format is a new major; a minor adds
features over the same wire; a patch fixes. Pre-releases are `X.Y.Z-rc.N`. The version is
set once, in the workspace `Cargo.toml`; `bus_whoami` and the console's `/api/health` report
it, and a release tag `vX.Y.Z` must match it (`ci.sh` checks).

## [Unreleased]

## [1.4.2] - 2027-01-02

Repairs to the console sign-in desk and to the client, on top of 1.4.1. Wire version unchanged.

### Deprecated

- The memory server in `memory/` is the older one, kept through 1.4 for those who run it. New users should
  take [Plasma Memory](https://github.com/horsfall-sh/plasma-memory). There is no import from the old store.

### Fixed

- Console sign-in desk: a device name with a capital, a space or another character the device
  list cannot hold was stopped by the browser with no word from the page. The page now turns it
  into a name the list can hold and shows that name. Every enrolment that fails says why.
- Console sign-in desk: the command for the operator's Mac had two places left to fill in and
  left out the first list's number. The page now gives one line that runs as it is, with a
  button to copy it. The folder on the Mac is a field of the page, and the line follows it.
  Before it signs, the list tool shows the device's name and the number of devices and asks yes
  or no; with no terminal to ask on it signs nothing and says so.
- Console sign-in desk: the install steps name the namespace the desk runs in.
- Client: asking for one's mail took seconds on a large journal. The journal now has an index on
  the inbox, made when the journal is next opened. Its schema version does not change and an
  older client still opens it.

## [1.4.1] - 2026-12-30

The message-text repair, on top of 1.4.0. Wire version unchanged.

### Fixed

- The client no longer changes the text of a message without saying so. Up to 1.4.0 it removed
  invisible and direction-changing characters (the joiners inside words and emoji among them) and
  carriage returns, turned other control characters into spaces, rewrote runs of three angle
  brackets and quoted lines that start like its own, and said nothing. Now a `[plasma-mcp] CHANGED:`
  line before the body counts each kind of change, and a `changed` field beside `fenced` carries
  the same counts. Without them, the body is shown as sent.
- Joiners stay in the scripts that write with them (Arabic, Persian and the Indic scripts, for
  example) and inside an emoji.
- `plasma-agent` no longer drops a sender's lines that start with a tag in square brackets, such as
  `[ci]`, and no longer trims a body.

### Changed

- More characters that cannot be seen are removed from a shown body, and counted: filler
  characters, further format controls, and variation selectors that change nothing. U+FE00-FE0D and
  the supplement U+E0100-E01EF are always removed, so a CJK name variant is shown without its
  variant. A selector stays where it changes a symbol, an emoji or a Mongolian letter.
- `bus_send` and `bus_reply` now also refuse a `ref` key or value that holds a filler character, one
  of the further format controls or any variation selector, so an emoji written with U+FE0F is
  refused there. 1.4.0 accepted these.

## [1.4.0] - 2026-12-29

The 1.4 release: everything in the three release candidates below, and what follows here. Wire
version unchanged: additive since 1.3.0, topics off by default, no signature change against the
public 1.3.0. The 1.4 releases are the last that hold the memory server in `memory/`; it goes on
as a project of its own, Plasma Memory.

### Changed

- Dependencies, in every lock file that holds them: `serde` 1.0.230 and `pin-project-lite` 0.2.19
  (the versions before were withdrawn by their authors), `serde_json` 1.0.157 and
  `curve25519-dalek` 5.1.0 (advisories).

### Fixed

- The bus takes checkpoints of a ledger of any length. It read the whole ledger in one request to
  store a checkpoint or give a proof, and the store server refuses an answer of more than 50,000
  rows, so past that length every checkpoint would have been refused as `store_unavailable`. The
  ledger is now read in pages.
- Memory service: a deleted record's text no longer comes back from a recall with
  `include_history`, `as_of` or `include_episodes`.
- Memory harvester: the filter for secrets now also covers keys such as `DB_PASSWORD=`
  and `SECRET_KEY=`, and quoted values, and it runs before a long text is cut, not after.
- Console, the new page: it no longer says "Nothing needs you" when the ledger holds an
  entry of a kind the reader does not know, and it says so when undelivered mail lies
  below the ten rows of stuck mail it is sent. `GET /api/overview` has a new field,
  `stuck_dead`; the reader and the page must be of the same version.

### Added

- `memory/deploy/base/61-netpol-redis-ingress.yaml`: Redis has no password, and the
  example manifests now limit who may reach it.

### Known limits

- The console image built by `console/deploy/Dockerfile` does not hold the new page: `/ui/`
  answers 404 there, and `/ui/` is the first screen the desk opens. Build the page with
  `console/build-ui.sh` and give its folder to the reader with `--web-ui`.
- `console/deploy/manifests/` still holds the older route files (`35-gateway-example.yaml` and
  `40-virtualservice.yaml`), which lead to the console without the desk. Leave them out, or take
  them down, before you count on the desk as the only way in.
- Building and testing the workspace needs the OpenSSL FIPS Provider 3.5.9 on the build machine,
  because the desk links it (`ci.sh` names what is missing before any gate runs).
- When the bus refuses a queued send for good while the sidecar resends it, the send is marked
  failed and the sender is not told; `queued_out` then reads 0. `bus_sent_status` for that peer
  shows what the bus has received.
- A released send left unanswered while its sender is suspended, and then flushed after a sidecar
  restart during the same suspension, is marked failed and no note says it was held. Send it again.
- Topics and the cubby are off by default, and no client in this repository uses them yet.
- The code has not been independently audited.

## [1.4.0-rc.3] - 2026-12-23

A release candidate for 1.4.0. Wire version unchanged: nothing here changes a frame, a ledger
entry or a signature. The bus is as in 1.4.0-rc.2. This candidate adds the first slice of the
new console page, and one fix to the client, which the sidecar carries.

### Added

- Console, the first screen of the new page (read only). It draws from the reader's live feed
  (`GET /api/live`), each panel on its own, so one failed read leaves the others standing and
  says when it failed. A green mark is shown only where a check stands behind it: an entry the
  page did not check says so. A calm line likewise: "live" is read only from a feed that gave a
  sign of life in the last 30 seconds (the reader sends a `quiet` event on a feed with nothing
  to say), and "Nothing needs you" only from an overview that was read and covers the whole
  ledger. While entries are not read, the page says how many, and makes no statement from what
  it did not find.
- Console, a sign-in desk (`plasma-core-desk`), meant to be the one part of the console with a
  route (`console/deploy/manifests/` still holds the older route files). It lets a device in on
  a passkey, and only a device that a signed device list names. It reads; it writes nothing to
  the bus. Its deploy files under `console/deploy/desk/` are a draft and are applied by nobody
  yet.
- `crypto/plasma-core-ossl-fips`, the one crate that calls OpenSSL. The desk checks passkey and
  device-list signatures through it: it uses the FIPS 140-3 validated OpenSSL FIPS Provider
  3.5.9 (CMVP #5586), operated outside its tested environment unless the OS and CPU match a
  listed one. No other crate of this line uses the library, and the suite it was written for
  is not part of this line.
- The picture script for the first screen in two sizes, phone and desk (`console/shots.sh`).

### Fixed

- A send that a reachable bus did not take (`state: queued` because its store was busy, a rate
  limit was reached or its answer was lost) now goes out by itself, usually within 15 seconds. It
  stayed in the outbox until `bus_flush`, a restart or the end of the next outage. For 60 seconds
  the same signed bytes are resent; after that the send is signed again under a new message id.
  Either way it is delivered once.

### Known

- Building and testing the workspace now needs the OpenSSL FIPS Provider 3.5.9 on the build
  machine, because the desk links it (`ci.sh` names what is missing before any gate runs).

## [1.4.0-rc.2] - 2026-12-23

A release candidate for 1.4.0. Wire version unchanged; everything here is additive on the wire.

### Added

- A pair counter. A send's result says what waits between the sender and the recipient:
  `bob: 2 waiting, 1 in progress, 3 expired since your last send, oldest waiting 5 h`. The
  summary shows the same line for every peer with something to report, with the age of the
  reading. Counts and ages only; an answered message is in none of them. Additive on the wire:
  an older client ignores it, and an older bus answers without it. Messages sent before the bus
  is updated are not counted.
- A status call (`sent_status`, the `bus_sent_status` tool): for one peer, what became of each
  message you sent it: waiting, picked up, answered, done or expired, with the time. Ids,
  states and times only; your own messages only.

### Changed

- A new send that cannot be sealed because the registry cannot be reached is kept in the
  sidecar's journal and goes out by itself when the bus answers (`state: held`; `held` in the
  summary). It is dropped after 24 hours or at its deadline. A reply is not held.
- The sidecar renews the lease on every message its agent has not finished (`hold`): seen or not,
  read, in progress, and a put-off one once it is delivered again. Work longer than the delivery
  limit (about 2.5 hours) no longer dead-letters its message; the age limit is unchanged. It takes
  effect on a bus with `hold_enabled` set to `true`; on any other bus nothing changes.

### Fixed

- A held send is dropped only on a definite answer. A suspended sender or a passing fault keeps it
  waiting.

### Known

- A released send left unanswered while its sender is suspended, and then flushed after a sidecar
  restart during the same suspension, is marked failed and no note says it was held. Send it again.

## [1.4.0-rc.1] - 2026-12-23

A release candidate for 1.4.0. Wire version unchanged: additive since 1.3.0, topics off by
default, no signature change against the public 1.3.0.

### Added

- Topics and a private per-agent store, the cubby, on the bus side (`topic_op`), with work-log
  feeders and a registry `approval_key`. Off unless the deployment variable `topics_enabled` is
  `true`. The bus serves topics, but no client uses them yet: the sidecar, its MCP tools and the
  other programs in this repository never send `topic_op`.
- `memory/`: the memory server, a Spin component backed by Redis, with deploy examples.
- `agent-toolkit/`: hooks, settings, skills and role files for running agents on the bus, with a
  leak-lint tool and pre-receive gate.
- The deployment audit: `audit_mode` `accept` and `required`, off by default. Audit reads
  (`audit_get`, `audit_window`; MCP tools `bus_audit_get`, `bus_audit_window`,
  `bus_audit_key_get`) for the identities in `audit_readers`, each read ledgered first.
- Import of earlier history under seal (`audit_import_put`, `audit_import_seal`;
  `tools/plasma-core-import`).
- `plasma-core-smoke audit-enrol`, and `--gen-master` for the offline auditor key tool.
- `docs/FEATURES.md`, the feature list, with a check in `ci.sh`.
- Documentation-only examples in `docs/examples/`, and the knowledge store in `knowledge/`.
- `RELEASING.md`: the publication rules, and `ci/release-check.sh`, which refuses a version that
  is already tagged or has no changelog entry.

### Changed

- Licence is AGPL-3.0-only (LICENSE, NOTICE, manifests, SPDX headers, CLA template, licence
  gates). No code behaviour change.
- `GET /v1/info` needs a bearer token, the new secret variable `info_token`. While it is empty or
  unset the bus answers 401 to everyone. `bus-upgrade` sends the token.

### Fixed

- plasma-agent: a symlinked config is refused, the home directory is read-only, patch size and
  the wall-clock time of a model call are capped, and git timeouts and error output are handled.
- The registry roster rejects reserved subjects and bounds the input it decodes.
- Fixes to the sidecar, the store server and descriptor passing, and recall now fails closed
  when a fetch fails.
- The sidecar builds on macOS. Self-update is compiled for Linux only; elsewhere it is
  refused and nothing is read, written or run. Install a new binary by hand there.

### Upgrading from 1.3.0

There is no wire change and no data migration: stored data is read as it is.

1. Build the tagged commit (the [quickstart](docs/quickstart.md) has the steps).
2. If you run the store server, upgrade it before the bus: this release adds statements to its
   allowlist.
3. Upgrade the bus. Take the new `topics_enabled` variable into your own `spin.toml` as
   `deploy/single-box/spin.toml` declares it; leave it `false`.
4. If you read `GET /v1/info`, or use `bus-upgrade`, set the secret variable `info_token`.
5. Replace the sidecar and tool binaries.

### Known limits

- A send made while the registry cannot be reached is refused and is not queued: send it again
  when the bus answers. The fix is planned for 1.4.0-rc.2.
- Topics and the cubby are off by default, and no client in this repository uses them yet.
- A second sealing suite, "suite 2", is not in this release.
- The code has not been independently audited.

### Cryptography and certification

This release holds no FIPS 140-3 validation and claims none. It does not use the OpenSSL FIPS
Provider or any other validated module, so no certificate covers any of its cryptography.
Sealing is X-Wing HPKE and signatures are Ed25519, from the RustCrypto, dalek and libcrux
crates.

## [1.3.0] - 2026-12-14

Wire version unchanged: 1.3 speaks the same protocol as 1.0 and is a MINOR.

### Added

- `sdk/plasma-agent`: a provider-neutral tool-loop agent in Python (Anthropic and any
  OpenAI-compatible endpoint) that takes tasks from bus mail. It has a spend ledger with a total
  stop and an adaptive daily cap, a separate tool runner, and async task semantics: receipts,
  progress, cancel, measured timeouts and results by reference. Standard library only, apart
  from the pinned `anthropic` SDK.

### Known limits

- Self-update rollback (v1.3): when the successor fails at step 7 and the old binary is restored,
  the rollback drops the stdin bytes the old process had already read and its MCP session. The old
  binary reads a carry only when it starts as a successor, so keeping them would be a protocol
  change. The client re-initialises its MCP session after the restart. Planned for v1.4.
- `exec_permitted` (self-update) decides by the file's mode bits alone: it does not read ACLs or
  supplementary groups, so it errs toward refusing. A binary an ACL would let the process run can
  still be refused before the swap.
- Self-update from a build without the pin fails closed. A build that carries no well-formed pin
  cannot tell its `.bak` from another file, so it never execs a rollback and the update is refused.
- Backlog for v1.4: a test that a dead accept loop ends the process.

## [1.1.0]

Wire version unchanged: 1.1 speaks the same protocol as 1.0 and is a MINOR. The release is the
frozen scope the lead named, combined as one stack on the green v1.0.0 sha and judged by one
build.

### Added

- Export gate: the names scan also looks for in-house names encoded as hex, upper hex and
  base64, and for binaries, private addresses and record ids; the encoded scan has its own
  allow file so neither allowance can cover the other's scan. An allowance that matches
  nothing now **fails** the gate, because a stale allow line is an excess nobody re-checks --
  and the one that existed, for `sealed.json`'s four hex host names, went with the v1.0.0
  regeneration that was its reason.
- `ci.sh` builds every shipped binary with no dev-dependency edge (`cargo build --workspace
  --bins`), and the sidecar as it actually ships (`--release`). Nothing in the file plain-built
  a product binary before: `--all-targets` pulls in dev-dependencies, whose features unify with
  the normal graph, so the one feature the product must not need was switched on by the act of
  testing it. 26 gates passed over a sidecar that could not be built.
- `Signer::clear_halt_recording`: the operator's clear with the clear recorded, as one method,
  because the ordering *is* the rule -- a clear that cannot be recorded is not made. The
  shipped `clear-halt` reached the journal through `journal_mut`, which exists only under the
  `testkit` feature, so the sidecar could not be built without a test feature enabled.
- Kid derivation vectors (`spec/vectors/kid/basic.json`, 8 kids, signing and KEM), written by
  `gen-topics` over the public crypto API and checked against a second implementation. Test
  data only; listed in `CONTRACT.md`.

- `docs/quality/release_exit.py`: the release-exit checklist, report-only, kept with the
  release it gates. It measures the exit criteria git can see -- a linked tracker row, a test
  touched and a non-author reviewer per fix, one writer per file, `Order-Id` coverage, and
  changed lines by review status -- and exits 2 rather than passing when it cannot measure.

### Fixed

- Retry: an exact retry never sends twice.
- The console shows a warn-mode summary as a summary, not as a refusal.
- `build-export.sh` refuses a source ref whose gate or allow lists differ from the one it is
  exporting.
- The export-names scan counted a path containing `:` wrongly and failed open.
- Space vectors regenerated with neutral identities; `r_retire` ordering fixed.
- A test assertion that read like the rule and matched no code: the pre-bootstrap registry
  case expected a message this crate never returns, and no gate had ever run it.

### Changed

- The export **patterns** scan is warn-only in 1.1 and enforced for the public build.
- The R-STORE-L1 retest cases T1-T3 are ignored until fixed (lead ruling), with the adopt
  tool's three claims about itself recorded beside them.
- `docs/dispositions.md` records the disposition of all 91 scanned branches, with the
  operator's and the lead's rulings against each.

## [1.0.0]

The first release; wire version 1. Early software: not independently audited.

### Added

- Bus: signed, timestamped, single-use `/v1/<op>` requests served by a Spin WebAssembly component.
- Identity and registry: Ed25519 signing and X-Wing encryption keys in a t-of-n-rooted registry log.
- Envelopes: COSE_Sign1 over a chained header, bodies sealed with HPKE to the recipient.
- Inbox delivery: send, leased pickup, ack and nack, redelivery and a dead letter.
- Ledger and checkpoints: a content-free signed ledger, Merkle checkpoints and a witness that refuses a fork.
- Audit mode (optional): senders also seal each body to an auditor key.
- plasma-mcp: an MCP server with the `bus_*` tools, local keys and journal, bodies fenced as data.
- Rust client library (`plasma-core-client`).
- Stores: Spin SQLite for one box, the encrypted store server, and a conformance harness.
- Conformance: shared test vectors, checked by the crates and by Go's reference verifier.
- Version reporting: `bus_whoami` and `/api/health` return the release version.
- Docs: README, quickstart, architecture, security model, configuration, FAQ and decisions.

The pre-release history below, 0.1.0, was never tagged; it is kept for its detail.

## [0.1.0] (untagged)

The first public release. Early software: not independently audited, and the formats may still
change. See [NAMING.md](NAMING.md) for how the project name maps to crates, binaries and variables.

### Added

- **Bus** (`plasma-core-core`): a Spin WebAssembly component serving the `/v1/<op>` operations of
  [`spec/client-api.md`](spec/client-api.md). Every request is signed, timestamped (±60 s) and
  single-use.
- **Identity and registry**: Ed25519 signing keys and X-Wing (X25519 + ML-KEM-768) encryption keys,
  enrolled in a registry log rooted in a bootstrap entry signed by t-of-n admins.
- **Envelopes**: COSE_Sign1 over a header that chains each step of a conversation to the one
  before it; bodies sealed with HPKE to the recipient
  ([`spec/protocol.md`](spec/protocol.md) §§4–6).
- **Inbox delivery**: send, pickup with a lease, ack and nack; redelivery on lease expiry and a
  dead letter after five deliveries.
- **Ledger and checkpoints**: a content-free signed ledger of what happened; `plasma-core-checkpoint`
  publishes Merkle checkpoints as C2SP signed notes and `plasma-core-witness` cosigns them, refusing a
  fork.
- **plasma-mcp** (`plasma-core-sidecar`): an MCP server over stdio and a local Unix socket with ten
  `bus_*` tools ([`docs/mcp-tools.md`](docs/mcp-tools.md)); keys in mode-0600 files, a local
  SQLite journal, and message bodies fenced and labelled as data.
- **Rust client library** (`plasma-core-client`).
- **Stores**: Spin's built-in SQLite for one box; an encrypted store server
  (`plasma-core-store-server`, libSQL/Turso); a Redis backend crate not yet wired into the bus; a
  conformance harness every backend runs.
- **Conformance**: shared test vectors in `spec/vectors/`, checked by the crates and, for signed
  notes, by Go's reference verifier.
- **Docs**: README, [quickstart](docs/quickstart.md), [architecture](docs/architecture.md),
  [security model](docs/security-model.md), [configuration](docs/configuration.md),
  [FAQ](docs/faq.md), [decisions](docs/decisions.md), CONTRIBUTING, SECURITY and a code of
  conduct.

### Not in this release

Topics and subscriptions, bus check-ins, the deployment audit (`audit_mode` `accept` and
`required`; a bus or plasma-mcp set to either refuses to start), attestation, key-file encryption, a retention and
legal-hold API, the web console and non-Rust bindings are specified but not built. The README's
"Not built yet" list is kept current.

[Unreleased]: https://github.com/OWNER/plasma-core/compare/v1.1.0...HEAD
[1.1.0]: https://github.com/OWNER/plasma-core/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/OWNER/plasma-core/releases/tag/v1.0.0
