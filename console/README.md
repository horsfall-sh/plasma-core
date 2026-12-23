# plasma-core console — v0

A **read-only** console over the bus. It serves four read ops, and the page
that reads them **verifies every ledger entry in the browser** using this
repo's own `plasma-core-proto` compiled to wasm — so the console is not asking you
to trust it, the proxy, or the bus operator.

What it is not, in v0: not a control plane, not an admin tool, not a dashboard
with a write button somewhere. **No write op is reachable from the page**, and
the browser never holds a signing key.

```
console/
  plasma-core-console/          proxy + static server (std only, no HTTP framework)
    src/api.rs             the ONLY place a bus Args is built; 4 read ops; typed views
    src/http.rs            HTTP/1.1 by hand; 15s timeouts; 256 KiB cap
    src/main.rs            strict flag parser; exact-allowlist asset serving
    tests/metadata_only.rs the tripwire: no body-shaped field may reach a view
  plasma-core-console-verify/   cdylib -> wasm32-unknown-unknown, raw C ABI, no wasm-bindgen
    tests/canary.rs        negative acceptance (see "Reading red", below)
  plasma-core-console-ui/       the Leptos CSR reader, served at /ui/ — ITS OWN cargo workspace
    src/timeline.rs        timeline layout in pure Rust, 9 native tests, no DOM
    src/draw.rs            canvas drawing; src/app.rs components; src/net.rs read-only fetch
  web/                     the hand-written v0 reader, served at / (index.html, app.js, verify.wasm)
  web-ui/                  trunk's output for /ui/ — a build artifact, NOT committed
  export/build-export.sh   snapshot a running console into ONE self-contained HTML
  screenshots/             rendered proof, see "Screenshots"
  build.sh, build-ui.sh, run-local.sh
```

## Two readers, on purpose

`/` is the hand-written HTML/CSS/JS reader. `/ui/` is the Leptos CSR reader. Both
talk to the same read ops and both verify in the browser with the same
`plasma-core-console-verify` wasm; neither can write. Keeping v0 at `/` is what makes
the Leptos tree falsifiable — if a verdict differs between the two readers, one
of them is wrong, and you can see it without a debugger.

## The sign-in desk (slice 0)

`plasma-core-desk` stands in front of the reader where the console has a route: passkey
sign-in on a device that a signed device list names, then a pass-through of read calls. It is
its own crate with its own page and README: [plasma-core-desk/README.md](plasma-core-desk/README.md).
Without the desk the reader is what it was: bound to the loopback address, with no sign-in.

## Runbook

### 1. A local bus

```sh
~/plasma-core-local/bringup.sh          # log: bringup.log
```

This wipes `dev/`, `spin-state` **and `$REPO/deploy/single-box/.spin`**. That
third path is not optional: Spin keeps the app's default SQLite database next
to the manifest and ignores `SPIN_STATE_DIR` for it, so wiping only the state
directory leaves an old ledger behind a new pin and every request answers
`registry_tamper: bootstrap is not the pinned entry`.

Re-running the script **rotates the local keys**. It ends with
`plasma-core-smoke run` (10 ledger entries) and `plasma-core-checkpoint once`, which
produces an **unwitnessed** checkpoint on purpose — that is acceptance case 2.

> `dev/smoke-identities.json` holds **master seeds** for every smoke identity
> plus the bootstrap pin. Never print it. Public fields only: `bus_id`,
> `ledger_pub`, `canary`, `checkpoint_name`. Identities are passed to the
> console as **file paths**, never as argv — argv is visible in `ps` to
> anything else in the pod.

### 2. Build and serve

```sh
./console/build.sh                 # builds web/verify.wasm, asserts zero imports
./console/build-ui.sh              # tests + fmt + clippy, then trunk-builds web-ui/ (needs trunk)
                                   # --build-only: the trunk build alone, for a caller that ran the rest
./console/run-local.sh             # serve on 127.0.0.1:8099, log ~/plasma-core-local/console.log
```

`build.sh` fails the build if the wasm declares **any** import. That assertion
is the thing that keeps the verifier honest: a module with no imports cannot
phone home, cannot read the clock, and cannot be handed a result by the page.

**The zero-import assertion covers the raw-ABI verifier only.** The Leptos wasm
at `/ui/` *must* import JS glue — that is how wasm-bindgen reaches the DOM — so
it is held to a different line: it is a UI, it never holds a key, and the
verdicts it shows are computed by the same import-free verifier module.

`build-ui.sh` is not optional before serving `/ui/`: without `web-ui/` the route
answers with a message telling you to run it, not a 404. **Re-run the console
after a UI rebuild** — the asset map is built once at startup from a directory
listing, so trunk's content-hashed filenames change underneath a running process.

### 2b. Serving

`run-local.sh` passes `--web console/web` and `--web-ui console/web-ui` and
prints both readers at startup. Assets under `/ui/` are served by **map lookup
on the filename**, never by joining the request onto a path: `/ui/../web/app.js`
is a 404 because no such key exists, not because a traversal check caught it.

### 3. A static export

```sh
SUBJECT=smoke-sender CONSOLE=http://127.0.0.1:8099 ./console/export/build-export.sh
# -> console/export/plasma-core-console-export.html
```

One file, 191282 bytes, openable from `file://` with the bus **stopped**. It
embeds the signed entries and the verifier and recomputes every verdict when
you open it. The paging buttons, the subject lookup and the envelope check are
inert in an export: a snapshot answers only the questions it was taken with.

The built export **is** committed, unlike `web/verify.wasm`, because it is the
deliverable someone is meant to open and disbelieve — it has to be fetchable
without a toolchain. It carries only public material: signed entries, the
pins, and the verifier. No identity file, no seed, no key.

## The read surface

Four read ops, and nothing else: `ledger_get`, `registry_get`, `verify`, and
`options` (the Permissions tab).

- **`ledger_get` is auditors-only, and a denial WRITES an `acl_denied` deny
  entry to the ledger.** Never retry it on denial. A retry loop against an
  unauthorised console would append denial noise to the record it is rendering.
  The UI says this where it happens.
- `registry_get` and `verify` have no ACL (decision O18).
- `MAX_LEDGER_PAGE` is 256.
- **`options` answers what one identity may do on a path, or which rules a
  pattern touches** (contract §9). The console asks only when an operator
  presses the button, never on a timer, and checks the path or pattern and
  the identity locally first, so nothing the bus would refuse for its shape
  is sent. It also sends at most 30 a minute and refuses the rest itself,
  unsent, because the bus ledgers a `rate_limited` refusal too. The page is
  not the guard: a script or a cross-site link can call the endpoint. Its
  answer is **not signed**: it is the bus's reading of its rules
  today, and **display only**: nothing may base a decision on it. The signed
  rules are the registry entries (Subject tab). The bus serves `options`
  only with its switch on; otherwise it answers like an unknown op. Turning
  that switch on is a bus config change, so it belongs in the A-119 shadow
  spec and is applied by the builder, not by this console. The bus does not
  check that the identity is enrolled, so a name nobody holds still matches
  the `*` rules.

### Reads must not mutate the ledger

A console read is an observation; it must leave no trace in what it observes.
**Measured:** `ledger_size` stayed **13** across repeated `/api/health`,
`/api/ledger`, `/api/registry` and four `/api/verify` calls. Dropping
`txn_state` (below) is what buys this — it is the only read in the brief whose
refusal path appends.

### `/api/verify` takes hex, not JSON

The body is the envelope **as hex**, `content-type: text/plain`. A JSON body
returns `400 bad_request`. This surprised me once and will surprise the next
reader.

### `/api/reels` reads a fixture until auditor sealing lands

`serve --reels-fixture <file>` points the Reels tab at a JSON array of records
(`msg_id, txn, step, from, to, kind, at, body?`); see
`fixtures/reels.example.json`. A record with no `body` is shown sealed, metadata
only. With no `--reels-fixture` the answer says `source: "none"`, never an empty
reel. The page's window defaults to 24 h, so choose "all" for the example, whose
times are fixed. Bodies are untrusted text: shown as text, never as HTML.
Design: `docs/design/console-audit-views.md` § Reels.

## v0 deviations — read before judging the scope

The placeholder this file replaces promised `inbox_summary`, `txn_state`, a
flow map and verify-against-witness. Where v0 differs:

1. **`txn_state` is dropped.** It is parties-only (`core/plasma-core-core/src/bus.rs:1313`)
   and a refusal **appends a Deny entry** (`bus.rs:752`). A polling console
   would write noise into the record it renders. The transactions view is
   **derived** from verified `ledger_get` entries instead, and is labelled
   derived in the UI. A reviewer's finding; verified in the code at `7bee850`.
2. **`inbox_summary` is not in v0.** The three verifiable read ops came first.
3. **Unwitnessed is never green.** A checkpoint the bus signed itself is
   **amber, UNWITNESSED**. Signed-by-the-thing-being-checked is not evidence,
   and the local bus pins **zero** witness keys, so this is the normal case
   here, not a failure.
4. **A local `smoke-auditor` identity.** v0 reads as a smoke identity against a
   local bus. Queued for the cluster administrator: enrol a console identity and add it to the
   `auditors` Spin variable on plasma-core-dev.
5. **`web/verify.wasm` is a build artifact and is NOT committed.** Run
   `build.sh`. A committed binary nobody rebuilds is a binary nobody checks.
6. **Unknown keys: the brief and the spec disagree.** The brief's acceptance 3
   wants unknown keys ignored; the spec rejects them (`spec/protocol.md:223`,
   `request.rs:497`). Resolution in v0: unknown **query params** are ignored at
   the console's own HTTP surface, the **bus boundary stays strict** by
   construction (a typed `Args` is the only thing built), and an unknown
   **flag** is a hard error. The phrase came from the orchestrator's relay of
   the design doc; I never saw the original document.
7. **13 event kinds, and a 14th arrives as a PARSE ERROR, not an unknown kind**
   (`proto/plasma-core-proto/src/ledger.rs:192`, decision O20). The live set is
   send, deliver, ack, nack, lease_expired, dead, failover, deny, deny_summary,
   security, registry, checkin, checkpoint — `failover` and `checkin` are
   defined but never emitted (D40), so ≤11 occur in practice.
8. **Three distinct null-proof messages.** "No note at all" is distinguishable;
   "newer than the checkpoint" vs "not in the index" is **not** distinguishable
   from a single reply, and the UI says so rather than guessing.

## Reading red: the negative acceptance

Every canary must read red, and **at the check it is named for** — "never
all-green" is necessary but far too weak on its own.

Run: `cargo test -p plasma-core-console -p plasma-core-console-verify` (9 tests).

| canary | reads red at | note |
|---|---|---|
| `entry-broken-prev` | `chain_ok` false, `prev_ok` false at index 1 | |
| envelope truncated | `envelope` — `bad_cbor: UnexpectedEof` | |
| bad-signature, forged-sender, unknown-kid | **`kid` — "unknown kid"** | short-circuits; see below |
| `note-wrong-root` | not drivable here; see below | substituted, see below |

Two honest caveats, both of which cost me time to establish:

- **The three envelope canaries short-circuit at `kid`.** They are signed for
  bus_id `vectors`, whose kid is not in this registry, so the verifier stops at
  the first check it cannot get past and never reaches the signature. They are
  the **bus's** test (`proto/plasma-core-proto/tests/vectors.rs:533`), not this
  verifier's. Reading the row count instead of the check **name** would let you
  believe the signature check ran when it did not.
- **`note-wrong-root` cannot be driven through this verifier at all.** Its
  `leaves` are opaque strings (`"entry-0"`), while the verifier recomputes the
  root from signed entry bytes. Rather than claim an untested case, I
  substituted **two negatives built from the live ledger**:
  - **reorder entries 4 and 5** inside the checkpointed prefix: all 13
    signatures still valid, `prev_ok` false at 4, 5, 6, computed root
    `520d71bdfac8ed75…` vs pinned `ae38480b6e319d5f…` → **`root_matches`
    false**. This is the case that matters: *the Merkle root catches what the
    signatures cannot.*
  - **flip one byte in entry 7**: `bad_signature`, `prev_ok` None ("not
    checked" — never guessed), `root_matches` false.

## Screenshots

`screenshots/` holds twelve shots of the v0 reader at 1280×900 — six live, six
of the static export — plus five `ui-*.png` of the Leptos reader, rendered in
headless Chromium. The export shots are the
load-bearing ones: they are the file opened from `file://` with no bus running.

Rendered verdicts match the headless measurements exactly — 13/13 verified,
`chain_ok` true, head matches, checkpoint signed by `single-box-ck` over size
10 root `ae38480b…`, witnessed **false** → amber UNWITNESSED.

Reproducing them needs a browser, and a minimal container has neither the
shared libraries nor **any font** (text renders as blank boxes, which looks
like a broken page and is not). `scripts/` is not the place for that setup; it
is environment-specific and lives in the session record instead.

### The first screen, in two sizes

`./console/shots.sh [out-folder]` draws the first screen of the `/ui/` page at 390×844
(phone) and 1440×900 (desk) and writes `first-screen-390x844.png` and
`first-screen-1440x900.png`. It needs a page build in `console/web-ui`, node,
`playwright-core` on `NODE_PATH` and a headless Chromium with a font; it builds nothing and
opens no connection beyond 127.0.0.1.

**No bus and no reader run for these two pictures.** `shots/stand-in.mjs` serves the built
page under the reader's own response headers, with recorded answers behind it: the reader's
pinned overview and security answers (`web/test/fixtures/served`) and five hand-written files
(`shots/answers`, with a note on each). The ledger it serves is empty, so the header reads "no
entry to check" and nothing on the picture is drawn as checked. They show the layout and the
words of the first screen in both sizes, and they fail the run if the page is blank, shows a
failed read, runs over the side of the screen or has no font to draw with.

## Dependencies

The bus-facing crates add **no new third-party crate**: `plasma-core-console` is std
only, and `plasma-core-console-verify` is a shell over `plasma-core-proto`, so there is
**no second implementation** of the signature, chain or Merkle checks.

The `/ui/` reader does add a UI-only tree — leptos, wasm-bindgen, web-sys,
js-sys, serde — and trunk + wasm-opt as build tools. That is **decision D55**:
*the console is a UI-only Leptos CSR tree; it reads through the bus read API and
holds no store credential.*

The enforcement is not a convention, it is the build graph:
`console/plasma-core-console-ui` is **excluded from the root workspace** and carries
its own `[workspace]` and `Cargo.lock`, so the UI tree never enters the root
lockfile and cannot become a dependency of anything that runs server-side. The
root excludes `research/storage-libsql` (not published) for the same reason.

That exclusion has a cost worth stating plainly: **`cargo test --workspace` does
not run the UI's tests.** `ci.sh` therefore carries explicit `--manifest-path
console/plasma-core-console-ui/Cargo.toml` lines for fmt, clippy and test. The trunk
build itself is deliberately *not* in CI — it downloads wasm-bindgen-cli and
binaryen, which is not something a CI run should do on every push.

### Sizes, measured

| artifact | raw | gzipped |
|---|---|---|
| `web/verify.wasm` (raw C ABI verifier, zero imports) | 267760 | 104674 (102.2 KB) |
| `web-ui/*_bg.wasm` (Leptos reader, includes the verifier) | 525013 | 207099 (202.2 KB) |

The Leptos reader is about twice the verifier it contains. Before wasm-bindgen
and `wasm-opt -Oz` it is 2603463 bytes, so the optimiser is doing most of the
work and is not optional.

### Profile flags that do not work here, so nobody retries them

- **`strip = true` breaks the build**, and not where you would look. It removes
  the `target_features` custom section, so wasm-bindgen can no longer tell
  wasm-opt which Wasm features are on; wasm-opt then fails *validation* —
  `memory.copy operations require bulk memory operations`, `Fatal: error
  validating input` — minutes after the compile that caused it. Drop `strip`;
  `wasm-opt -Oz` strips anyway.
- `lto`, `codegen-units = 1` and `panic = "abort"` all fail to **compile** the
  libcrux/zeroize/subtle chain for `wasm32-unknown-unknown`.

For the raw-ABI verifier, `-C opt-level=z -C strip=symbols` is fine (358 KB →
268 KB) — it has no wasm-bindgen step to deprive of the feature section.
