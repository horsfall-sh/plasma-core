# Contributing to plasma-core

Thank you for looking. plasma-core is early (v0.1.0), and issues, reviews and pull requests are
all welcome. This page says how a change is made here. What the system is lives in
[`spec/`](spec/); why it is that way lives in [`docs/decisions.md`](docs/decisions.md).

By taking part you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md). To report a
security problem, do **not** open an issue: see [SECURITY.md](SECURITY.md).

## Before you start

- **Small changes** (a typo, a clearer error message, a missing test) can go straight to a pull
  request.
- **Anything larger** (new behaviour, a format change, a new store backend) starts as an issue, so
  we can agree the shape before you spend the time.

## 1. Spec first, and the decision ships with the code

A change that alters behaviour, a wire or file format, or a security property updates the spec
in the same pull request, and adds or updates a row in [`docs/decisions.md`](docs/decisions.md).
A record that lags its code is worse than no record: it is one you are entitled to trust and
cannot.

What counts:

- **Behaviour**: what a call does, refuses, returns, retries or logs. If an observer outside the
  process could notice, it counts.
- **Format**: anything that crosses a boundary and is read by something that did not write it:
  a wire envelope, a stored row, a file on disk, an exit code, a config key.
- **Security**: what is authenticated, authorised, encrypted, sanitised or fenced, and what the
  threat model assumes of its host.

What does not count: refactors with no observable difference, comments, formatting, and tests
that assert existing behaviour. A test that *changes* what is asserted counts, because the
assertion is the behaviour's definition.

Signature and hash domain labels are part of the wire format; see [NAMING.md](NAMING.md) before
touching one.

## 2. Open questions are rows, not prose

A question that has not been decided goes in `docs/decisions.md` as its own row. Closing it means
changing that row to the decision that closed it; a row never silently disappears.

## 3. Decision numbers are permanent

`D<n>` numbers are assigned in order and never reused. A superseded decision keeps its row, marked
`superseded by D<m>`, so an old reference still resolves.

## 4. The gate

`./ci.sh` is the gate: `cargo fmt --check`, `cargo clippy -D warnings`, `cargo deny`, the full test
suite and the test vectors. It needs `rustfmt`, `clippy`, `cargo-deny`, `cargo-audit`, the MSRV
toolchain named in `Cargo.toml` (`rust-version`) and the `wasm32-wasip2` target. If one is
missing it says which and exits 70 without judging anything; that means "install the tool", not
"the code is broken".

Two habits that save time:

- **Keep the full log of a long run.** Piping it through `tail` shows nothing until it exits, so a
  hang looks like work.
- **A test that waits on a child process waits with a bound**, and asserts the exit status rather
  than discarding it.

## 5. The readability bar

Strive to make the code clear, clean and comprehensible by humans. That applies to all of it:
the protocol crates, the sidecar, the stores, the tools and the tests.

- **Plain names.** A reader new to the module should be able to guess what a name holds.
- **Short functions with one job.** If you cannot say what it does in one sentence without "and",
  it is two functions.
- **Comments explain why, not what**: the constraint, the attack or the decision that made the code
  look like that, citing the `D<n>` where there is one.
- **Each file opens by saying what lives in it** and how it fits the ones around it.
- **No clever tricks where a plain version works.**
- **Dead code is removed, not commented out.**
- **Tests read as examples.** A test name is a sentence about behaviour.

Readability is reviewed alongside correctness, and a review may ask for a rewrite for clarity
alone.

## 6. Every module has a CONTRACT.md

Each crate has a `CONTRACT.md` at its root: what it promises, its inputs, outputs and errors,
what it does not promise, and how to test it. A change to behaviour that leaves the contract as it
was will be asked to update it.

## Pull requests

- One logical change per pull request, with a description of what and why.
- `./ci.sh` green, or say which gate you could not run and why.
- New behaviour comes with a test that fails without the change.
- Before a contribution can be merged, the contributor signs the individual Contributor Licence
  Agreement in [CLA.md](CLA.md) (a template, pending legal review) and says so in the pull
  request. It keeps your copyright, licenses your work to the project under AGPL-3.0-only, and
  lets the copyright holder relicense contributions, including under commercial terms.

## The release gate

How a version is chosen, tagged and published is in [RELEASING.md](RELEASING.md).

`./ci.sh` is the gate a release must pass. It first checks the environment and exits **70**
(not run, nothing judged) when a tool is missing, listing every missing tool at once.

CI prerequisites:

- Rust: the stable toolchain with `rustfmt` and `clippy`; the MSRV toolchain named by
  `rust-version` in `Cargo.toml`; the `wasm32-wasip2` target.
- `cargo-deny` and `cargo-audit`.
- **node**: runs `conformance/wasm32-probe`, the only check that sees integer narrowing on the
  bus's 32-bit target (Q2-04).
- **Go**: runs `conformance/note-go`, the checkpoint note against Go's reference signed-note
  verifier (A3.2).

Skipping the node or Go check takes an explicit `SKIP_WASM32_PROBE=1` or `SKIP_NOTE_GO=1`. A
run with either set says `SKIPPED` at that gate and ends `ci: ok (SKIPPED: ...)` with exit
78, which is not a release pass. Only exit 0 is a pass; a missing tool is exit 70.
