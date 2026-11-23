# goverify run record

## Passing run (current)

- Run started:  Mon Nov 23 02:26:10 UTC 2026
- Run ended:    Mon Nov 23 02:26:10 UTC 2026
- go version go1.25.9 linux/amd64, offline: `GOPROXY=off GOFLAGS=-mod=readonly`, `-tags purego`
- Checked at: RC line R1 99b33bc7 plus the goverify fixes for F-215 (bootstrap/recovered), Q2-15
  (revoked kid judged at now) and sealed body_mismatch (5.2); the review branch,
  this file committed on top
- Command: `go run -tags purego . ../../spec/vectors` in `conformance/goverify`; exit 0
- SKIP row: the call/ and space/ files listed in `deferred` (main.go) have no checker yet. Their
  checkers are the next batch (Q2-14, lead order 1b5d9f3e7a20) and do not gate the RC. A deferred
  entry whose file is gone fails the run, and so does one that also has a checker.

```
canary/basic.json                6/6   passed  fail=0 unchecked=0 disagree=0  ok
chain/basic.json                26/26  passed  fail=0 unchecked=0 disagree=0  ok
envelope/basic.json             51/51  passed  fail=0 unchecked=0 disagree=0  ok
envelope/cose.json              16/16  passed  fail=0 unchecked=0 disagree=0  ok
envelope/noncanonical.json      12/12  passed  fail=0 unchecked=0 disagree=0  ok
hpke/generated.json              6/6   passed  fail=0 unchecked=0 disagree=0  ok
hpke/suite-1.json                1/1   passed  fail=0 unchecked=0 disagree=0  ok
kem/ml-kem-768.json             80/80  passed  fail=0 unchecked=0 disagree=0  ok
kem/xwing.json                   3/3   passed  fail=0 unchecked=0 disagree=0  ok
ledger/checkpoint.json           3/3   passed  fail=0 unchecked=0 disagree=0  cross-checks 1/1  ok
ledger/entries.json             13/13  passed  fail=0 unchecked=0 disagree=0  ok
ledger/merkle.json              81/81  passed  fail=0 unchecked=0 disagree=0  ok
primitives/ed25519-edge.json    12/12  passed  fail=0 unchecked=0 disagree=0  ok
primitives/rfc.json              4/4   passed  fail=0 unchecked=0 disagree=0  ok
registry/basic.json             16/16  passed  fail=0 unchecked=0 disagree=0  ok
request/basic.json              40/40  passed  fail=0 unchecked=0 disagree=0  cross-checks 1/1  ok
request/bus.json                20/20  passed  fail=0 unchecked=0 disagree=0  ok
topics/sealed.json              29/29  passed  fail=0 unchecked=0 disagree=0  ok
    note: no vectors array; checked as parts. Absent cases: unknown_rkid, audit_wrap_invalid, not_member, topic_reserved, topic_taken; the unaudited-topic deployment akid (§6.4) is not in the file, so its rkid set is the members alone
TOTAL 419/419 vectors passed
SKIP 16 files, not checked, next batch: call/forward.json (Q2-14), call/gen_path.py (Q2-14), call/ledger.json (Q2-14), call/path.json (Q2-14), call/registry.json (Q2-14), call/request.json (Q2-14), call/revoked.json (Q2-14), space/cases.json (Q2-14), space/decision.json (Q2-14), space/gen_cases.py (Q2-14), space/gen_decision.py (Q2-14), space/gen_matrix.py (Q2-14), space/header.json (Q2-14), space/ledger.json (Q2-14), space/matrix.json (Q2-14), space/versions.json (Q2-14)
RESULT: PASS
```

## Earlier run (superseded, ac3c85ac, 409/409 on an earlier review branch)

- Run started:  Sun Nov 22 07:52:26 UTC 2026
- Run ended:    Sun Nov 22 07:52:26 UTC 2026
- go version go1.25.9 linux/amd64, offline: `GOPROXY=off GOFLAGS=-mod=readonly` (go.sum is
  authoritative; nothing is rewritten), `-tags purego`, stdlib + golang.org/x/crypto v0.50.0
  from the module cache
- Checked at: ac3c85ac1112f389d6875fb08a64c3b6639a075f (the earlier review branch; this file is committed on top of it)
- Command: `go run -tags purego . ../../spec/vectors` in `conformance/goverify`; exit 0
- Counts: 409 vectors on disk; the 2 cross-checks (companion note, req-send args) are reported
  per file and are not in the total. Every known file must be present, and every vectors-array
  entry must be a named object that a checker ran.

```
canary/basic.json                6/6   passed  fail=0 unchecked=0 disagree=0  ok
chain/basic.json                25/25  passed  fail=0 unchecked=0 disagree=0  ok
envelope/basic.json             50/50  passed  fail=0 unchecked=0 disagree=0  ok
envelope/cose.json              16/16  passed  fail=0 unchecked=0 disagree=0  ok
envelope/noncanonical.json      12/12  passed  fail=0 unchecked=0 disagree=0  ok
hpke/generated.json              6/6   passed  fail=0 unchecked=0 disagree=0  ok
hpke/suite-1.json                1/1   passed  fail=0 unchecked=0 disagree=0  ok
kem/ml-kem-768.json             80/80  passed  fail=0 unchecked=0 disagree=0  ok
kem/xwing.json                   3/3   passed  fail=0 unchecked=0 disagree=0  ok
ledger/checkpoint.json           3/3   passed  fail=0 unchecked=0 disagree=0  cross-checks 1/1  ok
ledger/entries.json              7/7   passed  fail=0 unchecked=0 disagree=0  ok
ledger/merkle.json              81/81  passed  fail=0 unchecked=0 disagree=0  ok
primitives/ed25519-edge.json    12/12  passed  fail=0 unchecked=0 disagree=0  ok
primitives/rfc.json              4/4   passed  fail=0 unchecked=0 disagree=0  ok
registry/basic.json             16/16  passed  fail=0 unchecked=0 disagree=0  ok
request/basic.json              39/39  passed  fail=0 unchecked=0 disagree=0  cross-checks 1/1  ok
request/bus.json                19/19  passed  fail=0 unchecked=0 disagree=0  ok
topics/sealed.json              29/29  passed  fail=0 unchecked=0 disagree=0  ok
    note: no vectors array; checked as parts. Absent cases: unknown_rkid, audit_wrap_invalid, not_member, topic_reserved, topic_taken; the unaudited-topic deployment akid (§6.4) is not in the file, so its rkid set is the members alone
TOTAL 409/409 vectors passed
RESULT: PASS
```

## Earlier run (superseded, 232a416, counted the 2 cross-checks as vectors: 411)

- Run started:  Sun Nov 22 07:09:56 UTC 2026
- Run ended:    Sun Nov 22 07:09:57 UTC 2026
- go version go1.25.9 linux/amd64, offline: `GOPROXY=off GOFLAGS=-mod=mod GONOSUMDB=*`, `-tags purego`,
  stdlib + golang.org/x/crypto v0.50.0 from the module cache
- Checked at: 232a416501179dc2f3cbb5b70d399950fb3a7559 (the earlier review branch)
- Command: `go run -tags purego . ../../spec/vectors` in `conformance/goverify`; exit 0

```
canary/basic.json                6/6   passed  fail=0 unchecked=0 disagree=0  ok
chain/basic.json                25/25  passed  fail=0 unchecked=0 disagree=0  ok
envelope/basic.json             50/50  passed  fail=0 unchecked=0 disagree=0  ok
envelope/cose.json              16/16  passed  fail=0 unchecked=0 disagree=0  ok
envelope/noncanonical.json      12/12  passed  fail=0 unchecked=0 disagree=0  ok
hpke/generated.json              6/6   passed  fail=0 unchecked=0 disagree=0  ok
hpke/suite-1.json                1/1   passed  fail=0 unchecked=0 disagree=0  ok
kem/ml-kem-768.json             80/80  passed  fail=0 unchecked=0 disagree=0  ok
kem/xwing.json                   3/3   passed  fail=0 unchecked=0 disagree=0  ok
ledger/checkpoint.json           4/4   passed  fail=0 unchecked=0 disagree=0  ok
ledger/entries.json              7/7   passed  fail=0 unchecked=0 disagree=0  ok
ledger/merkle.json              81/81  passed  fail=0 unchecked=0 disagree=0  ok
primitives/ed25519-edge.json    12/12  passed  fail=0 unchecked=0 disagree=0  ok
primitives/rfc.json              4/4   passed  fail=0 unchecked=0 disagree=0  ok
registry/basic.json             16/16  passed  fail=0 unchecked=0 disagree=0  ok
request/basic.json              40/40  passed  fail=0 unchecked=0 disagree=0  ok
request/bus.json                19/19  passed  fail=0 unchecked=0 disagree=0  ok
topics/sealed.json              29/29  passed  fail=0 unchecked=0 disagree=0  ok
    note: no vectors array; checked as parts. Absent cases: unknown_rkid, audit_wrap_invalid, not_member, topic_reserved, topic_taken; the unaudited-topic deployment akid (§6.4) is not in the file, so its rkid set is the members alone
TOTAL 411/411 vectors passed
RESULT: PASS
```

Not in the tree, so not checked: `primitives/{x25519,ed25519,hkdf,chacha20poly1305,sha3}.json`
(one RFC case each for the first four is in `primitives/rfc.json`; SHA3 has a FIPS 202
known answer only), `topics/match.json`, `topics/acl.json`, `audit/inbox.json`, `negative/`.

## First run (superseded)

At e3df73b, 07:05:56Z: 408/411, exit 1, the three disagreements now under "Resolved" in
`DISAGREEMENTS.md`; nothing failed and nothing was left unchecked.
