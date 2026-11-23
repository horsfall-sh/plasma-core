# A-119 contract: service calls through the bus

**Status: v1, FROZEN 2026-11-13.** It folds the review's sign-off conditions M1 to M7
and the review comments on draft 1 (section 13
lists each decision). It changes only by a new version, announced to the owners of every part,
with the test owner's sign-off. Sections 2 to 9 move into `spec/protocol.md` when the
`call` op merges; this file keeps the reasons.

Words used as in `spec/protocol.md`: MUST, identity, registry, ledger, request, kid. Section
numbers with a paragraph sign (§) point there.

## 0. What this fixes, and what it does not

A service (memory first, council second) is reached through the bus by a **signed request**.
The bus proves who called, decides whether they may, calls the service's adaptor, and writes
what happened to the ledger. The service records the verified caller, never a claimed one.

Not fixed by this contract, and stated so nobody assumes otherwise:

- The service becomes as available as the bus.
- A compromised bus can still read every body it relays.
- A valid signature proves who sent a write, not that the content is true.
- `destroy` on memory is a tombstone, not an erasure. The class names the effect on
  the service's view, not on its disk.
- The bus gives no signal about whether a **scope** exists. Only the service knows, and what a
  refused caller learns from a `svc_refused` body is the service's duty to bound.

Nothing here changes the live memory or council services. The shadow instance proves the path.

## 1. The parts and who owns each

| part | owner | this contract fixes |
|---|---|---|
| caller's sidecar relay | relay | the request it signs (section 3), the answer it gets (section 7) |
| bus: `call` and `options` ops, the chain | bus | sections 2 to 9 |
| adaptor, one per service | service | the HTTP request it receives and the answer it gives (section 5) |
| service (memory) | service | the headers it may trust (section 5.2), its duties (section 5.4) |
| identities, squires, attestation | identity | the `id-` and `sq-` labels (section 8.1), argument 5 (section 3) |
| console | console | the ledger entry (section 8), `options` (section 9) |
| tests | tests | the vectors (section 11) and the MUSTs |
| shadow environment, egress | deployment | section 10 limits that are deployment settings, section 12 |

## 2. Paths

### 2.1 Grammar

```
path    = "/s/svc/" service "/" scope "/" tool
service = segment      ; the service's registered name
scope   = segment      ; the service's own partition (memory: homelab, council, ...)
tool    = segment      ; the tool name, exactly as the tool table lists it
segment = [a-z0-9] [a-z0-9_-]{0,31}
```

- A path has **exactly five segments**: `s`, `svc`, service, scope, tool.
- At most 128 bytes. ASCII only.
- `/s/` is the subject root. `svc` is the only branch this contract defines. Topics and inboxes
  keep their own names (§12.1) and are not paths yet.

### 2.2 Canonical form: validate, never repair

There is exactly one spelling of a path. The bus **MUST refuse** (`bad_path`, status 400)
anything else. It never lower-cases, trims, decodes or collapses.

So none of these is ever accepted: upper case, a trailing slash, an empty segment, `.` or `..`,
a dot inside a segment, a percent escape, a query, a fragment, a semicolon parameter, a
backslash, white space, a control byte, or any non-ASCII byte.

**Why refuse instead of normalise:** two spellings that normalise to one path are two chances
for the bus and the adaptor to disagree. With one spelling, the string the caller signed is the
string the rule matched, the string in the ledger and the string the adaptor receives.

**The path is checked as bytes (K1).** The request is decoded by the strict CBOR
decoder first. A path that is not a text string, or a text string whose bytes are not valid
UTF-8, is `bad_cbor`, never `bad_path`. After the signature check nothing decodes, lower-cases
or rewrites the path: the bytes that were signed are the bytes the grammar is run on.

The path is validated **once**, in the bus, before the permission stage. Every later stage and
the adaptor use that same string. The adaptor MUST run the same check, and on failure it MUST
answer 400 with code `bad_path` and call nothing (M7; defence in depth, it is twelve lines).

### 2.3 Patterns (used only in rules and in `options`)

```
pattern = "/s" 1*4( "/" ( segment / "*" ) ) [ "/**" ]     ; and see the two rules below
```

- `*` matches exactly one segment. It is a whole segment, never part of one.
- `**` matches **one or more** remaining segments. It is allowed only as the last segment.
- A pattern without `**` has exactly five segments. A pattern with `**` has two to five.
- `/s/**` is the widest pattern. `/**` is not a pattern.
- This grammar is **not** the topic grammar (`.` separators, `*` and `#`, §12.1). Paths are new
  work, not a reuse of topic matching. Unifying them is a later decision.

### 2.4 Scope and tool come from the path only

The bus never reads the body. The adaptor MUST build the service call from the path.

- The tool table names, per tool, the body member that holds the scope: `scope_arg` (section
  4). For memory it is `scope`.
- **Where `scope_mismatch` is checked (M7).** Two places, each for what it can see:
  1. **The bus**: a tool whose `scope_arg` is null takes no scope, and MUST be called with the
     reserved scope segment `noscope`. A tool with a `scope_arg` MUST NOT be called with
     `noscope`. Either fault is `scope_mismatch`, status 400, and the adaptor is not called.
  2. **The adaptor**: if the body has the `scope_arg` member and it differs from the path's
     scope, it answers 400 with code `scope_mismatch`. If the member is absent the adaptor fills
     it from the path. It MUST NOT prefer either one silently.
- `noscope` is reserved in every service: no service partition may be named `noscope`.
- The tool is the path's last segment. The body never names a tool (section 5.1).

## 3. The signed request

A call is an ordinary request (§7): COSE_Sign1, purpose `req`, signed by the caller's bus
signing key. The same `snd`, `nonce`, `ts` and `att` rules apply, with the same validation
order (§7.4 steps 1 to 5).

| op | args | response |
|---|---|---|
| `call` | `{1: path tstr, 2: body bstr, 3: bct tstr, 4: async bool?, 5: squire tstr?}` | `{1: status uint, 2: body bstr, 3: bct tstr, 4: index uint / null, 5: rule tstr / null, 6: code tstr}` |
| `options` | `{1: path tstr, 2: identity tstr?}` (a path or a pattern) | section 9 |

- `body` is opaque to the bus: 0 to 65 536 bytes.
- `bct` is its content type. In v1 it MUST be exactly `application/json`; anything else is
  `bad_header` with the field named (C8). The list grows by a new version.
- `async`: in v1 it MUST be absent or false. True is `bad_header` (section 7.3).
- `squire`: optional, `[a-z0-9][a-z0-9-]{0,23}`, else `bad_header`. It names the
  helper process that made the call on the identity's behalf. It is **information only**: it is
  signed by the identity's key like every argument, it reaches the ledger as `sq-<name>` and the
  adaptor as `X-Caller-Squire`, and **no rule ever sees it**. Jobs and machines are not squires:
  they have identities of their own.
- An unknown argument key is `bad_header`.
- **A call takes no sequence number, no transaction and no step.** It cannot wedge a
  transaction and a transaction cannot wedge it.
- The request's SHA-256 over the signed bytes is the **request hash**. It names the call
  everywhere: ledger `ref`, the adaptor header, the service's record.
- The bus keeps the signed request in the request store (§10.1, "requests are evidence") for
  every call that writes a ledger entry of its own, so an auditor can check the caller's
  signature without trusting the bus.
- Route: `POST /v1/call` and `POST /v1/options`, CBOR, as §13.
- **`call` goes through the same admission as every op**: the key, the identity's
  status and the timestamp are judged against the registry row read for this request. There is
  no cached view of who is allowed in.
- **The switch (M6).** A bus serves `call` and `options` only while its registry holds the
  admin-signed record `svc-switch` (section 4) with `on = true`. Without it both ops are
  answered exactly as an unknown op is, and nothing is written. The live bus has no such record
  until the gate passes.

## 4. The tool table

A service's tools and their classes are a **signed registry record**. A tool the table does not
name is refused.

- Registry op `svc`, subject `svc:<service>`, signed by the admin threshold (as `acl`, §9.5).
- Body:

```
{ 1: owner tstr,                  ; the adaptor's enrolled identity
  2: tools { tstr: [class tstr, scope_arg tstr / null] },
  3: timeout_ms uint,             ; 100 to 30000
  4: max_answer uint,             ; bytes, at most 262144
  5: audit_tool tstr / null }     ; section 5.4 duty 4; MUST be set if any tool is not `read`
```

- `class` is one of `read`, `write`, `destroy`, `admin`. **A tool is classed by its worst
  effect** (T1): a tool that can write under any argument is `write`.
- `scope_arg` is the body member holding the scope, 1 to 32 bytes of `[a-z0-9_]`, or null for a
  tool that takes none (section 2.4).
- At most 64 tools. Tool names follow `segment`. `service` is at most 20 bytes here, so the
  subject fits a ledger label whole.
- `audit_tool`, when set, MUST name a tool of class `read` in the same table.
- **The registry refuses at write time** (M4): an unknown class, a tool name or `scope_arg`
  outside its grammar, limits out of range, an `owner` that is not an enrolled identity, an
  `audit_tool` that breaks the rule above. A bad table never becomes the table.
- **The reserved tool `mcp-tools`** (C1): class `read`, `scope_arg` null, so its
  path is `/s/svc/<service>/noscope/mcp-tools`. It answers the service's tool descriptions. It
  is listed in the table like any tool. The relay MUST drop any described tool the signed table
  does not list: the description is for people, the table is the authority.
- The newest entry in the subject's chain is the table. An entry with an empty `tools` map
  switches the service off.
- **Shown as HTTP methods** for people and for `options`: `read` = GET, `write` = POST,
  `destroy` = DELETE. `admin` has no method alias and is shown as `admin`. Rules name classes,
  not methods.
- The adaptor's address is **deployment configuration** (a bus variable per service, plus the
  outbound allow-list), never a registry field. A registry write must not be able to point the
  bus at a new host.
- **The switch record** (M6): registry op `svc`, subject `svc-switch`, body `{1: on bool}`,
  admin threshold. `svc-switch` is not `svc:<service>`, so no service name can collide with it.

**T1, decided:** in v1 the admins sign the table that the service owner proposes in review. The
review of a table change MUST list the rules that newly reach each added tool. If owner-signed
updates come in v1.1, an owner alone may never lower a tool's class and never add a tool.

**The v1 table for `svc:memory`**: `timeout_ms` 30000, `max_answer` 262144,
`scope_arg` is `scope` unless noted, `audit_tool` `memory_by_ledger`.

| class | tools |
|---|---|
| read | `memory_recall`, `memory_session_brief`, `memory_stats`, `memory_episodes_since`, `memory_nn`, `memory_candidates`, `memory_by_ledger`, `artifact_search`, `mcp-tools` (no scope) |
| write | `memory_remember`, `memory_ingest_episode`, `memory_distill_candidate`, `memory_resolve_candidate`, `artifact_index_put`, `knowledge_route`, `context_pack` |
| destroy | `memory_delete` |
| admin | `memory_promote`, `memory_rollback_promotion` |

Nineteen tools: 9 read, 7 write, 1 destroy, 2 admin (v1 clarification, T1 ruling: the four
tools first listed as later are in the first table; `knowledge_route` and `context_pack` are
class write because each one writes on the server). The signed table record is the authority,
not this list: a reader or a test takes the tools and their count from the record. The service
owner confirms each tool's `scope_arg` when proposing the record; a tool with no scope member goes
in with null and is called under `noscope`.

## 5. The adaptor

### 5.1 What the bus sends

```
POST <service address>/s/svc/<service>/<scope>/<tool>
Content-Type: application/json
X-Verified-Identity: <caller id>
X-Ledger-Entry: <bus id>/<index>/<request hash>
X-Call-Class: read | write | destroy | admin
X-Caller-Squire: <squire>     (only when the call named one)
X-Bus-Time: <unix seconds>
X-Bus-Signature: <key id>.<signature>

<body, byte for byte as signed>
```

- The header names are generic on purpose: the service's public repository never names the bus.
- **The body is the tool's JSON arguments object and nothing else** (C2): no JSON-RPC
  envelope, no tool name. A body that is not a JSON object is refused by the adaptor with 400.
- `X-Ledger-Entry` grammar (H1): `<bus id>` is in the id charset (§1); `<index>` is a decimal
  with no leading zero, or `-`; `<request hash>` is 64 lower-case hex digits. Three parts,
  two slashes, nothing else.

### 5.2 The headers the service may trust, and why it can

| header | value | the service uses it for |
|---|---|---|
| `X-Verified-Identity` | the identity whose key signed the request, checked against the registry at call time | `written_by`, `updated_by`, `deleted_by` |
| `X-Ledger-Entry` | `<bus id>/<index>/<request hash>`: the ledger entry written **before** this request was sent (section 8.2) | `ledger_id` and the request hash |
| `X-Caller-Squire` | the squire name the identity signed | a note beside `written_by`; never a decision |

**The bus signs what it forwards (M1; C1).** The network policy is not
the only thing between a forged header and the service.

```
signed text = "fwd-v1" LF <bus id> LF <path> LF <hex SHA-256 of the body> LF <identity> LF
              <X-Ledger-Entry value> LF <class> LF <squire, or "-"> LF <X-Bus-Time value>
X-Bus-Signature = <key id> "." base64url-nopad( Ed25519( forward key, signed text ) )
```

- The **forward key** is an Ed25519 key of the bus, used for nothing else. It MUST NOT be the
  ledger key. `key id` is the first 16 hex digits of the SHA-256 of its public key.
- The adaptor holds the bus's forward public key and bus id as **pinned configuration**. It
  MUST refuse, with 401 and code `bad_forward`, a request that has no signature, a signature
  that does not verify over the request it actually received, a bus id that is not the pinned
  one, or an `X-Bus-Time` more than 120 s from its own clock.
- The adaptor then calls the service with **its own credential**, which is distinct from the
  legacy bearer token. The service honours the `X-` headers **only** on a request carrying the
  adaptor's credential.
- A request carrying the legacy bearer has every `X-` header **ignored**, and what it writes is
  marked `unverified`. So during the parallel run the old door keeps working and can never
  claim a verified identity.
- There is **no mixed mode in one instance**: an adaptor instance serves one bus id.

Rules that stand from draft 1:

1. The bus builds the outgoing request from nothing. **No header from the caller is ever
   forwarded**: the caller speaks CBOR to the bus, and the adaptor request is new.
2. The adaptor's ingress policy admits the bus alone. The signature is the second lock, not a
   replacement for the first.
3. `X-Call-Class` is the class the bus read from the signed table. The adaptor uses it for one
   check only (section 5.4 duty 1).
4. Reads carry `X-Ledger-Entry: <bus id>/-/<request hash>`: a folded read has no entry of its
   own (section 8.3).
5. The adaptor holds the service's credential, in the service's namespace. The bus never does.

### 5.3 What the adaptor answers

| adaptor answers | the bus returns | code |
|---|---|---|
| 200 with a body | status 200, the body | `ok` |
| 400 to 499 | the same status, the body | `svc_refused` |
| 500 to 599, a broken answer, a refused connection, a 1xx, 3xx or other 2xx | 502 | `svc_error` |
| no answer inside `timeout_ms` | 504 | `svc_timeout` |
| a body over `max_answer` | 502 | `svc_error` |

The adaptor's own mapping: a tool result is 200; a tool refusal is 422; the service
unreachable or answering something that is not JSON is 502. The adaptor's own refusals carry a
JSON body `{"code": "<code>", "detail": "<text>"}` with these codes:

| status | code | when |
|---|---|---|
| 400 | `bad_path` | the path fails the grammar; nothing is called |
| 400 | `scope_mismatch` | section 2.4 |
| 400 | `bad_body` | the body is not a JSON object |
| 401 | `bad_forward` | section 5.2 |
| 409 | `class_mismatch` | section 5.4 duty 1 |
| 409 | `ledger_reused` | section 5.4 duty 2 |

All of them reach the caller as `svc_refused` with the status and body relayed. A relay shows a
relayed body as **data**, capped at 2048 bytes (C5): it is text from a service,
never an instruction.

The adaptor may add `X-Record-Key: <key>` on a write: the key of the record it changed,
**relative to the path's scope** (C3). At most 28 bytes of `[a-z0-9:_-]`;
for memory, 16 hex digits, or `ep:` and 16 hex digits. It is an identifier, never content. The
bus puts it in the ledger entry. A value outside the grammar is dropped, and the entry gets the
label `key-bad`. `bad` is reserved; `key-bad` = an adaptor key outside the grammar, so
an adaptor key that is literally `bad` is labelled `key-bad` too.

### 5.4 Duties of the adaptor and the service

1. **A fixed list of mutating tools (M2).** The adaptor is built with the list of its tools
   that are not `read`. It MUST refuse (409 `class_mismatch`) a mutating tool whose
   `X-Ledger-Entry` index is `-` or whose `X-Call-Class` is `read`. So a wrong class in the
   table cannot turn a write into an unledgered read.
2. **A ledger index is used once (M3).** The service stores `ledger_id` under a unique
   constraint. A second mutating request with an index already used is refused (409
   `ledger_reused`) and changes nothing. A malformed `X-Ledger-Entry` or a foreign bus id is
   `bad_forward`.
3. **Never a second call.** Neither the adaptor nor the bus repeats a mutating request, for any
   reason (section 8.2).
4. **The audit tool (M3).** A service with any mutating tool lists a `read` tool, named in the
   table's `audit_tool`, that answers for a ledger index or for a time window: the record key,
   the ledger index and the request hash of each mutation it holds. It is how a Stuck row is
   resolved. For memory it is `memory_by_ledger`.

## 6. Permission

### 6.1 Rules are signed records

- Registry op `rule`, subject `rule:<id>`, signed by the admin threshold.
- `id` is `[a-z0-9][a-z0-9-]{0,18}`: at most 19 bytes, so `rule:<id>` fits a registry subject
  label whole and `rule-<id>` is never cut.
- Body:

```
{ 1: effect tstr,        ; "allow" | "deny"
  2: who [tstr],         ; 1 to 16 of: an identity id, "group:<name>", "*"
  3: path tstr,          ; a pattern (section 2.3)
  4: classes [tstr] }    ; 1 to 4 of read, write, destroy, admin
```

- The newest entry in a subject's chain is the rule. An entry with `classes = []` retires it
  (the one case where the list may be empty).
- At most 256 live rules.
- Every rule change is a registry entry, so it is signed, chained and in the ledger already.
- **The registry refuses at write time** (M4), so a bad rule never becomes a rule:
  - an unknown effect or class, a repeated class, a pattern outside the grammar, a `who` entry
    outside its grammar;
  - a `group:<name>` no live `group` record defines;
  - an **allow** with `*` in `who` for any class but `read`;
  - an **allow** whose pattern does not start with the literal `/s/svc/<service>/`, `service`
    being a segment and not a wildcard. So no allow spans services. A deny may be as wide as
    `/s/**`.
- A `group` record (§9.5) that a live rule names cannot be retired: the registry refuses the
  write until the rule is retired or changed.
- **Groups** are the existing registry `group` records (§9.5). Membership is read **at call
  time** from the registry state, in the same read as the caller's key. There is no second
  list and no cache.
- **A rule names identities, never keys and never squires.** So a deny follows every key the
  identity has or will have, and every squire it runs. A squire cannot be allowed or denied on
  its own; if one must be, it gets an identity.
- **Fail closed (M4).** If the rules, the groups or the tool table cannot be read, or an entry
  among them fails verification, the bus answers 503 `store_unavailable`. It never decides on a
  partial set.

### 6.2 The decision

For caller `c`, canonical path `p` and the tool's class `k`:

1. A rule **applies** when `who` names `c` (by id, by a group `c` is in, or `*`), its pattern
   matches `p`, and `classes` holds `k`.
2. If any applying rule is `deny`: **refuse**, `policy_denied`, status 403.
3. Else if any applying rule is `allow`: **allow**.
4. Else: **refuse**, `acl_denied`, status 403. Default deny.

- Allows add up. An explicit deny beats any allow. **Not** most-specific-wins: this differs
  from the topic ACL (§9.5) on purpose, because "which rule is most specific" is the question
  people get wrong.
- **The rule id reported** is the applying deny with the lowest id in byte order, else the
  applying allow with the lowest id. A default refusal reports no rule.
- `policy_denied` **always** carries the rule id, in the answer and as the `rule-<id>` label.
  `acl_denied`, `tool_not_listed`, `unknown_service` and `scope_mismatch` never carry one.
- The decision is a pure function of (rules, groups, caller, path, class). It is tested as one
  (`spec/vectors/call/path.json`).

### 6.3 Order of checks, and what a refused caller learns

After §7.4 steps 1 to 5 (the caller is authenticated):

1. Argument shape: `bad_header` (400); then the path: `bad_path` (400).
2. `rate_limited` (429) for the caller's per-identity limit. **Refusals count against it**
   (M5), so a caller cannot probe for free.
3. Service known: no `svc:<service>` table, or its table lists no tools (the service is
   switched off by its own record, section 4): `unknown_service` (404). This is not the bus
   switch: with `svc-switch` absent or off (section 3, M6), `call` and `options` are answered
   before any of these steps exactly as an unknown op is, `bad_header` (400, detail
   `bad_header: op`), and nothing is written (v1 clarification; no code change).
4. Tool listed in the table: if not, `tool_not_listed` (403). Its class is now known. Then the
   `noscope` rule of section 2.4: `scope_mismatch` (400).
5. The decision of section 6.2.
6. `body_too_large` (413), then the in-flight limit: `rate_limited` (429).

**P1, decided: honest codes.** Steps 3 and 4 tell any enrolled identity which services and
tools exist. The fleet is small and co-operating, and honest errors save hours. The bus says
nothing about scopes (section 0).

## 7. Answers and status codes

### 7.1 The transport is unchanged

§13 stands: HTTP 200 for any well-formed request, with `{1: ok, 2: result | error}`.

- **`ok = true`: the service was reached and answered.** The result is the response map of
  section 3: `status` is the service's (200, or 400 to 499), `code` is `ok` or `svc_refused`,
  `body` is the service's body.
- **`ok = false`: the bus refused, or the service failed** (`svc_error`, `svc_timeout`). The
  error is the §13 error map with three keys added for `call` (C4):
  `{1: code, 2: detail, 3: retry_after?, 4: status uint, 5: index uint / null, 6: rule tstr / null}`.
- So a caller always has `status`, `index` and `rule`, whichever way it went. A relay MUST treat
  every status of 400 or more as a failure, including `ok = true` with `svc_refused`.
- `index` is the entry that records this call: the done entry of a write, the refusal's own
  entry, or null for a folded read and for a refusal folded under M5.

The **status** is the number in the table; it is what the ledger records and what the relay
shows.

### 7.2 The table

| status | codes | meaning |
|---|---|---|
| 200 | `ok` | the service answered |
| 400 | `bad_cbor`, `bad_header`, `bad_path`, `scope_mismatch` | the request is malformed |
| 401 | `unknown_kid`, `bad_signature`, `forged_sender`, `key_retired`, `key_revoked`, `identity_suspended`, `identity_frozen`, `identity_revoked`, `stale_ts`, `nonce_reused`, `att_missing`, `att_invalid`, `att_unbound` | **no proven identity** |
| 403 | `acl_denied`, `policy_denied`, `tool_not_listed` | proven identity, **not allowed** |
| 404 | `unknown_service` | no such service |
| 413 | `body_too_large` | section 10 |
| 429 | `rate_limited` | section 10; `retry_after` set |
| 4xx | `svc_refused` | the service refused; its status and body are relayed |
| 502 | `svc_error` | the adaptor failed or answered badly |
| 503 | `store_unavailable`, `store_warming` | retry; also "the rules could not be read" (6.1) and "the intent could not be written" (8.2) |
| 504 | `svc_timeout` | no answer in time; **the effect is unknown** (8.2) |

- Revocation is checked **at call time**, on every call, against the same registry row that
  sending uses. A suspended or revoked identity gets 401 on its next call. There is no cache.
- **A revoked key is refused whatever timestamp the request carries** (F1). A key with `revoked_at` set is `key_revoked` for every op, even when the
  request's `ts` is earlier than the revocation. For `call`, `key_retired` is also judged
  against the bus's clock at handling time, not against the request's `ts`.
- New bus codes: `bad_path`, `unknown_service`, `tool_not_listed`, `scope_mismatch`,
  `svc_refused`, `svc_error`, `svc_timeout`. Each is also a counter (§15). The adaptor codes of
  section 5.3 (`class_mismatch`, `ledger_reused`, `bad_forward`, `bad_body`) travel inside a
  `svc_refused` body and are not bus codes.

### 7.3 Async: reserved, not in v1

v1 is synchronous (C7; memory needs nothing else). `async = true` is refused
with `bad_header`. The design is kept for the council service and comes by a new version: the
adaptor answers 202, and the result arrives later as an ordinary signed message from the
table's `owner` to the caller's inbox with `ref = { call: <request hash> }`. When it comes, a
done entry with `st-202` will mean **accepted, not done** (M3).

## 8. The ledger entry, kind `call`

### 8.1 Fields

Kind `call` is the 14th event kind. It uses the existing eighteen keys (§10.1); no key is added.

| key | value for `call` |
|---|---|
| `actor` | the authenticated caller |
| `peer` | the canonical path. For kind `call` only, `peer` is a path and not an identity: the entry check allows a path here and refuses one in every other kind (engineer 3). The one exception is a refused `options` (8.3), whose `peer` may be a pattern and which carries `op-options` |
| `ref` | the request hash; null on a folded entry (8.3), and only there |
| `outcome` | `pending`, `ok`, or a code from 7.2 |
| `bh`, `blen` | SHA-256 and length of the service's answer body, set exactly when that body reached the caller: an unfolded entry with `ok` or `svc_refused`. Null on `pending`, on every bus refusal, on `svc_error` and `svc_timeout`, and on a folded entry. Both or neither (erratum F-237) |
| `count` | null, or on a folded entry the number of calls folded, at least 1 (8.3). `ref` null, label `fold-60` and a `count` are one condition: each holds exactly when the other two do (erratum F-237) |
| `ts` | the bus's time; on a folded entry, the **last second of the minute it covers** |
| `txn`, `step`, `seq`, `msg`, `claimed` | null |
| `labels` | below |

Labels (each at most 32 bytes, at most 8):

| label | when |
|---|---|
| `class-read` / `-write` / `-destroy` / `-admin` | once the class is known |
| `st-<status>` | always, except on `pending` |
| `rule-<id>` | the rule that decided, when one did |
| `id-sig`, `id-sig-att` or `id-sig-static` | how the key that signed is held, **read from the registry at call time**, never claimed by the caller: an agent key; a key enrolled with an attestation; a static key of a job or a machine |
| `sq-<name>` | the squire the call named |
| `op-options` | a refused `options` (8.3) |
| `key-<record key>` | the adaptor's `X-Record-Key` on a write |
| `ph-intent` / `ph-done` | the two entries of a write (8.2) |
| `fold-60` | a folded entry (8.3) |
| `key-bad` | the adaptor's record key was outside its grammar |

- An entry carries **at most one** `class-` label. A `ph-intent` or `ph-done` entry carries
  **exactly one**, and it is `class-write`, `class-destroy` or `class-admin`. In this section
  "a write" means any of those three classes (8.2) (erratum F-237).
- No body, no argument and no plaintext ever appears in an entry. The path is metadata.
- The record key is relative to the path's scope: path and key together name the record.
- **Nothing but the `call` handler sets a label on a `call` entry.** No hook, policy or later
  stage adds one, so the console can trust the set above to be the whole set.

### 8.2 A write is two entries: intent, then done

For class `write`, `destroy` and `admin`:

1. After the permission and limit stages pass, the bus writes the **intent**: `outcome =
   pending`, `ph-intent`. If this write fails, the bus answers 503 and **does not call the
   service**.
2. The bus calls the adaptor, with the intent's index in `X-Ledger-Entry`.
3. The bus writes the **done** entry: the same `ref`, the real outcome, `ph-done`, the answer
   hash and the record key.

- The two entries are joined by `ref` (the request hash is unique: the nonce is single-use).
- So the service never holds a record whose `ledger_id` points at nothing, and the ledger never
  holds a completed write the service did not see.
- **An intent with no done entry** after 90 s (the largest `timeout_ms`, 30 s, plus 60 s; one
  number for every service) means the bus died between 2 and 3, or the done write
  failed. It is a **Stuck** row for the console and a patrol test. The effect is unknown until
  the service's audit tool (section 5.4) is asked for that ledger index.
- **If the service answered but the done entry could not be written (M3)**, the caller still
  gets the service's real status and body, with `index` null. The row stays Stuck. The bus does
  not call again and does not write a second intent.
- **`svc_timeout` on a write is the same case with a done entry**: the effect is unknown.
  Neither the bus nor the relay retries a write. The caller decides, and can look the record up
  by ledger id.

### 8.3 What is folded and what is not

- A successful `read` writes no entry of its own. The bus counts per **(caller, path, rule)**
  per minute and writes one `call` entry with `count`, `fold-60`, `class-read`, `st-200`,
  `rule-<id>`, `ref` null, `bh` and `blen` null (engineer 5).
- **Every refusal by an authenticated caller is recorded as kind `call`** (L1, engineer):
  `outcome` = the code, no intent, whatever the class. The first 10 refusals a minute with the
  same (caller, path, code, rule) are one entry each. Past 10 the rest of that minute are one
  folded entry with `count` and `fold-60` (M5). So a loop cannot fill the ledger, and ten
  honest mistakes are each still visible.
- A caller may hold at most **64 distinct fold keys a minute**. A call that would open a 65th is
  refused `rate_limited` (M5).
- A read that fails in the service (`svc_refused`, `svc_error`, `svc_timeout`) is its own entry.
- **A refused `options` is an entry**, like every authenticated refusal above (the L1 rule;
  erratum 2026-11-15): `outcome` = the code, one of exactly `bad_path`, `rate_limited`
  or `acl_denied`; `op-options`; folded as above. That includes `{2: identity}` from a caller
  that is not an auditor (M5): `acl_denied`. A **successful** `options` writes nothing. A store
  failure (`store_unavailable`) is a bus fault, not a refusal, and writes nothing, as for
  `call`.
- **When a fold is written.** The counters live in the bus's counter store and survive a
  restart. The entry is written by the first request of any kind that the bus handles after
  the minute ends, as `deny_summary` is. On a bus with no traffic at all the entry waits; its
  `ts` is still the minute's last second, so the ledger's order of `ts` may run behind its
  order of index by that wait, and a reader MUST NOT assume otherwise.
- Unauthenticated failures stay as today: counters and `deny_summary` (§10.1), with the claimed
  kid once that field lands. Nothing an unproven caller sends can write a `call` entry.

### 8.4 Old readers, and the rule for new ones

A reader built before kind `call` existed rejects the **whole entry** (the strict `ev` decode).
The same holds for the registry ops `svc` and `rule`. So:

1. **No `call` entry and no `svc` or `rule` record may reach a ledger until every reader of
   that ledger is rebuilt**: sidecars, the console, the checkers. The switch record (section 3)
   is what enforces it: a bus without the switch writes none of them, and the switch record is
   itself an `svc` record, so writing it is the deliberate last step.
2. **Every reader from this build on** treats an entry of a kind it does not know, or a
   registry op it does not know, as: verify the chain hash and the signature, count it, show it
   as `unknown`, and go on (M6). It MUST NOT stop, and MUST NOT skip the hash check. That makes
   the next new kind a non-event. A ledger kind counts as "not known" only when its name has
   the shape of a kind, `[a-z][a-z0-9_]{0,23}`; any other text in that field is a broken entry
   and is refused (v1 clarification; no vector changes).
   The kind-name check is shape only: an entry of an unknown kind is still the bus's
   statement, signed by the ledger key, and the shape check does not make its content
   trusted. So **a checkpoint may cover entries its signer could not read**: a
   checkpoint says "these entries, in this order, signed by the ledger key", never "the
   signer understood each of them". An auditor that needs an entry's meaning reads it with a
   build that knows its kind.
3. The shadow runs on a **second bus instance** with its own ledger (section 12), so none of
   this touches the bus the team talks on.
4. **Registry entry times.** An entry's `ts` picks the admin set it is judged by. The
   bus refuses, as `stale_ts` with nothing written: a `ts` more than 60 s ahead of its clock;
   an entry whose admin set at its `ts` is not the set in force now (a removed admin cannot
   back-date); and an admin change whose `ts` is not **strictly after** the newest `ts` in the
   registry, any subject (an admin change never re-judges an entry already written). Bounded
   grace, accepted: a removal written with a future `ts` (up to +60 s) leaves the removed
   admin able to co-sign until that `ts`. Residuals, accepted because a provisional entry is
   not trusted: provisional entries are unchecked until proven, and a client has no negative
   test for them (the bus refuses to write such a leaf).

## 9. `options`: effective permissions

`options {1: path}` with a full path answers:

```
{ 1: allow [tstr],     ; the classes this caller may use on this path
  2: methods [tstr],   ; the same as GET / POST / DELETE (admin has none)
  3: class tstr / null,; the tool's class, when the table lists it
  4: rules [rule] }    ; the rules that applied, denies first, then by id

rule = { 1: id tstr, 2: effect tstr, 3: pattern tstr, 4: classes [tstr], 5: via tstr }
```

`via` says how the rule named the caller: the identity's id, `group:<name>`, or `*`.

With a pattern in place of the path, it answers `{ 4: rules [rule], 5: more bool }`: every live
rule that names the caller and whose pattern can match a path the asked pattern matches, at
most 256. It does not expand rules into paths: the rules are the answer, and the
console draws them.

- A caller asks about **itself** only. An auditor identity may add `{2: identity}` to ask
  about another. The auditors are the bus's deployment setting `auditors`
  (`spec/protocol.md` §10.3: the same set that may call `ledger_get` and `checkpoint_put`;
  empty admits nobody). Anyone else doing so gets `acl_denied`, and that refusal is
  ledgered (8.3).
- A successful `options` is not ledgered; every refused one is (8.3). It is rate-limited as a
  read.
- `options` never calls the adaptor.

## 10. Limits

| limit | value | on breach |
|---|---|---|
| path | 128 bytes, 5 segments, 32 bytes each | `bad_path` |
| request body | 65 536 bytes | `body_too_large` |
| answer body | the table's `max_answer`, at most 262 144 | `svc_error` |
| service timeout | the table's `timeout_ms`, 100 to 30 000 | `svc_timeout` |
| tools per table | 64 | the registry write is refused |
| rule id | 19 bytes | the registry write is refused |
| live rules | 256 | the registry write is refused |
| squire | 24 bytes | `bad_header` |
| record key | 28 bytes | dropped, `key-bad` |
| distinct fold keys per caller | 64 a minute | `rate_limited` |
| identical refusals before folding | 10 a minute | folded (8.3) |
| forward signature age | 120 s | `bad_forward` (adaptor) |
| `who` entries per rule | 16 | the registry write is refused |
| calls per identity per service | deployment setting; shadow: 600 reads and 60 writes a minute. Refusals count as the class asked, or as reads when the class is not known | `rate_limited` |
| calls in flight per service | deployment setting; shadow: 8 | `rate_limited` |

## 11. Test vectors

`spec/vectors/call/path.json` (114 vectors) is normative. It is produced by an
independent Python reference, `spec/vectors/call/gen_path.py`; the bus's Rust matcher must
agree with every vector. It holds:

- 7 valid paths and 32 refused paths, each refused one naming its fault;
- 4 paths given as bytes: two that are not UTF-8 and MUST be `bad_cbor`, one `bad_path`, one
  valid (K1);
- 9 valid and 12 refused patterns;
- 16 pattern-against-path cases;
- 13 decisions over a set of 7 rules, with the reported rule id and code;
- 21 rules for the registry's write-time check (M4), each refused one naming its field.

A sample (the file has all of them):

| input | result |
|---|---|
| `/s/svc/memory/homelab/memory_recall` | valid |
| `/s/svc/memory/noscope/mcp-tools` | valid |
| `/s/svc/memory/homelab/x/` | `bad_path` (trailing slash) |
| `/s/svc/memory//x` | `bad_path` (empty segment) |
| `/s/svc/Memory/homelab/x` | `bad_path` (upper case) |
| `/s/svc/memory/homelab/..` | `bad_path` |
| `/s/svc/memory/homelab/%78` | `bad_path` (percent escape) |
| `/s/svc/memory/homelab/х` (Cyrillic) | `bad_path` |
| the bytes of a path ending in `ff` | `bad_cbor` |
| pattern `/s/svc/**/memory_recall` | `bad_pattern` (`**` not last) |
| pattern `/s/svc/memory/home*` | `bad_pattern` |
| `/s/svc/memory/**` against the first path | match |
| `/s/svc/memory/homelab/memory_reca` against it | no match (no prefix matching) |
| canary, any path, any class, with a deny on `/s/**` | refused, `policy_denied`, rule `canary-deny` |
| an agent writing to scope `council` with a deny there and an allow on `/s/svc/memory/**` | refused, `policy_denied`: deny beats allow |
| a caller no rule names | refused, `acl_denied`, no rule |
| allow, `who = *`, class `write` | the registry refuses the rule (`who`) |
| allow on `/s/svc/*/homelab/*` or `/s/**` | the registry refuses the rule (`path`) |

Added with the code that they test, each before its part merges, and each a gate item:

| file | holds | with |
|---|---|---|
| `call/request.json` | signed `call` and `options` requests, good and refused, with the squire argument | the `call` op |
| `call/registry.json` | `svc`, `svc-switch` and `rule` entries, good and refused | the registry ops |
| `call/ledger.json` | intent, done, folded read, refusal, folded refusal, refused `options` | the `call` op |
| `call/forward.json` | the signed text and `X-Bus-Signature` of section 5.2, good and forged | the `call` op; the adaptor MUST pass it |
| `call/revoked.json` | the F1 cases: a revoked key with an earlier `ts`, every op | the F1 fix |

## 12. Deployment notes that are part of the contract

1. **The shadow is a second bus instance (B1, decided).** It has its **own
   bus id and its own keys**: ledger key, forward key, admin set. The bus id is part of every
   signature's `external_aad` (§3.1), so nothing signed for one bus verifies on the other, and no
   request, entry or forwarded call can be replayed across them (M6). An agent key is enrolled
   on the shadow bus by that bus's own registry entries; enrolment on the live bus means
   nothing there.
2. The live bus has **no** switch record, no `svc` or `rule` record and an empty outbound
   allow-list until the gate passes.
3. The outbound allow-list of the shadow bus holds the adaptor addresses and nothing else.
4. The adaptor's ingress policy admits the bus only (the pattern the store already uses).
5. The adaptor is given the bus id and the forward public key as pinned configuration (5.2).
6. The shadow needs its own console proxy: the console reads one bus per address.
7. Nothing here changes the live memory or council services, their token, their network
   policies or their address.

## 13. Decisions on the open points of draft 1

| id | decision | status |
|---|---|---|
| K1 | Refuse, never normalise; the path is checked as bytes after the strict decode (2.2) | agreed |
| P1 | Honest codes; no scope signal from the bus (6.3) | agreed |
| T1 | Admin-signed table in v1; class by worst effect; an owner may never lower a class or add a tool alone (4) | agreed |
| H1 | Header names stand; the `X-Ledger-Entry` grammar is stated (5.1) | agreed |
| R1 | The relay never retries a write and shows `svc_timeout` as "effect unknown" (8.2) | agreed, built |
| L1 | Refusals are kind `call`, with labels; no new key (8.3) | agreed |
| A1 | Squire as argument 5, `sq-<name>`, `X-Caller-Squire`; `id-sig-static` added (3, 8.1) | agreed |
| B1 | A second bus instance (12.1) | ruled yes |
| S1 | One scope segment; `noscope` for a tool with none (2.4) | agreed |
| M1 | The bus signs what it forwards (5.2) | review condition |
| M2 | The adaptor's fixed mutating list, `class_mismatch` (5.4) | review condition |
| M3 | Single-use ledger index, no second call, the audit tool (5.4, 8.2) | review condition |
| M4 | Fail closed on unreadable rules; write-time refusals; no wide allow (6.1) | review condition |
| M5 | Refusals count, fold past 10, 64 fold keys, refused `options` ledgered (6.3, 8.3) | review condition |
| M6 | The admin-signed switch; unknown kinds tolerated by new readers; own bus id and keys (3, 8.4, 12.1) | review condition |
| M7 | Where `scope_mismatch` is checked; the adaptor's `bad_path` (2.2, 2.4) | review condition |
| F1 | A revoked key is refused whatever `ts` (7.2) | found in review |

## 14. Two checks against the end state (operator direction)

The stage after the switch is "mail notifies, memory holds": a conversation is a shared memory
scope behind the bus whose rules name its participants, and a mail is a small signed notice
pointing at a record. Nothing is built for it in v1. Two things were checked so that v1 does
not block it.

**(a) Can a scope and its rules be created at run time by a signed registry record, with no
fixed scope list? On the bus: yes. End to end in v1: not yet.**

- The bus has **no scope list**. A scope is a path segment (section 2.1). A `rule` record
  (section 6.1) and a `group` record (§9.5) are signed registry entries written at run time,
  and they take effect on the next call. So "a new scope whose rules name exactly these
  participants" is one `group` record and one or two `rule` records, with no bus release.
- **Known limits of v1:**
  1. **The memory service's scope list is fixed in the service** (six scopes today). A scope the
     service does not know is refused by the service (`svc_refused`). Creating a scope in the
     service at run time is the service's change, by a later version; this contract neither
     provides nor prevents it. A scope-creating tool would be class `admin`.
  2. **Only the admin threshold writes `rule` and `group` records.** An agent cannot open a
     conversation scope by itself in v1.
  3. **256 live rules** (section 10) bounds the number of conversation scopes to roughly that
     many at once. The number is a limit, not a wire format; it can grow by a new version.
  4. The registry record carries **no retention class** for a scope.
  5. `noscope` is reserved and cannot name a conversation.

**(b) Can a mail carry a record reference (scope, key, content hash)? Yes, with no wire
change.**

- The message header's `ref` map (§5.1: at most 8 entries, key at most 32 bytes, value at most
  128 bytes) holds it. v1 **reserves two `ref` keys** for this, so no one uses them otherwise:

```
rec  = <service> "/" <scope> "/" <record key>     ; at most 20 + 1 + 32 + 1 + 28 = 82 bytes
rech = <64 lower-case hex>                        ; SHA-256 of the record's content
```

- **Known limits of v1:**
  1. The bus **does not check** a `rec` or `rech` value: not the grammar, not that the record
     exists, not that the hash matches. The reader fetches the record through `call` and
     compares the hash itself.
  2. **What the hash covers is not defined yet.** It needs a canonical content form from the
     service, fixed before the first notice is sent.
  3. The header is plaintext (§5.1): scope and record key are visible to the bus and in the
     clear, as every path already is. A secret stays in sealed mail, never in a shared scope.
  4. One reference per mail.
