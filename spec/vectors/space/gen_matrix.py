#!/usr/bin/env python3
"""The matrix of gate R-G11 (T-SP-1) for the spaces spec, section 6. QA.

Two sources that must agree before anything is written:
  1. the machine block of R3.2, read out of docs/spaces-spec.md itself;
  2. HAND, below: for each right set, the tools it is served, written from the prose.
A cell is (class, right set, tool, agent or squire) -> allow, or refuse with a code.
`code: null` with `code_open: true` means the spec says "refused" and names no code yet.

Run:  python3 -I spec/vectors/space/gen_matrix.py           writes matrix.json
      python3 -I spec/vectors/space/gen_matrix.py --check   compares, writes nothing
Standard library only.
"""
import json, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC = os.path.join(HERE, "..", "..", "..", "docs", "spaces-spec.md")

def block_from_spec():
    text = open(SPEC, encoding="utf-8").read()
    found = re.findall(r"```json\n(\{ \"space_tools\".*?)\n```", text, re.S)
    assert len(found) == 1, "the R3.2 block must appear exactly once, found %d" % len(found)
    return json.loads(found[0])

CLASSES = ["topic", "conversation", "inbox"]
RIGHT_SETS = {  # name -> the rights the caller's one entry holds; `indexer` is the record's field
    "none": [], "read": ["read"], "ask": ["ask"], "read+ask": ["read", "ask"],
    "read+write": ["read", "write"], "read+ask+write": ["read", "ask", "write"], "indexer": None,
}

# ---- source 1: derive from the block ----
def variants(row):
    """The argument sets a tool's cells are run with: none, and the one an `arg_right` names."""
    out = [None]
    if "arg_right" in row:
        out.append({row["arg_right"]["arg"]: row["arg_right"]["value"]})
    return out

def by_block(block, klass, rights, tool, squire, args=None):
    """Returns (allow, code, code_open)."""
    row = [t for t in block["space_tools"] if t["tool"] == tool]
    assert len(row) == 1, tool
    row = row[0]
    need = row["right"]
    ar = row.get("arg_right")
    if ar and args and args.get(ar["arg"]) == ar["value"]:
        need = ar["right"]                        # replaces the tool's right, it is not added to it
    if need == "indexer":
        holds = rights is None
    elif rights is None:
        holds = False
    elif need == "any":
        holds = len(rights) > 0
    else:
        holds = need in rights
    if not holds:
        return (False, "acl_denied", False)       # the right is decided first (B1)
    if "classes" in row and klass not in row["classes"]:
        return (False, None, True)                # refused; no code in the spec (B2)
    if squire and row.get("no_squire"):
        return (False, None, True)                # refused; no code in the spec (B3)
    return (True, None, False)

# ---- source 2: by hand, from the prose of R2.5, R3.1, R3.2 ----
READS = {"read", "get", "list", "mark", "subscribe", "unsubscribe", "recall"}
EVERY = {"audit", "info", "leave"}
HAND = {
    "none": set(),
    "read": READS | EVERY,
    "ask": {"ask", "asked"} | EVERY,
    "read+ask": READS | {"ask", "asked"} | EVERY,
    "read+write": READS | {"append", "asks"} | EVERY,          # write does not give ask
    "read+ask+write": READS | {"ask", "asked", "append", "asks"} | EVERY,
    "indexer": {"unindexed", "index"},
}
HOLDS_ASK = {"ask", "read+ask", "read+ask+write"}
def by_hand(klass, rights_name, tool, squire, args=None):
    if tool == "mark" and args == {"lane": "ask"}:
        if rights_name not in HOLDS_ASK:          # `ask` is needed and `read` is not (R3.2)
            return (False, "acl_denied", False)
    elif tool not in HAND[rights_name]:
        return (False, "acl_denied", False)
    if tool == "leave" and klass != "conversation":
        return (False, None, True)
    if squire and tool in ("mark", "leave"):
        return (False, None, True)
    return (True, None, False)

# ---- the sequences R-G11 names. Fixture: space T (topic); owner O holds read+write; asker A
# holds ask; a second asker A2 holds ask; reader R holds read; each sequence starts on a fresh T; a second space T2 with its own accepted ask. ----
def step(caller, tool, args, allow, code=None, code_open=False, note="", capture=None, same_as=None, differs_from=None):
    exp = {"allow": allow, "code": code, "code_open": code_open}
    # B11: a step may name its answer bytes (capture) and require a later answer to be equal (same_as) or not
    # (differs_from). Only given keys are written, so the older sequences keep their bytes.
    for k, v in (("capture", capture), ("same_as", same_as), ("differs_from", differs_from)):
        if v is not None:
            exp[k] = v
    return {"caller": caller, "tool": tool, "args": args, "expected": exp, "note": note}

SEQUENCES = [
 {"name": "prefix-ask-on-other-key", "rule": "R3.1", "steps": [
   step("A", "ask", {"key": "notes"}, False, None, True, "`ask` on a key not starting `ask-`"),
   step("A", "ask", {"key": "ask"}, False, None, True, "the prefix is `ask-`, with the dash"),
   step("A", "ask", {"key": "Ask-1"}, False, None, True, "the prefix is compared byte for byte")]},
 {"name": "prefix-append-creates-ask-key", "rule": "R3.1", "steps": [
   step("O", "append", {"key": "ask-new", "kind": "put"}, False, None, True,
        "`append` on an `ask-` key that does not exist: only `ask` starts one")]},
 {"name": "ask-answered-once", "rule": "R3.1", "steps": [
   step("A", "ask", {"key": "ask-1"}, True),
   step("O", "append", {"key": "ask-1", "kind": "put", "answer": "accepted"}, True, note="the answer"),
   step("O", "append", {"key": "ask-1", "kind": "put", "answer": "declined"}, False, "conflict",
        note="an answered ask"),
   step("A", "ask", {"key": "ask-1"}, False, None, True, "the asker adds to its answered ask")]},
 {"name": "ask-withdrawn-then-answer", "rule": "R3.1", "steps": [
   step("A", "ask", {"key": "ask-2"}, True),
   step("A", "ask", {"key": "ask-2", "withdraw": True}, True),
   step("O", "append", {"key": "ask-2", "kind": "put", "answer": "accepted"}, False, "conflict",
        note="a withdrawn ask")]},
 {"name": "ask-not-the-callers", "rule": "section 3", "steps": [
   step("A", "ask", {"key": "ask-10"}, True),
   step("A2", "ask", {"key": "ask-10", "prev": "<head of ask-10>"}, False, None, True,
        "a second asker extends an ask it did not start"),
   step("A2", "ask", {"key": "ask-10", "withdraw": True}, False, None, True, "or withdraws it"),
   step("A2", "get", {"key": "ask-10"}, False, "not_found", note="and cannot read it"),
   step("A", "ask", {"key": "ask-10", "prev": "<head of ask-10>"}, True, note="the asker extends its own")]},
 {"name": "answers-other-space", "rule": "R3.1", "steps": [
   step("O", "append", {"key": "m", "kind": "put", "answers": "<head of the accepted ask in T2>"},
        False, "bad_answers", note="a hash from another space")]},
 {"name": "answers-unanswered", "rule": "R3.1", "steps": [
   step("A", "ask", {"key": "ask-3"}, True),
   step("O", "append", {"key": "m", "kind": "put", "answers": "<head of ask-3>"}, False, "bad_answers",
        note="the head has kind `ask`")]},
 {"name": "answers-declined", "rule": "R3.1", "steps": [
   step("A", "ask", {"key": "ask-4"}, True),
   step("O", "append", {"key": "ask-4", "kind": "put", "answer": "declined"}, True),
   step("O", "append", {"key": "m", "kind": "put", "answers": "<head of ask-4>"}, False, "bad_answers")]},
 {"name": "answers-withdrawn", "rule": "R3.1", "steps": [
   step("A", "ask", {"key": "ask-5"}, True),
   step("A", "ask", {"key": "ask-5", "withdraw": True}, True),
   step("O", "append", {"key": "m", "kind": "put", "answers": "<head of ask-5>"}, False, "bad_answers")]},
 {"name": "answers-not-the-head", "rule": "R3.1", "steps": [
   step("A", "ask", {"key": "ask-6"}, True),
   step("O", "append", {"key": "ask-6", "kind": "put", "answer": "accepted"}, True),
   step("O", "append", {"key": "m", "kind": "put", "answers": "<first version of ask-6, not its head>"},
        False, "bad_answers", note="`answers` names the head version, nothing earlier")]},
 {"name": "answers-not-an-ask", "rule": "R3.1", "steps": [
   step("O", "append", {"key": "n", "kind": "put"}, True),
   step("O", "append", {"key": "m", "kind": "put", "answers": "<head of n, a main-log version>"}, False, "bad_answers",
        note="the hash is not an ask"),
   step("O", "append", {"key": "m", "kind": "put", "answers": "<32 bytes that name no version>"}, False, "bad_answers",
        note="the hash does not exist; same code and the same answer bytes as every row above")]},
 {"name": "answers-spent", "rule": "R3.1", "steps": [
   step("A", "ask", {"key": "ask-7"}, True),
   step("O", "append", {"key": "ask-7", "kind": "put", "answer": "accepted"}, True),
   step("O", "append", {"key": "m", "kind": "put", "answers": "<head of ask-7>"}, True),
   step("O", "append", {"key": "m2", "kind": "put", "answers": "<head of ask-7>"}, False, "conflict",
        note="one accept, at most one version"),
   step("O", "append", {"key": "m", "kind": "tombstone"}, True),
   step("O", "append", {"key": "m3", "kind": "put", "answers": "<head of ask-7>"}, False, "conflict",
        note="the accept stays spent after the version is tombstoned"),
   step("O", "append", {"key": "m3", "kind": "tombstone", "answers": "<head of ask-7>"}, False, "bad_answers",
        note="the kind is checked first: a spent accept on a kind that is not `put` is bad_answers, "
             "not conflict (7.3)")]},
 {"name": "answers-race", "rule": "R3.1", "parallel": True, "steps": [
   step("A", "ask", {"key": "ask-8"}, True),
   step("O", "append", {"key": "ask-8", "kind": "put", "answer": "accepted"}, True),
   {"together": 2, "caller": "O", "tool": "append",
    "args": {"key": "race-<n>", "kind": "put", "answers": "<head of ask-8>"},
    "expected": {"written": 1, "refused": 1, "code": "conflict"},
    "note": "two appends at once: exactly one written; run 200 times, 0 runs with 2 or with 0"}]},
 {"name": "answers-on-other-kind", "rule": "R3.1", "steps": [
   step("A", "ask", {"key": "ask-9"}, True),
   step("O", "append", {"key": "ask-9", "kind": "put", "answer": "accepted"}, True),
   step("O", "append", {"key": "m", "kind": "tombstone", "answers": "<head of ask-9>"}, False, "bad_answers"),
   step("O", "append", {"key": "m", "kind": "restore", "answers": "<head of ask-9>"}, False, "bad_answers"),
   step("O", "append", {"kind": "close", "answers": "<head of ask-9>"}, False, "bad_answers",
        note="refused, so the space is NOT closed: the next step is served"),
   step("O", "append", {"key": "m", "kind": "put", "answers": "<head of ask-9>"}, True,
        note="the three refusals above did not spend the accept")]},
 {"name": "lane-not-in-main-log", "rule": "R3.1", "steps": [
   step("R", "get", {"key": "ask-1"}, False, "not_found", note="a reader alone: same bytes as no such key"),
   step("R", "get", {"key": "ask-none"}, False, "not_found")]},
 {"name": "ask-key-exists", "rule": "R3.1", "steps": [
   step("A", "ask", {"key": "ask-11"}, True),
   step("A", "ask", {"key": "ask-11"}, False, "conflict",
        note="a new ask (no `prev`) under a key that exists; v0 form, the relay makes the key")]},
 {"name": "mark-lane", "rule": "R3.2, section 3", "steps": [
   step("A", "ask", {"key": "ask-12"}, True, note="its aseq is written a12"),
   step("A2", "ask", {"key": "ask-13"}, True, note="its aseq is written a13"),
   step("O", "append", {"key": "ask-12", "kind": "put", "answer": "accepted"}, True),
   step("O", "append", {"key": "ask-13", "kind": "put", "answer": "declined"}, True),
   step("R", "mark", {"lane": "ask", "upto": "<a12>"}, False, "acl_denied",
        note="`read` alone: lane=ask needs `ask`"),
   step("O", "mark", {"lane": "ask", "upto": "<a12>"}, False, "acl_denied",
        note="`write` does not give `ask`"),
   step("A", "mark", {"lane": "ask", "upto": "<a13>"}, False, "not_found",
        note="an aseq that is not the caller's own ask answers as a missing one (section 3; the code "
             "not_found is QA's reading, B8)"),
   step("A", "mark", {"lane": "ask", "upto": "<an aseq past the lane's head>"}, False, "not_found",
        note="the same bytes as the step above: an asker cannot tell another's ask from none"),
   {"caller": "A", "squire": True, "tool": "mark", "args": {"lane": "ask", "upto": "<a12>"},
    "expected": {"allow": False, "code": None, "code_open": True},
    "note": "under a squire name `mark` is refused on either lane (R2.5)"},
   step("A", "mark", {"lane": "ask", "upto": "<a12>"}, True, note="`ask` alone is served; `read` is not needed"),
   step("A", "mark", {"upto": 1}, False, "acl_denied", note="the main cursor still needs `read`")]},
 {"name": "mark-lane-other-asker", "rule": "R-G11 (erratum 8, F-114), section 3 `mark`; gated on the v0.1 ask lanes only (B12)",
  "fixture": "space T; B is A2 (holds ask, no read); B asks first so a wrongly moved B cursor would hide B's answer",
  "steps": [
   step("A2", "ask", {"key": "ask-20"}, True, note="B's ask; its aseq is written b20"),
   step("A", "ask", {"key": "ask-21"}, True, note="A's ask; its aseq is written a21, above b20"),
   step("O", "append", {"key": "ask-20", "kind": "put", "answer": "accepted"}, True),
   step("O", "append", {"key": "ask-21", "kind": "put", "answer": "accepted"}, True,
        note="each asker now has one own ask answered past its lane cursor"),
   step("A", "mine", {}, True, capture="A-before", note="A's own asks: one answered past its lane cursor"),
   step("A2", "mine", {}, True, capture="B-before", note="B's own asks: one answered past its lane cursor"),
   step("A2", "mark", {"lane": "ask", "upto": "<a21>"}, False, "not_found", capture="B-marks-A",
        note="B marks A's aseq: not_found (section 3; the code is QA's reading, B8)"),
   step("A2", "mark", {"lane": "ask", "upto": "<an aseq past the lane's head>"}, False, "not_found",
        same_as="B-marks-A", note="byte-identical to an aseq that does not exist: B cannot tell A's ask from none"),
   step("A", "mine", {}, True, same_as="A-before", note="A's lane cursor did not move"),
   step("A2", "mine", {}, True, same_as="B-before",
        note="B's lane cursor did not move: had it moved to a21, B's own answered b20 would no longer count"),
   step("A", "mark", {"lane": "ask", "upto": "<a21>"}, True, note="control: A marks its own aseq"),
   step("A", "mine", {}, True, differs_from="A-before",
        note="control: the reading does see a lane cursor move, so the two equal readings above test something")]},
 {"name": "leave-after-close", "rule": "section 3, 7.3, A-G14",
  "fixture": "a conversation C; P1 and P2 each hold read and write, by id", "steps": [
   step("P1", "append", {"kind": "close"}, True),
   step("P2", "append", {"key": "m", "kind": "put"}, False, "closed"),
   step("P2", "leave", {}, True, note="the one write accepted after a close"),
   step("P2", "read", {}, False, "acl_denied", note="after leave every tool refuses"),
   step("P2", "leave", {}, False, "acl_denied", note="a second time"),
   step("P1", "read", {}, True, note="reads continue for the party that stayed"),
   step("P1", "leave", {}, True, note="the last holder of write leaves a closed conversation: ownerless and closed")]},
 {"name": "close", "rule": "section 3, S-G17", "steps": [
   step("R", "append", {"kind": "close"}, False, "acl_denied", note="`close` needs `write`"),
   step("A", "append", {"kind": "close"}, False, "acl_denied"),
   step("O", "append", {"kind": "close"}, True, note="no key, no body, prev null"),
   step("O", "append", {"key": "m", "kind": "put"}, False, "closed"),
   step("A", "ask", {"key": "ask-14"}, False, "closed"),
   step("O", "append", {"kind": "close"}, False, "closed", note="a second close"),
   step("R", "read", {}, True, note="reads continue"),
   step("R", "audit", {}, True),
   step("R", "append", {"key": "m", "kind": "put"}, False, "acl_denied",
        note="the right is still decided first (B1): a caller without `write` does not learn the space is closed "
             "from `append`")]},
]

OPEN = [
 "B1. The right is decided before anything else about the call: a caller without the right gets acl_denied also "
 "when it calls under a squire name or calls `leave` on a topic. So a non-party learns nothing from either.",
 "B2. `leave` by a party on a topic or an inbox is refused; the spec names no code.",
 "B3. `mark` and `leave` under a squire name are refused; the spec names no code.",
 "B4. `ask` on a key not starting `ask-` or not of the relay's form, `ask` on an ask the caller did not start, "
 "`append` creating an `ask-` key, and an asker adding to its own answered ask are refused; the spec names no code. "
 "Named: `conflict` for `append` on an answered or withdrawn ask, for a new ask under a key that exists and for a "
 "second version naming the same accept; `bad_answers` for every other refused `answers`, with the same answer bytes.",
 "B5. A refused `answers` on kind tombstone, restore or close does not spend the accept, and that close does not "
 "close the space. The kind is checked before the spent check (7.3).",
 "B6. `answers` must name the HEAD of the ask; an earlier version of an accepted ask is refused.",
 "B7. Each cell is run with one fixture per class: an owner with read and write that is not the caller, one "
 "entry by id for the caller holding exactly the right set, no `*` entry, and the indexer field set to a third "
 "identity (or to the caller for the right set `indexer`).",
 "B8. `mark` has two cells per right set and column: without arguments and with lane=ask (cell field `args`). An "
 "aseq that is not the caller's own ask `answers as a missing one`: the sequences write not_found, the spec names "
 "no code there.",
 "B9. Key literals such as `ask-1` stand for a relay-made key (`ask-` + 26 characters). In the S1 spike the bus "
 "assigns `ask-<aseq>` and the argument `key` is absent.",
 "B10. The order `closed` before or after the right is written here as: the right first (B1). Section 5 puts "
 "`closed` before the limits that count rows; it does not place it against acl_denied.",
 "B11. A step's `capture` names its whole answer (status, code and body bytes); `same_as` requires a later answer "
 "byte-equal to the named one, `differs_from` requires it not equal. A `mine` reading is compared whole: nothing is "
 "written between the two readings of a pair, so any difference is the step between them.",
 "B12 (kingsguard review of F-114, 11-15). `same_as` and `differs_from` compare the answer: status, code and body. "
 "The response envelope carries per-request fields and is never equal across two calls. `mine` holds no time and keeps "
 "its order without writes, but the rights of a registry-made topic come from the live registry view: hold the "
 "registry still between two readings of a pair (no enrol, revoke or role change). `mark-lane-other-asker` runs "
 "against the v0.1 ask lanes only. The S1 build has no `ask` or `asked` tool, and its `mark` refuses any lane but "
 "main with bad_args before any lookup, so a replay on S1 would report a false fail. Which reading shows a per-asker "
 "lane cursor (`mine` or `asked`) is the architect's ruling; `mine` stands until then.",
]

def build():
    block = block_from_spec()
    tools = [t["tool"] for t in block["space_tools"]]
    assert len(tools) == len(set(tools)) == 16, tools
    runs = [(r["tool"], a) for r in block["space_tools"] for a in variants(r)]
    assert [x for x in runs if x[1]] == [("mark", {"lane": "ask"})], runs
    cells, bad = [], []
    for klass in CLASSES:
        for rname, rights in RIGHT_SETS.items():
            for tool, args in runs:
                for squire in (False, True):
                    a = by_block(block, klass, rights, tool, squire, args)
                    b = by_hand(klass, rname, tool, squire, args)
                    if a != b:
                        bad.append((klass, rname, tool, args, squire, a, b))
                    cell = {"class": klass, "rights": rname, "tool": tool, "squire": squire,
                            "allow": a[0], "code": a[1], "code_open": a[2]}
                    if args:
                        cell["args"] = args
                    cells.append(cell)
    after = []
    for rname in ("read", "ask", "read+ask", "read+write", "read+ask+write"):
        for tool, args in runs:
            for squire in (False, True):
                cell = {"class": "conversation", "rights": rname, "tool": tool, "squire": squire,
                        "allow": False, "code": "acl_denied", "code_open": False}
                if args:
                    cell["args"] = args
                after.append(cell)
    return block, cells, after, bad

def main():
    block, cells, after, bad = build()
    for b in bad:
        print("DISAGREE", b)
    if bad:
        return 1
    # `mark` with lane=ask: served to exactly the right sets that hold `ask`, never under a squire name
    for c in cells:
        if c.get("args") == {"lane": "ask"}:
            assert c["allow"] == (c["rights"] in HOLDS_ASK and not c["squire"]), c
    # the squire column: the two runs differ only for the tools marked no_squire
    lane = lambda c: json.dumps(c.get("args"), sort_keys=True)
    idx = {(c["class"], c["rights"], c["tool"], lane(c), c["squire"]): c for c in cells}
    assert len(idx) == len(cells)
    for (k, r, t, g, s), c in idx.items():
        if not s:
            other = idx[(k, r, t, g, True)]
            differs = (c["allow"], c["code"]) != (other["allow"], other["code"])
            assert not differs or t in ("mark", "leave"), (k, r, t)
    doc = {"suite": "plasma-core/1", "file": "space/matrix.json", "generator": "spec/vectors/space/gen_matrix.py",
           "spec": "docs/spaces-spec.md section 6, R2.5, R3.1, R3.2; gate R-G11 (T-SP-1)", "status": "PROPOSED",
           "pass": "0 cells differ; every sequence step answers as written",
           "open": OPEN, "block": block, "classes": CLASSES, "right_sets": RIGHT_SETS,
           "cells": cells, "after_leave": after, "sequences": SEQUENCES}
    text = json.dumps(doc, indent=None, separators=(",", ":"), ensure_ascii=True)
    text = text.replace('},{"class"', '},\n{"class"').replace('{"name"', '\n{"name"') + "\n"
    out = os.path.join(HERE, "matrix.json")
    if "--check" in sys.argv:
        same = os.path.exists(out) and open(out).read() == text
        print("matrix.json: %s" % ("up to date" if same else "DIFFERS"))
        return 0 if same else 1
    open(out, "w").write(text)
    print("wrote %d cells (%d allow), %d after-leave cells, %d sequences with %d steps; %d cells with no code yet" % (
        len(cells), sum(c["allow"] for c in cells), len(after), len(SEQUENCES),
        sum(len(s["steps"]) for s in SEQUENCES), sum(c["code_open"] for c in cells)))
    return 0

if __name__ == "__main__":
    sys.exit(main())
