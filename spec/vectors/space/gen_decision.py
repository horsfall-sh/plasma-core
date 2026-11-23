#!/usr/bin/env python3
"""Reference for the rights decision of the spaces spec (section 6, R5) and the
generator of decision.json (gate R-G1). QA.

Two things live here on purpose:
  decide()  the reference: R5 steps 1 to 5, read from the spec and from nothing else.
  CASES     each case with its expected answer WRITTEN BY HAND.
The generator refuses to write the file unless decide() agrees with every hand-written
answer. The second implementation (the Rust decision) must then agree with the file.

Run:  python3 -I spec/vectors/space/gen_decision.py          writes decision.json
      python3 -I spec/vectors/space/gen_decision.py --check  compares, writes nothing
Standard library only.
"""
import json, os, sys

# ---- the tool table: the machine block of R3.2, plus the contract class per tool ----
SPACE_TOOLS = {
    "read": ("read", "read"), "get": ("read", "read"), "list": ("read", "read"),
    "mark": ("read", "read"), "subscribe": ("read", "read"), "unsubscribe": ("read", "read"),
    "recall": ("read", "read"),
    "ask": ("ask", "write"), "asked": ("ask", "read"),
    "append": ("write", "write"), "asks": ("write", "read"),
    "audit": ("any", "read"), "info": ("any", "read"), "leave": ("any", "write"),
    "unindexed": ("indexer", "read"), "index": ("indexer", "write"),
}

# ---- the fixture ----
IDENTITIES = {  # id -> status
    "alice": "live", "bob": "live", "carol": "live", "dave": "live", "erin": "live",
    "frank": "live", "qa": "live", "agents": "live", "canary": "live", "indexer-1": "live",
    "intern-1": "live", "mallory": "live",
    "sam": "suspended", "sue": "suspended", "rex": "revoked", "fay": "frozen",
}
# the identity step's own codes (spec/protocol.md 7.4, vectors request/bus.json), by status.
# An id with no record has no key the bus knows: unknown_kid.
IDENTITY_CODE = {"suspended": "identity_suspended", "frozen": "identity_frozen",
                 "revoked": "identity_revoked", None: "unknown_kid"}
GROUPS = {  # role name -> members (identity ids only, R2.1)
    "agents": ["alice", "bob", "carol", "sam"],
    "qa": ["carol", "dave"],
    "owners": ["alice"],
    "interns": ["intern-1", "carol"],
    "empty": [],
    "asleep": ["sam", "sue"],          # every member suspended
    "gone": ["rex"],                   # every member revoked
}
RULES = [  # deny rules only: an allow can never reach the space service (R5)
    {"id": "canary-all", "effect": "deny", "who": ["canary"], "path": "/s/**",
     "classes": ["read", "write", "destroy", "admin"]},
    {"id": "interns-nowrite", "effect": "deny", "who": ["group:interns"],
     "path": "/s/svc/space/topic-a/*", "classes": ["write"]},
    {"id": "a-mallory", "effect": "deny", "who": ["mallory"], "path": "/s/svc/space/*/*",
     "classes": ["read", "write"]},
    {"id": "b-mallory", "effect": "deny", "who": ["mallory", "*"],
     "path": "/s/svc/space/topic-star/get", "classes": ["read"]},
    # `**` is ONE or more further segments: this rule applies to no tool path at all
    {"id": "c-trailing", "effect": "deny", "who": ["*"], "path": "/s/svc/space/topic-star/list/**",
     "classes": ["read", "write"]},
]
SPACES = {
    # a topic: grants by role, by id and by "*"
    "topic-a": {"class": "topic", "indexer": "indexer-1", "leaves": [], "parties": [
        ["group:owners", ["read", "write"]], ["group:agents", ["read"]],
        ["group:qa", ["ask"]], ["erin", ["read", "ask"]], ["group:interns", ["read", "ask"]]]},
    # "*" may hold read and ask on a topic
    "topic-star": {"class": "topic", "indexer": None, "leaves": [], "parties": [
        ["alice", ["read", "write"]], ["*", ["read", "ask"]]]},
    # an identity and a role with the same name are different things
    "topic-names": {"class": "topic", "indexer": None, "leaves": [], "parties": [
        ["alice", ["read", "write"]], ["qa", ["read"]], ["group:agents", ["ask"]]]},
    # every write grant resolves to no live identity: ownerless (R2.4)
    "topic-empty": {"class": "topic", "indexer": None, "leaves": [], "parties": [
        ["group:empty", ["read", "write"]], ["*", ["read", "ask"]]]},
    "topic-asleep": {"class": "topic", "indexer": None, "leaves": [], "parties": [
        ["group:asleep", ["read", "write"]], ["group:gone", ["read", "write"]],
        ["bob", ["read", "ask"]]]},
    # a conversation: identities only; frank has left
    "conv-1": {"class": "conversation", "indexer": None, "leaves": ["frank"], "parties": [
        ["alice", ["read", "write"]], ["bob", ["read", "write"]], ["frank", ["read", "write"]],
        ["dave", ["ask"]]]},
    # a conversation whose only writer has left
    "conv-2": {"class": "conversation", "indexer": None, "leaves": ["frank"], "parties": [
        ["frank", ["read", "write"]], ["dave", ["ask"]]]},
    # an inbox: the owner reads and writes, anyone asks
    "inbox-bob": {"class": "inbox", "indexer": None, "leaves": [], "parties": [
        ["bob", ["read", "write"]], ["*", ["ask"]]]},
    # damaged state. The registry refuses such a record at write time (R4.1), so a role the
    # record names and no group record defines can only be a state that cannot be read
    # whole: the decision fails closed for EVERY caller, also one granted by id.
    "topic-unknownrole": {"class": "topic", "indexer": None, "leaves": [], "parties": [
        ["alice", ["read", "write"]], ["group:nosuch", ["read"]]]},
    # an entry with an empty rights list: R4.1 refuses it at write time, so it is damaged state too
    "topic-emptyrights": {"class": "topic", "indexer": None, "leaves": [], "parties": [
        ["alice", ["read", "write"]], ["bob", []], ["*", ["read"]]]},
    "topic-unreadable": {"class": "topic", "unreadable": True, "indexer": None, "leaves": [],
                         "parties": [["alice", ["read", "write"]], ["*", ["read"]]]},
}

# ---- the reference ----
def pattern_matches(pattern, path):
    """Contract v1 section 2.3: `*` is exactly one whole segment; `**` is one or more
    remaining segments and only last."""
    ps, xs = pattern.split("/")[1:], path.split("/")[1:]
    if ps and ps[-1] == "**":
        head = ps[:-1]
        return len(xs) > len(head) and all(p in ("*", x) for p, x in zip(head, xs))
    return len(ps) == len(xs) and all(p in ("*", x) for p, x in zip(ps, xs))

def who_names(who, caller):
    """R5 step 4: a `who` is compared with the caller's roles only when it begins
    `group:`, and with the caller's id only when it does not."""
    if who == "*":
        return True
    if who.startswith("group:"):
        return caller in GROUPS.get(who[len("group:"):], [])
    return who == caller

def is_live(i):
    return IDENTITIES.get(i) == "live"

def has_live_owner(space):
    for who, rights in space["parties"]:
        if "write" not in rights:
            continue
        if who.startswith("group:"):
            if any(is_live(m) for m in GROUPS.get(who[6:], [])):
                return True
        elif who != "*" and is_live(who) and who not in space["leaves"]:
            return True
    return False

def refuse(code, rule=None):
    return {"allow": False, "code": code, "rule": rule}

def decide(caller, space_name, tool):
    # Before R5: the identity step. R5 is defined for an authenticated, live caller.
    if not is_live(caller):
        return {"allow": False, "code": IDENTITY_CODE[IDENTITIES.get(caller)], "rule": None, "stage": "identity"}
    right, klass = SPACE_TOOLS[tool]
    path = "/s/svc/space/%s/%s" % (space_name, tool)
    # 1. a deny rule decides on the path alone, so it answers the same for a space that
    #    exists, does not exist or cannot be read.
    applying = sorted(r["id"].encode() for r in RULES if r["effect"] == "deny"
                      and any(who_names(w, caller) for w in r["who"])
                      and pattern_matches(r["path"], path) and klass in r["classes"])
    if applying:
        return refuse("policy_denied", applying[0].decode())
    space = SPACES.get(space_name)
    # fail closed, without telling: no record, an unreadable one, or a role it names that
    # no group record defines. Same answer as for a space that does not exist.
    if space is None or space.get("unreadable"):
        return refuse("acl_denied")
    if any(len(rights) == 0 for _, rights in space["parties"]):
        return refuse("acl_denied")           # an entry with no right: the record cannot be read whole (A7)
    for who, _ in space["parties"]:
        if who.startswith("group:") and who[6:] not in GROUPS:
            return refuse("acl_denied")
    # 2. a party that left a conversation
    if space["class"] == "conversation" and caller in space["leaves"]:
        return refuse("acl_denied")
    # 3. the indexer's two tools: the record's field alone; `parties` is not read
    if right == "indexer":
        return {"allow": True, "code": None, "rule": None} if caller == space["indexer"] \
            else refuse("acl_denied")
    # 4. a grant applies when its `who` names the caller and its rights hold the right
    for who, rights in space["parties"]:
        if who_names(who, caller) and (right == "any" or right in rights):
            # after the decision, and only for a caller the decision allows: an ownerless
            # space refuses `ask` with `no_owner` (R2.4). A non-party never sees this code.
            if tool == "ask" and not has_live_owner(space):
                return refuse("no_owner")
            return {"allow": True, "code": None, "rule": None}
    # 5. default deny
    return refuse("acl_denied")

# ---- the cases: expected answers are written by hand, not computed ----
OK = ("allow", None)
ACL = ("acl_denied", None)
def IDENT(code): return ("identity", code)
def POL(rule): return ("policy_denied", rule)
NOOWN = ("no_owner", None)

CASES = [
 # every right against no grant (mallory aside: a caller with no entry anywhere)
 ("nogrant-read", "frank", "topic-a", "read", ACL, "no entry names frank"),
 ("nogrant-ask", "frank", "topic-a", "ask", ACL, ""),
 ("nogrant-write", "frank", "topic-a", "append", ACL, ""),
 ("nogrant-any-audit", "frank", "topic-a", "audit", ACL, "`any` needs one entry that names the caller"),
 ("nogrant-any-info", "frank", "topic-a", "info", ACL, ""),
 ("nogrant-indexer", "frank", "topic-a", "index", ACL, ""),
 # a grant by id
 ("id-read", "erin", "topic-a", "read", OK, ""),
 ("id-read-get", "erin", "topic-a", "get", OK, ""),
 ("id-ask", "erin", "topic-a", "ask", OK, ""),
 ("id-asked", "erin", "topic-a", "asked", OK, ""),
 ("id-write-refused", "erin", "topic-a", "append", ACL, "read and ask do not give write"),
 ("id-asks-refused", "erin", "topic-a", "asks", ACL, "`asks` needs write"),
 ("id-any-audit", "erin", "topic-a", "audit", OK, ""),
 ("id-any-info", "erin", "topic-a", "info", OK, ""),
 # a grant by role
 ("role-read", "bob", "topic-a", "read", OK, "bob is in agents"),
 ("role-list", "bob", "topic-a", "list", OK, ""),
 ("role-mark", "bob", "topic-a", "mark", OK, ""),
 ("role-subscribe", "bob", "topic-a", "subscribe", OK, ""),
 ("role-unsubscribe", "bob", "topic-a", "unsubscribe", OK, ""),
 ("role-recall", "bob", "topic-a", "recall", OK, ""),
 ("role-ask-refused", "bob", "topic-a", "ask", ACL, "agents holds read only"),
 ("role-write-refused", "bob", "topic-a", "append", ACL, ""),
 ("role-write", "alice", "topic-a", "append", OK, "alice is in owners"),
 ("role-asks", "alice", "topic-a", "asks", OK, ""),
 ("role-owner-ask-refused", "alice", "topic-a", "ask", ACL,
  "write does not imply ask: owners holds read and write, agents holds read"),
 ("role-ask-only", "dave", "topic-a", "ask", OK, "dave is in qa, which holds ask alone"),
 ("role-ask-only-read-refused", "dave", "topic-a", "read", ACL, "ask alone does not read"),
 ("role-ask-only-info", "dave", "topic-a", "info", OK, "`any`: the short form is the handler's business"),
 # a caller in two roles: the grants add up, and nothing more
 ("tworoles-read", "carol", "topic-a", "read", OK, "by agents"),
 ("tworoles-asked", "carol", "topic-a", "asked", OK, "by qa; class read, so the interns deny does not apply"),
 ("tworoles-write-refused", "carol", "topic-a", "asks", ACL, "neither role holds write"),
 # a grant by "*"
 ("star-read", "frank", "topic-star", "read", OK, ""),
 ("star-ask", "frank", "topic-star", "ask", OK, ""),
 ("star-write-refused", "frank", "topic-star", "append", ACL, ""),
 ("star-any", "frank", "topic-star", "audit", OK, ""),
 ("star-owner-write", "alice", "topic-star", "append", OK, ""),
 ("star-inbox-ask", "carol", "inbox-bob", "ask", OK, ""),
 ("star-inbox-read-refused", "carol", "inbox-bob", "read", ACL, ""),
 ("star-inbox-asks-refused", "carol", "inbox-bob", "asks", ACL, ""),
 ("inbox-owner-asks", "bob", "inbox-bob", "asks", OK, ""),
 ("inbox-owner-ask-by-star", "bob", "inbox-bob", "ask", OK, "the owner is named by `*` like anyone"),
 # a `who` of each form against a caller of each form
 ("names-id-qa-reads", "qa", "topic-names", "read", OK, "the identity qa is named by id"),
 ("names-member-of-qa-refused", "dave", "topic-names", "read", ACL,
  "dave is in the role qa; the entry `qa` is an identity, not the role"),
 ("names-id-agents-refused", "agents", "topic-names", "ask", ACL,
  "the identity agents is not a member of the role agents"),
 ("names-member-of-agents", "bob", "topic-names", "ask", OK, ""),
 ("names-id-qa-not-in-role", "qa", "topic-a", "ask", ACL,
  "topic-a names group:qa; the identity qa is not a member"),
 # a deny rule over a grant
 ("deny-canary-read", "canary", "topic-star", "read", POL("canary-all"), "`*` grants read; the deny wins"),
 ("deny-canary-ask", "canary", "inbox-bob", "ask", POL("canary-all"), ""),
 ("deny-canary-nospace", "canary", "no-such-space", "read", POL("canary-all"),
  "a deny is decided on the path alone"),
 ("deny-role-class-write", "intern-1", "topic-a", "ask", POL("interns-nowrite"),
  "interns holds ask, and `ask` is class write"),
 ("deny-role-class-read-passes", "intern-1", "topic-a", "asked", OK, "`asked` is class read"),
 ("deny-role-read-passes", "intern-1", "topic-a", "read", OK, ""),
 ("deny-role-other-space", "intern-1", "topic-star", "ask", OK, "the deny names topic-a only"),
 ("deny-role-second-role", "carol", "topic-a", "ask", POL("interns-nowrite"),
  "carol holds ask by qa too; a deny by one role beats a grant by another"),
 ("deny-lowest-id", "mallory", "topic-star", "get", POL("a-mallory"),
  "two denies apply; the lowest id in byte order is reported"),
 ("deny-star-who", "frank", "topic-star", "get", POL("b-mallory"), "the rule names `*`"),
 ("deny-star-who-other-tool", "frank", "topic-star", "list", OK,
  "b-mallory names get only; c-trailing ends in `**`, which needs one more segment than the path has"),
 ("deny-indexer-not-touched", "indexer-1", "topic-a", "index", OK, "no deny names the indexer"),
 # roles that resolve to nobody
 ("empty-role-read-by-star", "frank", "topic-empty", "read", OK, ""),
 ("empty-role-ask-no-owner", "frank", "topic-empty", "ask", NOOWN,
  "every write grant resolves to no identity: ownerless"),
 ("empty-role-asked-served", "frank", "topic-empty", "asked", OK, "only `ask` is refused when ownerless"),
 ("empty-role-write-refused", "frank", "topic-empty", "append", ACL, ""),
 ("asleep-read", "bob", "topic-asleep", "read", OK, ""),
 ("asleep-ask-no-owner", "bob", "topic-asleep", "ask", NOOWN,
  "all members of both owning roles are suspended or revoked"),
 ("asleep-nonparty-ask", "frank", "topic-asleep", "ask", ACL,
  "a non-party gets acl_denied, never no_owner"),
 # suspended and revoked callers: refused at the identity step, before any right
 ("suspended-member", "sam", "topic-a", "read", IDENT("identity_suspended"),
  "sam stays in agents; the right is never looked at"),
 ("suspended-star", "sue", "topic-star", "read", IDENT("identity_suspended"), "`*` does not name a suspended identity"),
 ("suspended-before-deny", "sue", "topic-star", "get", IDENT("identity_suspended"),
  "rule b-mallory names `*` on this path: the identity step still answers first, not policy_denied"),
 ("suspended-no-space", "sam", "no-such-space", "read", IDENT("identity_suspended"),
  "the same answer for a space that does not exist"),
 ("frozen", "fay", "topic-star", "read", IDENT("identity_frozen"), ""),
 ("frozen-no-space", "fay", "no-such-space", "ask", IDENT("identity_frozen"), ""),
 ("revoked-owner", "rex", "topic-asleep", "append", IDENT("identity_revoked"), ""),
 ("revoked-no-space", "rex", "no-such-space", "read", IDENT("identity_revoked"), ""),
 ("unknown-identity", "nobody", "topic-star", "read", IDENT("unknown_kid"), "not enrolled: no key the bus knows"),
 # an entry that grants nothing: damaged state, fails closed for every caller
 ("emptyrights-owner", "alice", "topic-emptyrights", "read", ACL, "also the owner, granted by id"),
 ("emptyrights-named", "bob", "topic-emptyrights", "info", ACL, "`any` is not met by an entry with no right"),
 ("emptyrights-star", "erin", "topic-emptyrights", "read", ACL, "the `*` entry of the same record does not save it"),
 # a conversation, and a party that left
 ("conv-party-read", "alice", "conv-1", "read", OK, ""),
 ("conv-party-write", "bob", "conv-1", "append", OK, ""),
 ("conv-party-leave", "bob", "conv-1", "leave", OK, ""),
 ("conv-ask-only-leave", "dave", "conv-1", "leave", OK, "`leave` needs any one of the three"),
 ("conv-ask-only-ask", "dave", "conv-1", "ask", OK, "alice and bob are live owners"),
 ("conv-ask-only-read-refused", "dave", "conv-1", "read", ACL, ""),
 ("conv-left-read", "frank", "conv-1", "read", ACL, "frank left; his entry is still in the record"),
 ("conv-left-write", "frank", "conv-1", "append", ACL, ""),
 ("conv-left-info", "frank", "conv-1", "info", ACL, "any tool after leave"),
 ("conv-left-leave", "frank", "conv-1", "leave", ACL, "a second leave"),
 ("conv-left-owner-ask-no-owner", "dave", "conv-2", "ask", NOOWN,
  "the only writer left: a party that left is not a live owner (A5)"),
 ("conv-left-owner-asked", "dave", "conv-2", "asked", OK, ""),
 ("conv-nonparty-leave", "carol", "conv-1", "leave", ACL, "same answer as a second leave"),
 # the indexer
 ("indexer-index", "indexer-1", "topic-a", "index", OK, ""),
 ("indexer-unindexed", "indexer-1", "topic-a", "unindexed", OK, ""),
 ("indexer-read-refused", "indexer-1", "topic-a", "read", ACL, "holds none of the three rights"),
 ("indexer-recall-refused", "indexer-1", "topic-a", "recall", ACL, ""),
 ("indexer-info-refused", "indexer-1", "topic-a", "info", ACL, "no entry names it"),
 ("owner-index-refused", "alice", "topic-a", "index", ACL, "`parties` is not read for the indexer's tools"),
 ("indexer-other-space", "indexer-1", "topic-star", "index", ACL, "no indexer on that space; `*` does not help"),
 ("star-reader-unindexed-refused", "frank", "topic-star", "unindexed", ACL, ""),
 # fail closed, without telling
 ("nospace-read", "alice", "no-such-space", "read", ACL, ""),
 ("unreadable-owner", "alice", "topic-unreadable", "append", ACL,
  "the record cannot be read: same answer as no space"),
 ("unreadable-star", "frank", "topic-unreadable", "read", ACL, ""),
 ("unknownrole-by-id", "alice", "topic-unknownrole", "read", ACL,
  "a named role has no record: never decide on a partial set, also for a grant by id"),
 ("unknownrole-other", "bob", "topic-unknownrole", "read", ACL, ""),
]

ASSUMPTIONS = [
 "A1. A role a space record names and no group record defines is a state that cannot be read whole (R4.1 refuses "
 "such a record at write time), so the decision is acl_denied for every caller, also one granted by id.",
 "A2. `no_owner` is given only to a caller the decision allows, and only on the tool `ask`; a non-party gets "
 "acl_denied on an ownerless space. `asked` is still served.",
 "A3. A deny rule is decided before the record is read, on the path alone, so it answers policy_denied for a "
 "space that does not exist.",
 "A4. A caller that is not live is refused before R5, before any deny rule, with the identity step's own code "
 "(expected.stage = identity): identity_suspended, identity_frozen, identity_revoked, and unknown_kid for an id "
 "that is not enrolled. The answer is the same for a space that does not exist. key_retired and key_revoked are "
 "states of a key, not of an identity: they are the cases of request/bus.json and are not repeated here.",
 "A5. A party that left does not count as a live owner of its conversation.",
 "A7. A `parties` entry with an empty rights list is a record that cannot be read whole (R4.1 refuses it at write "
 "time): acl_denied for every caller, as A1. Agreed with security review.",
 "A6. Not in this file: squire names (`no_squire`), `leave` outside a conversation, limits, and what `info` and "
 "`audit` serve. Those are the matrix of gate R-G11.",
]

def expected_of(hand):
    kind, rule = hand
    if kind == "allow":
        return {"allow": True, "code": None, "rule": None}
    if kind == "identity":
        return {"allow": False, "code": rule, "rule": None, "stage": "identity"}
    return {"allow": False, "code": kind, "rule": rule}

def build():
    names, vectors, bad = set(), [], []
    for name, caller, space, tool, hand, note in CASES:
        assert name not in names, name
        names.add(name)
        want, got = expected_of(hand), decide(caller, space, tool)
        if want != got:
            bad.append((name, want, got))
        vectors.append({"name": name, "source": "hand", "inputs": {"caller": caller, "space": space, "tool": tool},
                        "expected": want, "negative": not want["allow"], "note": note})
    return vectors, bad

def main():
    vectors, bad = build()
    for name, want, got in bad:
        print("DISAGREE %s: by hand %s, reference %s" % (name, want, got))
    if bad:
        return 1
    doc = {"suite": "plasma-core/1", "file": "space/decision.json", "generator": "spec/vectors/space/gen_decision.py",
           "spec": "docs/spaces-spec.md section 6, R5; gate R-G1", "status": "PROPOSED",
           "assumptions": ASSUMPTIONS,
           "tools": {t: {"right": r, "class": k} for t, (r, k) in SPACE_TOOLS.items()},
           "identities": IDENTITIES, "groups": GROUPS, "rules": RULES, "spaces": SPACES,
           "vectors": vectors}
    text = json.dumps(doc, indent=1, sort_keys=False, ensure_ascii=True) + "\n"
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "decision.json")
    if "--check" in sys.argv:
        same = os.path.exists(out) and open(out).read() == text
        print("decision.json: %s, %d vectors" % ("up to date" if same else "DIFFERS", len(vectors)))
        return 0 if same else 1
    with open(out, "w") as f:
        f.write(text)
    print("wrote %d vectors (%d allow, %d refuse)" % (
        len(vectors), sum(v["expected"]["allow"] for v in vectors), sum(not v["expected"]["allow"] for v in vectors)))
    return 0

if __name__ == "__main__":
    sys.exit(main())
