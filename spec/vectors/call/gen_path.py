#!/usr/bin/env python3
"""Independent reference for docs/a119-contract.md sections 2 and 6 (paths, patterns, decision).
Writes path.json beside itself. The Rust matcher must agree with every vector byte for byte."""
import json, os, re

SEG = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}\Z")
MAX_PATH = 128

def valid_path(p):
    if not isinstance(p, str) or len(p.encode()) > MAX_PATH or not p.startswith("/"):
        return False
    s = p[1:].split("/")
    return len(s) == 5 and s[0] == "s" and s[1] == "svc" and all(SEG.match(x) for x in s)

def valid_pattern(p):
    if len(p.encode()) > MAX_PATH or not p.startswith("/"):
        return False
    s = p[1:].split("/")
    if not (2 <= len(s) <= 5) or s[0] != "s":
        return False
    for i, x in enumerate(s[1:], 1):
        if x == "**":
            if i != len(s) - 1:
                return False
        elif x != "*" and not SEG.match(x):
            return False
    return s[-1] == "**" or len(s) == 5

def matches(pat, path):
    ps, ks = pat[1:].split("/"), path[1:].split("/")
    for i, x in enumerate(ps):
        if x == "**":
            return len(ks) > i          # one or more segments remain
        if i >= len(ks) or (x != "*" and x != ks[i]):
            return False
    return len(ps) == len(ks)

def who_matches(who, ident, groups):
    return any(w == "*" or w == ident or (w.startswith("group:") and w[6:] in groups) for w in who)

RULE_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,18}\Z")
IDENT = re.compile(r"[a-z0-9][a-z0-9._-]{0,62}\Z")   # the id charset, protocol section 1
CLASSES = ["read", "write", "destroy", "admin"]

def rule_fault(r):
    """Section 6.1 write-time check. Returns the bad field or None. Group existence is registry state, not here."""
    if not RULE_ID.match(r["id"]): return "id"
    if r["effect"] not in ("allow", "deny"): return "effect"
    ok = lambda w: w == "*" or IDENT.match(w) or (w.startswith("group:") and IDENT.match(w[6:]))
    if not (1 <= len(r["who"]) <= 16) or not all(ok(w) for w in r["who"]): return "who"
    if r["effect"] == "allow" and "*" in r["who"] and any(c != "read" for c in r["classes"]): return "who"
    if not valid_pattern(r["path"]): return "path"
    s = r["path"][1:].split("/")
    if r["effect"] == "allow" and not (len(s) >= 4 and s[1] == "svc" and SEG.match(s[2])): return "path"
    if any(c not in CLASSES for c in r["classes"]) or len(set(r["classes"])) != len(r["classes"]): return "classes"
    return None

def bytes_code(b):
    """Section 2.2: bytes that are not UTF-8 never reach the grammar."""
    try: s = b.decode("utf-8")
    except UnicodeDecodeError: return "bad_cbor"
    return None if valid_path(s) else "bad_path"

def decide(rules, ident, groups, path, cls):
    """rules: list of {id, effect, who, path, classes}. Returns (allowed, rule id or None)."""
    hit = sorted(r["id"] for r in rules
                 if who_matches(r["who"], ident, groups) and matches(r["path"], path) and cls in r["classes"])
    by = {r["id"]: r for r in rules}
    deny = [i for i in hit if by[i]["effect"] == "deny"]
    if deny:
        return False, deny[0]
    allow = [i for i in hit if by[i]["effect"] == "allow"]
    return (True, allow[0]) if allow else (False, None)

PATHS_OK = ["/s/svc/memory/homelab/memory_recall", "/s/svc/memory/homelab/memory_remember",
            "/s/svc/council/council/ask", "/s/svc/memory/noscope/mcp-tools", "/s/svc/a/b/c", "/s/svc/m-1/s_2/t-3_4",
            "/s/svc/" + "a" * 32 + "/" + "b" * 32 + "/" + "c" * 32]
PATHS_BAD = [("", "empty"), ("/", "root"), ("s/svc/memory/homelab/x", "no leading slash"),
    ("/s/svc/memory/homelab", "four segments"), ("/s/svc/memory/homelab/a/b", "six segments"),
    ("/s/svc/memory/homelab/x/", "trailing slash"), ("/s/svc/memory//x", "empty segment"),
    ("//s/svc/memory/homelab/x", "doubled slash"), ("/S/svc/memory/homelab/x", "upper case root"),
    ("/s/svc/Memory/homelab/x", "upper case"), ("/s/SVC/memory/homelab/x", "upper case svc"),
    ("/s/topic/memory/homelab/x", "not the svc branch"), ("/s/svc/memory/homelab/..", "dot dot"),
    ("/s/svc/memory/./x", "dot"), ("/s/svc/memory/home.lab/x", "dot inside a segment"),
    ("/s/svc/memory/homelab/%78", "percent escape"), ("/s/svc/memory/home%2Flab/x", "escaped slash"),
    ("/s/svc/memory/homelab/x?y=1", "query"), ("/s/svc/memory/homelab/x#f", "fragment"),
    ("/s/svc/memory/homelab/*", "star in a path"), ("/s/svc/memory/**", "double star in a path"),
    ("/s/svc/memory/homelab/x y", "space"), ("/s/svc/memory/homelab/x\u0000", "nul"),
    ("/s/svc/memory/homelab/x\n", "newline"), ("/s/svc/memory/homelab/х", "cyrillic kha, not x"),
    ("/s/svc/memory/homelab/ｘ", "fullwidth x"), ("/s/svc/memory/homelab/_x", "leading underscore"),
    ("/s/svc/memory/homelab/-x", "leading dash"), ("/s/svc/memory/homelab/" + "c" * 33, "segment of 33"),
    ("/s/svc/memory\\homelab/x/y", "backslash"), ("/s/svc/memory/homelab/x;v=1", "semicolon parameter"),
    ("/s/svc/" + "a" * 32 + "/" + "b" * 32 + "/" + "c" * 32 + "/" + "d" * 32, "six segments, over 128")]
PATS_OK = ["/s/**", "/s/svc/**", "/s/svc/memory/**", "/s/svc/memory/homelab/**", "/s/svc/memory/homelab/*",
           "/s/svc/memory/*/memory_recall", "/s/svc/*/*/*", "/s/svc/memory/homelab/memory_recall", "/s/*/memory/**"]
PATS_BAD = [("/**", "must start /s"), ("/s", "no branch"), ("/s/svc/memory", "short without **"),
    ("/s/svc/**/memory_recall", "** not last"), ("/s/svc/memory/home*", "star inside a segment"),
    ("/s/svc/memory/***", "three stars"), ("/s/svc/memory/homelab/x/**", "** as a sixth segment"),
    ("/s/svc/memory/homelab/#", "topic wildcard"), ("s/**", "no leading slash"), ("/s/svc/Memory/**", "upper case"),
    ("/s/svc/memory/**/", "trailing slash"), ("/t/**", "not the s root")]
P = "/s/svc/memory/homelab/memory_recall"
MATCH = [("/s/**", P, True), ("/s/svc/**", P, True), ("/s/svc/memory/**", P, True),
    ("/s/svc/memory/homelab/**", P, True), ("/s/svc/memory/homelab/*", P, True),
    ("/s/svc/memory/*/memory_recall", P, True), ("/s/svc/*/*/*", P, True), (P, P, True),
    ("/s/svc/council/**", P, False), ("/s/svc/memory/council/**", P, False),
    ("/s/svc/memory/*/memory_remember", P, False), ("/s/svc/memory/homelab/memory_reca", P, False),
    ("/s/svc/memory/homelab/memory_recall", "/s/svc/memory/homelab/memory_recall2", False),
    ("/s/svc/mem/**", P, False), ("/s/*/memory/**", P, True), ("/s/svc/memory/home/**", P, False)]
R = [dict(id="mem-read-all", effect="allow", who=["*"], path="/s/svc/memory/*/*", classes=["read"]),
     dict(id="mem-write-homelab", effect="allow", who=["group:agents"], path="/s/svc/memory/homelab/*", classes=["write"]),
     dict(id="mem-destroy-rk", effect="allow", who=["heidi"], path="/s/svc/memory/homelab/*", classes=["destroy"]),
     dict(id="canary-deny", effect="deny", who=["canary"], path="/s/**", classes=["read", "write", "destroy", "admin"]),
     dict(id="council-no-write", effect="deny", who=["*"], path="/s/svc/memory/council/*", classes=["write", "destroy"]),
     dict(id="a-allow-dup", effect="allow", who=["heidi"], path="/s/svc/memory/**", classes=["read"]),
     dict(id="mem-write-any-rk", effect="allow", who=["heidi"], path="/s/svc/memory/**", classes=["write"])]
G = {"heidi": ["agents"], "peggy": ["agents"], "canary": ["agents"], "cron-job": []}
CASES = [("peggy", P, "read"), ("cron-job", P, "read"), ("peggy", "/s/svc/memory/homelab/memory_remember", "write"),
    ("cron-job", "/s/svc/memory/homelab/memory_remember", "write"), ("peggy", "/s/svc/memory/homelab/memory_delete", "destroy"),
    ("heidi", "/s/svc/memory/homelab/memory_delete", "destroy"), ("canary", P, "read"),
    ("canary", "/s/svc/council/council/ask", "write"), ("heidi", "/s/svc/memory/council/memory_remember", "write"),
    ("heidi", "/s/svc/memory/ticam/memory_remember", "write"), ("heidi", P, "read"),
    ("heidi", "/s/svc/memory/homelab/memory_promote", "admin"), ("peggy", "/s/svc/council/council/ask", "read")]

BYTES = [(b"/s/svc/memory/homelab/x\xff", "a lone ff byte"), (b"/s/svc/memory/home\xc3\x28lab/x", "a broken two-byte sequence"),
         (b"/s/svc/memory/homelab/\xd1\x85", "valid UTF-8, cyrillic kha"), (b"/s/svc/memory/homelab/x", "plain")]
mk = lambda id, effect, who, path, classes: dict(id=id, effect=effect, who=who, path=path, classes=classes)
RULES_BAD = [(mk("a" * 20, "allow", ["peggy"], "/s/svc/memory/**", ["read"]), "id", "id of 20"),
    (mk("Up", "allow", ["peggy"], "/s/svc/memory/**", ["read"]), "id", "upper case id"),
    (mk("r1", "permit", ["peggy"], "/s/svc/memory/**", ["read"]), "effect", "unknown effect"),
    (mk("r1", "allow", [], "/s/svc/memory/**", ["read"]), "who", "empty who"),
    (mk("r1", "allow", ["group:"], "/s/svc/memory/**", ["read"]), "who", "empty group name"),
    (mk("r1", "allow", ["*"], "/s/svc/memory/**", ["write"]), "who", "allow to everyone for write"),
    (mk("r1", "allow", ["peggy", "*"], "/s/svc/memory/**", ["read", "destroy"]), "who", "star beside a name, destroy"),
    (mk("r1", "allow", ["*"], "/s/svc/memory/**", ["admin"]), "who", "allow to everyone for admin"),
    (mk("r1", "allow", ["peggy"], "/s/**", ["read"]), "path", "allow on the root"),
    (mk("r1", "allow", ["peggy"], "/s/svc/**", ["read"]), "path", "allow across services"),
    (mk("r1", "allow", ["peggy"], "/s/svc/*/homelab/*", ["read"]), "path", "allow with a wildcard service"),
    (mk("r1", "allow", ["peggy"], "/s/*/memory/**", ["read"]), "path", "allow with a wildcard branch"),
    (mk("r1", "deny", ["peggy"], "/s/svc/memory/home*", ["read"]), "path", "bad pattern"),
    (mk("r1", "deny", ["peggy"], "/s/**", ["read", "read"]), "classes", "repeated class"),
    (mk("r1", "deny", ["peggy"], "/s/**", ["exec"]), "classes", "unknown class")]
RULES_OK = [mk("a" * 19, "allow", ["peggy"], "/s/svc/memory/**", ["read"]),
    mk("r1", "allow", ["*"], "/s/svc/memory/*/*", ["read"]),
    mk("r1", "deny", ["*"], "/s/**", ["read", "write", "destroy", "admin"]),
    mk("r1", "deny", ["canary"], "/s/svc/**", ["write"]),
    mk("r1", "allow", ["group:agents", "heidi"], "/s/svc/memory/homelab/memory_remember", ["write"]),
    mk("r1", "allow", ["peggy"], "/s/svc/memory/**", [])]
for r in RULES_OK: assert rule_fault(r) is None, r
for r, f, _ in RULES_BAD: assert rule_fault(r) == f, (r, rule_fault(r))
for p in PATHS_OK: assert valid_path(p), p
for p, _ in PATHS_BAD: assert not valid_path(p), p
for p in PATS_OK: assert valid_pattern(p), p
for p, _ in PATS_BAD: assert not valid_pattern(p), p
for a, b, _ in MATCH: assert valid_pattern(a) and valid_path(b), (a, b)
for r in R: assert rule_fault(r) is None, r
vec = lambda name, inputs, expected, neg=False, note="": dict(name=name, source="generated", inputs=inputs, expected=expected, negative=neg, note=note)
out = [vec(f"path-ok-{i}", {"path": p}, {"valid": True}) for i, p in enumerate(PATHS_OK)]
out += [vec(f"path-bad-{i}", {"path": p}, {"valid": False, "code": "bad_path"}, True, n) for i, (p, n) in enumerate(PATHS_BAD)]
out += [vec(f"pathbytes-{i}", {"path_hex": b.hex()}, {"valid": bytes_code(b) is None, "code": bytes_code(b)}, bytes_code(b) is not None, n) for i, (b, n) in enumerate(BYTES)]
out += [vec(f"pattern-ok-{i}", {"pattern": p}, {"valid": True}) for i, p in enumerate(PATS_OK)]
out += [vec(f"pattern-bad-{i}", {"pattern": p}, {"valid": False, "code": "bad_pattern"}, True, n) for i, (p, n) in enumerate(PATS_BAD)]
out += [vec(f"match-{i}", {"pattern": a, "path": b}, {"match": matches(a, b)}) for i, (a, b, _) in enumerate(MATCH)]
for a, b, want in MATCH: assert matches(a, b) == want, (a, b)
for i, (who, path, cls) in enumerate(CASES):
    ok, rule = decide(R, who, G[who], path, cls)
    out.append(vec(f"decide-{i}", {"identity": who, "groups": G[who], "path": path, "class": cls},
                   {"allow": ok, "rule": rule, "code": None if ok else ("policy_denied" if rule else "acl_denied")}, not ok))
out += [vec(f"rule-ok-{i}", {"rule": r}, {"valid": True, "field": None}) for i, r in enumerate(RULES_OK)]
out += [vec(f"rule-bad-{i}", {"rule": r}, {"valid": False, "field": f}, True, n) for i, (r, f, n) in enumerate(RULES_BAD)]
doc = dict(suite="plasma-core/1", file="call/path.json", generator="spec/vectors/call/gen_path.py", rules=R, vectors=out)
json.dump(doc, open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "path.json"), "w"), indent=1, ensure_ascii=True)
print(len(out), "vectors")
for i, (who, path, cls) in enumerate(CASES): print(who, path.split("/", 3)[3], cls, decide(R, who, G[who], path, cls))
