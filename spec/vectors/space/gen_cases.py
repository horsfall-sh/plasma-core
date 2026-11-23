#!/usr/bin/env python3
"""Case lists for gates R-G13 (limits) and R-G7 (a non-party learns nothing) of the spaces
spec, section 6. QA. Data only: the runners come with the space handler.
Run: python3 -I spec/vectors/space/gen_cases.py [--check]. Standard library only."""
import json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
KIB, MIB = 1024, 1024 * 1024

def lim(name, limit, n, unit, do, at_n, at_n1, note=""):
    return {"name": name, "limit": limit, "number": n, "unit": unit, "do": do,
            "expected_at_number": at_n, "expected_at_number_plus_one": at_n1, "note": note}
SERVED, LIMIT = {"allow": True, "code": None}, {"allow": False, "code": "limit"}

LIMITS = [
 lim("versions-per-memory-hour", "versions of one memory per hour, all authors", 60, "versions",
     "two owners write 30 each to one key inside one hour, then one more", SERVED, LIMIT,
     "shared by all authors: the 61st is refused whoever writes it"),
 lim("versions-other-memory", "the same", 60, "versions",
     "after the 60, a write to ANOTHER key of the space", SERVED, SERVED, "the count is per memory"),
 lim("versions-next-hour", "the same", 60, "versions",
     "after the refusal, the test clock moves one hour; one more write", SERVED, SERVED,
     "needs a test clock in the handler"),
 lim("space-bytes", "bytes of kept bodies in one space", 64 * MIB, "bytes",
     "fill to exactly 64 MiB with 256 KiB bodies (4 authors, so the per-author limit is not what refuses), "
     "then a 1-byte body", SERVED, LIMIT),
 lim("space-bytes-tombstone", "the same", 64 * MIB, "bytes", "at the limit: a tombstone", SERVED, SERVED,
     "a tombstone has no body and is never refused by a byte limit"),
 lim("space-bytes-answer", "the same", 64 * MIB, "bytes", "at the limit: an owner answers an ask", SERVED, SERVED,
     "an answer is a lane body; lane bodies do not count"),
 lim("space-bytes-ask", "the same", 64 * MIB, "bytes", "at the limit: an asker starts an ask of 16 KiB",
     SERVED, SERVED, "main-log bytes do not bound the lane; the lane has its own byte limit (lane-bytes-*)"),
 lim("author-bytes-day", "bytes one author writes to one space per day", 16 * MIB, "bytes",
     "one author writes exactly 16 MiB in one day, then a 1-byte body", SERVED, LIMIT),
 lim("author-bytes-other-author", "the same", 16 * MIB, "bytes",
     "after that refusal, a second author writes 1 byte", SERVED, SERVED),
 lim("author-bytes-other-space", "the same", 16 * MIB, "bytes",
     "after that refusal, the same author writes 1 byte to another space", SERVED, SERVED),
 lim("asks-started-hour", "asks started by one identity on one space per hour, withdrawn counted", 32, "asks",
     "ask then withdraw, 32 times inside one hour, then start one more", SERVED, LIMIT,
     "withdrawn ones count; the 16-unanswered limit is never reached in this case"),
 lim("asks-unanswered", "unanswered asks of one identity on one space", 16, "asks",
     "start 16 asks, answer none, start one more", SERVED, LIMIT),
 lim("asks-unanswered-after-answer", "the same", 16, "asks",
     "after that refusal, an owner answers one; the asker starts one more", SERVED, SERVED),
 lim("asks-unanswered-other-identity", "the same", 16, "asks",
     "identity A holds 16 unanswered; identity B starts its first", SERVED, SERVED,
     "no COUNT limit on asks per space (ruled 11-13): B's answer MUST NOT depend on A's asks"),
 lim("asks-unanswered-200-others", "the same", 16, "asks",
     "200 other identities hold 16 unanswered each; a new identity starts one", SERVED, SERVED,
     "small bodies, far under the lane byte limit: the same bytes and the same time class as on an empty lane"),
 # the lane limits as RULED by QA 2026-11-13 (findings ledger F-107). R3.3 at draft 12 still carries the proposal
 # (256 unanswered asks, bytes of KEPT lane bodies): these cases follow the ruling, not that text.
 lim("lane-bytes-unanswered", "bytes of UNANSWERED ask bodies in one space", 16 * MIB, "bytes",
     "64 identities hold 16 unanswered asks of 16 KiB each (exactly 16 MiB), then a new identity starts an ask "
     "of 1 byte", SERVED, LIMIT,
     "the refusal body is byte-identical to the per-identity refusal (asks-unanswered): it does not say which limit"),
 lim("lane-bytes-no-count-limit", "the same", 16 * MIB, "bytes",
     "300 identities hold one unanswered ask of 1 KiB each; one more identity starts one", SERVED, SERVED,
     "more than 256 unanswered asks and under 16 MiB: no count limit in v0"),
 lim("lane-bytes-answer-frees", "the same", 16 * MIB, "bytes",
     "after the refusal of lane-bytes-unanswered an owner DECLINES one 16 KiB ask; the new identity starts its ask",
     SERVED, SERVED, "an answered ask's body stops counting, whatever the answer; else a keep-everything topic "
     "locks for good"),
 lim("lane-bytes-withdraw-frees", "the same", 16 * MIB, "bytes",
     "at the limit an asker withdraws one 16 KiB ask; the new identity starts its ask", SERVED, SERVED,
     "a withdrawn ask's body stops counting"),
 lim("lane-bytes-answer-and-withdraw-served", "the same", 16 * MIB, "bytes",
     "at the limit: an owner answers one ask with an accept; an asker withdraws another", SERVED, SERVED,
     "answers and withdrawals are always served, also with a body"),
 lim("lane-bytes-extend", "the same", 16 * MIB, "bytes",
     "at the limit an asker extends its own unanswered ask by 1 byte", SERVED, LIMIT,
     "`at number` = the extension that reaches exactly 16 MiB; ASSUMED: every version body of an unanswered ask "
     "counts, not the head alone: say if wrong"),
 lim("lane-identity-bytes-day", "lane bytes one identity writes to one space per day", MIB, "bytes",
     "one identity starts and withdraws asks of 16 KiB, 64 times over three clock hours of one day (exactly 1 MiB), "
     "then starts an ask of 1 byte", SERVED, LIMIT,
     "withdrawn bodies count here: it is what the identity wrote that day; needs the test clock (32 starts an hour)"),
 lim("lane-identity-bytes-next-day", "the same", MIB, "bytes",
     "after that refusal the test clock moves one day; the ask of 1 byte", SERVED, SERVED),
 lim("lane-identity-bytes-other", "the same", MIB, "bytes",
     "after that refusal a second identity starts an ask of 1 byte; the first identity withdraws one of its asks",
     SERVED, SERVED, "per identity, and a withdrawal is always served"),
 lim("lane-warning-80", "the owner is warned at 80 percent of the lane byte limit", 13421773, "bytes",
     "unanswered bodies reach 80 percent less one ask, then pass 80 percent", SERVED, SERVED,
     "both asks are served; after the second the holders of `write` see the warning (console C-G13 form) and "
     "no asker, reader or non-party sees anything change"),
 lim("inbox-7-days", "on an inbox an ask stops counting 7 days after its last version", 16, "asks",
     "16 unanswered on an inbox; the test clock moves 7 days less 1 second: the 17th; then 2 seconds more: the 17th",
     LIMIT, SERVED, "here `at number` = before 7 days, `plus one` = after; the owner reading with `asks` does not end the count"),
 # F-107 inbox byte aging: three cases held until after the RC (the RC core does not enforce it yet)
 lim("ask-body", "an ask body", 16 * KIB, "bytes", "an ask of exactly 16 KiB, then one of 16 KiB + 1",
     SERVED, {"allow": False, "code": "too_large"}, "ASSUMED code too_large, not limit: say if wrong"),
 lim("body", "a body", 256 * KIB, "bytes", "an append of exactly 256 KiB, then one of 256 KiB + 1",
     SERVED, {"allow": False, "code": "too_large"}, "ASSUMED code too_large"),
 lim("parties", "entries in `parties`", 16, "entries", "create with 16 entries, then with 17",
     SERVED, {"allow": False, "code": "bad_record"}, "ASSUMED code bad_record"),
 lim("record-lowers", "a record MAY lower a limit", 10, "versions",
     "a space whose record says 10 versions per memory per hour: the 10th and the 11th", SERVED, LIMIT),
 lim("record-raises", "a record MUST NOT raise a limit", 61, "versions",
     "create a space whose record says 61 versions per memory per hour", None,
     {"allow": False, "code": "bad_record"}, "refused when the record is written; one case per limit, 5 in all"),
 lim("record-zero", "a limit of 0 is refused", 0, "any",
     "create a space whose record sets a limit to 0; one case per limit, 5 in all", None,
     {"allow": False, "code": "bad_record"}),
 lim("options-other", "`options` about another identity (R5.2)", None, "calls",
     "an inspector asks `options` about another identity up to the number of R5.2, then once more", SERVED, LIMIT,
     "the number is read from R5.2 at run time; not copied here"),
]

SPACE_TOOLS = ["read", "get", "list", "mark", "subscribe", "unsubscribe", "recall", "ask", "asked", "append",
               "asks", "audit", "info", "leave", "unindexed", "index"]
NONPARTY = {
 "three_spaces": ["exists (a topic with 50 versions, 5 asks, one accepted and named by a main-log version)",
                  "does not exist", "its record cannot be read"],
 "calls": [{"tool": t, "scope": "space"} for t in SPACE_TOOLS] + [
           {"tool": "mine", "scope": "noscope"}, {"tool": "recall", "scope": "noscope",
            "args": {"query": "<a marker that is in the existing space only>"}},
           {"tool": "options", "scope": "bus"}, {"listen": "notice stream", "for_seconds": 30,
            "while": "an owner writes 5 versions and answers an ask"}],
 "pass": ["status, body and headers (the date apart) are byte-identical across the three spaces, per call",
          "0 notices arrive", "`mine` and `recall` at noscope do not name the space and carry no count that changes"],
 "also": [
  {"name": "reader-get-ask-keys", "do": "a holder of read alone calls get on ask-1 to ask-N in a space with N "
   "asks and in a space with none", "pass": "byte-identical, not_found"},
  {"name": "reader-recall-accepted-ask", "do": "one ask accepted and named by a main-log version; that reader "
   "recalls a marker that is in the ask's text only", "pass": "0 hits; get on the ask still answers not_found"},
  {"name": "time-class", "do": "each call of `calls` 200 times per space, in mixed order",
   "pass": "the medians of the three spaces are within the run-to-run spread of one space (report the numbers); "
   "ADDED by QA, not in the gate text: a byte-identical answer that takes ten times longer still tells"}],
}

def main():
    doc = {"suite": "plasma-core/1", "file": "space/cases.json", "generator": "spec/vectors/space/gen_cases.py",
           "spec": "docs/spaces-spec.md section 6; gates R-G13 and R-G7", "status": "PROPOSED",
           "needs": ["a test clock in the space handler (hour, day, 7 days)", "a way to make one record unreadable"],
           "limits_R_G13": LIMITS, "nonparty_R_G7": NONPARTY}
    text = json.dumps(doc, indent=1, ensure_ascii=True) + "\n"
    out = os.path.join(HERE, "cases.json")
    if "--check" in sys.argv:
        same = os.path.exists(out) and open(out).read() == text
        print("cases.json:", "up to date" if same else "DIFFERS"); return 0 if same else 1
    open(out, "w").write(text)
    print("wrote %d limit cases, %d non-party calls" % (len(LIMITS), len(NONPARTY["calls"])))
    return 0
if __name__ == "__main__":
    sys.exit(main())
