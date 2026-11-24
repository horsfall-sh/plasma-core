---
name: kb-search
description: Search the knowledge store and the code graph before grepping. Use for "search", "what do we know about", "where is", "why did we". Answers first, then path:line citations.
---

# kb-search

The fused search of docs/design/knowledge-store.md §5. The behaviour lives in
`tools/kb/kb.py search`; this file only says how to run it and read it.

## Run

```
python3 -I tools/kb/kb.py search <query terms>
```

Use the contributor's own words, plus any symbol name they gave. A field
query such as `status:shelved` or `tags:crypto` matches front matter.

## Read the output

1. The first line names the overlay state (`local overlay: none` or
   `local overlay: <n> roots`). Say it if it is not `none`.
2. Banner lines come next. Report each one, word for word:
   - `<lane> index missing; run /kb-reindex`: that lane did not answer.
   - `<lane> index N commits behind ...; run /kb-reindex`: the lane answered,
     but from an older tree. Its hits may be out of date.
   - `semantic lane off`: expected without the optional install.
   **Never rebuild an index from this skill.** Suggest `/kb-reindex`.
3. `lanes:` gives each lane's hit count, `missing` or `off`.
4. Results come under `tier 1` (hit in two or more lanes), `tier 2` (rank 3 or
   better in one lane) and `tier 3` (listed only when tiers 1 and 2 hold fewer
   than five). Each result lists the line each lane cited.
5. A code citation marked `(approximate)` is a regex call site, which may be
   wrong. `(via code: field)` means the note names that source file.
6. `[overlay]` results come from the local overlay. Never link, quote or
   summarise them into a tracked file (§6 rule 7).

## Answer

1. Read the cited lines only: a targeted read of about 40 lines around each
   citation, tier 1 first, within a budget of about 400 lines in total. Never
   read whole files.
2. Answer **first**, in a few sentences. Then list the `path:line` citations
   you relied on.
3. If search returns `no results` (exit 1) and you fall back to grep, say so.

Exit codes: 0 results, 1 no results, 2 an error (a malformed index, or
`no local overlay` under `KB_REQUIRE_OVERLAY=1`). Report an exit of 2
verbatim; do not work around it.
