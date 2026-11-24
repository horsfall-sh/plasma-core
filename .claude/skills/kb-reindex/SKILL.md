---
name: kb-reindex
description: Rebuild the knowledge store's indexes under .kb/ that are stale, missing or asked for. Use for "reindex", "the index is stale", or after a kb-search banner says run /kb-reindex.
---

# kb-reindex

The only skill that writes an index (docs/design/knowledge-store.md §5).
Indexes are generated, gitignored under `.kb/` and never committed.

## Run

1. Check each lane. Exit 0 means current, 1 stale or missing, 2 an error:
   ```
   python3 -I tools/kb/kb.py index status    # keyword lane
   python3 -I tools/kb/kb.py code status     # code graph
   ```
2. For each lane that exits 1, or that the contributor named, update it. An
   update re-reads only the changed files, and builds when the index is
   missing:
   ```
   python3 -I tools/kb/kb.py index update
   python3 -I tools/kb/kb.py code update
   ```
3. For a lane that exits 2 with `malformed` or `unreadable`, rebuild it from
   scratch with `kb index build` or `kb code build`. Report what the error
   said. A malformed index is never fixed by hand.
4. Run the status commands again. Report each lane's final line; each should
   read `<lane> index current`.

The semantic lane (`kb embed`) arrives in a later step. Until then it is
`off`, and there is nothing to rebuild for it.

## Refusals

- `not gitignored`: `.kb/` is missing from `.gitignore`. Stop and report it.
  Never commit an index, and never remove the check.
- `no local overlay` (exit 2): `KB_REQUIRE_OVERLAY=1` is set and no overlay
  is configured. Report it; do not unset the variable.
