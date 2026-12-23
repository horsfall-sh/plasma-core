# Answers the picture stand-in serves

These five files are written by hand. They are what `stand-in.mjs` answers for the routes
that have no recorded answer under `web/test/fixtures/served`.

| file | route | what it says |
|---|---|---|
| `pins.json` | `/api/pins` | a reader named `picture-stand-in` on a bus named `stand-in` |
| `health.json` | `/api/health` | no bus; ledger size 0 |
| `ledger.json` | `/api/ledger` | an empty ledger: nothing for the page to check |
| `expected.json` | `/api/expected` | the roster the reader's tests use (`served_shape.rs`) |
| `terminals.json` | `/desk/terminals` | two terminals, at addresses that resolve nowhere |

`ledger_pk` in `pins.json` is the public key of test 1 in RFC 8032, section 7.1. The page
needs a well-formed key before it looks at the ledger; nothing here is signed with it, and with
an empty ledger nothing is checked against it.

Because the ledger served is empty, the header of the picture reads "no entry to check" while
the first screen below it draws the reader's recorded overview. That is a picture of the
layout and the words, not of a running system, and the header says so in its own way.
