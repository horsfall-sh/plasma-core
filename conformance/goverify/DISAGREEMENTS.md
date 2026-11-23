# goverify: vectors that disagree with the spec

A vector here contradicts `spec/protocol.md`. goverify reports it as `DISAGREE` and fails,
so `ci.sh` fails until the spec or the generator is fixed. No vector is edited to pass.
Spec text is quoted at the branch base, 20ecc3d.

## Failing

None. The three below were fixed on this branch (2026-11-22) and are kept as the record.

## Resolved

| file | vector | section | the spec says | the vector says |
|---|---|---|---|---|
| `registry/basic.json` | `threshold-one-admin` (enrol with one of two required admin signatures) | §9.4 line 1161; §15 line 1769 | fewer than `t` valid admin signatures is rejected with code `threshold`, a security code | `{"error": "bad_header", "detail": "threshold"}` |
| `registry/basic.json` | `bad-pop` (pop signed over a different ts) | §9.2 lines 1090-1093; §4 line 180; §15 line 1769 | a pop that does not verify is `bad_pop`, a security code | `{"error": "bad_header", "detail": "bad_pop"}` |
| `topics/sealed.json` | `publish`: `eseed_c` and every `wraps[].eseed` | §6.4 lines 443-454 and 466-471; §12.3 lines 1561-1564 | every encapsulation is derived from `ms`: `eseed(lbl) = HKDF-SHA256(ikm = ms, salt = "", info = "plasma-core/1/eseed/" ‖ lbl, L = 64)`, labels `topic-content` and `wrap/<hex rkid>`, so a member can re-seal the auditor wrap byte for byte, and **MUST** refuse a mismatch as `audit_wrap_invalid` | the eseeds come from the file's own label rule, `SHA-256("plasma-core-conformance/topics-sealed/eseed/content/0")` ‖ `…/1`, and `eseed/wrap/<reader>`. A conforming member re-sealing the auditor wrap from `ms` gets other bytes, so it must refuse this positive publish |

The fixes, generator side (the spec was right in all three):

- registry: `gen-proto-vectors` emits `Error::registry_code()` (Q2-11, cherry-picked), so the
  two negatives now say `threshold` and `bad_pop`, with the detail unchanged. `tests/vectors.rs`
  reads the code the same way.
- sealed: `gen-topics` derives `eseed_c` and every wrap eseed with `plasma_core_crypto::frame::eseed`
  from `ms` (`topic-content`, `wrap/<hex rkid>`), and `sealed.json` is regenerated. goverify now
  checks each publish eseed against HKDF(ms, …) as a plain failure, not a disagreement. The
  auditor-key eseed (§12.4, owner side, not derived from `ms`) keeps the file's label rule.

Two spec gaps, closed in the spec (Q8-24 M2; the vectors and the Rust code were right):

- `send` args: §7.1 wrote `{1: Message}`; the vectors, `plasma-core-proto` (request.rs, `Op::Send`)
  and goverify all take the args map as the Message itself. §7.1 now says so.
- `ledger/checkpoint.json` negatives expect `bad_signature` while §10.3 gave `bad_checkpoint`.
  Both hold at different layers: the signed-note check alone fails with `bad_signature`, and
  `checkpoint_put` answers `bad_checkpoint` (core bus.rs). §10.3 and the §14 row now say so.

## Noted, not failing

- `envelope/*` and `request/*` do not carry the signing seeds; goverify uses the RFC 8032
  test 1 and test 2 keys, which the public keys match.
- `chain/basic.json` has no `store_epoch`, so goverify treats the nonce store as warm.
- `registry/basic.json`: `detail` is matched as the start of goverify's reason.
- `topics/sealed.json`: an unaudited topic's rkid set is the members alone. §12.3 adds the
  pinned deployment `akid`, which the file does not carry (pair review's Q9 ruling, per the
  file's `spec` field).
