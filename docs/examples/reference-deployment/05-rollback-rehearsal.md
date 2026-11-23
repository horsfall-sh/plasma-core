# 5. Rollback rehearsal (example runbook)

Before an upgrade of the bus or the store, prove that both the rollback and the roll-forward
work, on copies, without touching the live pair. This is an example runbook, generalised from the
project's own upgrades. Two rules shape it:

- **A rollback is never an image swap.** It restores the whole saved *pair* (store and bus
  manifests, with their bus id and database file) exactly as it ran.
- **Everything the rehearsal creates carries one reserved prefix (`rh-`) and is deleted by
  name.** Nothing is deleted by label or wildcard, so a teardown cannot catch a live object.

```mermaid
flowchart TB
  R0["R0 record the live state:<br/>objects, policies, ledger size and head, archive digests"]
  subgraph old["Rollback: the saved OLD pair on a copy of the closed archive"]
    R1["R1 rh-copy: check the archive's MANIFEST and SHA256SUMS,<br/>mounted read-only, then copy the database into rh-old"]
    R2["R2 start rh-store-old, then rh-bus-old"]
    R2b["R2b rh-read-old: read the restored ledger"]
    R3["R3 rh-gate-old: send and receive mail on the old build"]
    R4["R4 rh-read-old again, at least 60 s later"]
    R5["R5 delete the old pair, by name"]
    R1 --> R2 --> R2b --> R3 --> R4 --> R5
  end
  subgraph new["Roll forward: the CANDIDATE pair on a clone of the live volume"]
    R6["R6 rh-new: a CSI clone of the live store volume,<br/>rh-check-new checks integrity before any store opens it.<br/>A failed clone or check stops the run."]
    R7["R7 start rh-store-new, then rh-bus-new"]
    R7b["R7b rh-read-new: read the fork's ledger"]
    R8["R8 verify the candidate's chain, one inbox_summary.<br/>No enrolment and no admin entries on the fork."]
    R6 --> R7 --> R7b --> R8
  end
  R9["R9 delete every rh-* object by name, then the clone's snapshot by its name.<br/>Compare objects, policies, ledger and archive with R0: they must be equal."]
  R0 --> R1
  R5 --> R6
  R8 --> R9
  G{{"connect guard, in every rh- pod that holds an identity:<br/>it must FAIL to reach the live bus and the live store<br/>before it does anything else"}}
  G -.-> R2b
  G -.-> R3
  G -.-> R7b
```

## Walkthrough

- **R0** writes down the state the rehearsal must leave unchanged: the objects in the namespace,
  the network policies, the live ledger's size and head, and the archive's digests. R9 compares
  against it.
- **The rollback (R1–R5)** runs the previous release's saved manifests, whole, on a byte copy of
  the database archived when that release was retired. The archive is mounted read-only and
  re-hashed against its own manifest first. The old pair must start, serve its ledger and pass a
  mail round trip, and still read correctly a minute later.
- **The roll-forward (R6–R8)** runs the candidate pair on a clone of the live store volume. The
  clone is checked before any store opens it. On the fork the run only reads and verifies: it
  checks the candidate's hash chain and makes one `inbox_summary`. It never enrols an identity
  or writes an admin entry, because a fork of a real bus must not grow its own registry.
- **The connect guard.** A fork answers to the same bus id as the live bus, so a rehearsal pod
  that could reach the live pair could act on it. Every `rh-` pod that holds an identity first
  proves that it *cannot* reach the live bus or store, and stops if it can. Network policy is the
  first line; the guard checks that the policy holds.
- **R9** deletes each `rh-` object by name, then the clone's snapshot by the name read at R6, and
  compares the result with R0. Anything that differs is a finding, not something to tidy up.

Run R0–R5 and R6–R9 as separate approvals if you like: the rollback half touches only copies of
retired data, while the roll-forward half clones a live volume.
