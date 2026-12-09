# Class: fleet-change (v1 draft)
For changes to the fleet repo: FLEET.md, classes, hooks, settings, identities.
1. PROPOSE (any agent, S2). Branch of `fleet` with the change and one CHANGELOG line (the order carries `Governing ADR: <id>` or `none: <why>`): date, the friction line it fixes, what it removes.
2. PEER REVIEW [label: peer-reviewer] (a non-author agent). Evidence: REVIEW id naming the sha.
3. SECURITY [label: security] (red-keep). Mandatory when the delta touches crypto, auth, Secrets, identity, NetworkPolicy, VAP, the build-service ALLOWLIST, stop-file/release/key-intake code, hooks or settings, or exposure. The step 2 reviewer may also escalate. If unsure, send it to red-keep. Also mandatory when the change adds or widens an authority or touches the reserved list. Evidence: PASS id naming the sha.
4. APPROVE + MERGE [label: fleet-approver] (goldcloaks, Tier 1; kingsguard when goldcloaks is the author, C6). The merge refuses without a red-keep PASS id when the diff touches FLEET.md rule 4 or S1-S8, any class 'Not covered' line, hooks, settings or identities. Merge to `fleet` main. Every agent picks it up at its next session start.
CLOSED by the step 4 approver: merged sha + CHANGELOG line.
Not covered: narrowing FLEET rule 4 or removing a the operator rule (the lead, with the operator's word where his rule is touched).
