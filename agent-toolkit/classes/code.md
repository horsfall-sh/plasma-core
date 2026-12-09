# Class: code (v1 draft)
Pre-authorizes this chain under one order id:
1. BUILD [label: builder] (builder named in the order). The order carries `Governing ADR: <id>` or `none: <why>`. Work on a feature branch; push it (S2); submit to the build service. Evidence: sha + green build-job line.
2. PEER REVIEW [label: peer-reviewer] (a non-author builder, W-16). Read the delta at that sha. Evidence: REVIEW id naming the sha (APPROVE or findings; findings go back to step 1).
3. SECURITY SET [label: security] (red-keep). Mandatory when the delta touches crypto, auth, Secrets, identity, NetworkPolicy, VAP, the build-service ALLOWLIST, stop-file/release/key-intake code, hooks or settings, or exposure. The step 2 reviewer may also escalate. If unsure, send it to red-keep. Evidence: PASS id naming the sha.
4. MERGE [label: builder] (builder, S3). Merge to integration/<lane>. A lane that feeds a signed release or the live gate still needs red-keep's PASS on the exact sha before deploy or signing.
5. QA [label: qa] (goldcloaks). Run on the batch RC sha. Evidence: QA accept id naming the RC sha.
6. FILE [label: filer] (builder, S1). Send a FILE to maesters with what changed, why, and the sha. Evidence: FILE receipt.
CLOSED by the builder: RC sha, REVIEW/PASS/QA ids, FILE receipt, and the order text run through `python3 tools/adr-validate.py --cites <order-file>` with no warning, or a `Governing ADR: none: <why>` line (which needs no id).
Not covered: promotion to main, any apply, anything in FLEET rule 4.
