# Class: deliver (v1 draft)
Steps 1-6 of class code, then:
7. APPROVE (per W-10). The tier is named in the order; a step may only raise it, never lower it. The builder never picks the tier. Tier 1 (reversible; example-agent and in-house git): goldcloaks or kingsguard, never the builder. Tier 2 (privileges, identity, exposure, storage, rewrites): red-keep review, then sauron GO/NO-GO on red-keep's DIRECT PASS id naming the full sha.
8. APPLY. Tier 1: the approver's applier per W-10. Tier 2: sauron only, on a the lead order naming the apply and addressed to sauron, plus red-keep's DIRECT PASS id naming the full sha. Nothing at tier 2 auto-applies, and a rollback of a tier 2 object is tier 2. Evidence: deployed sha read from the cluster.
9. POST-DEPLOY CHECK (goldcloaks). Health check + the order's Done-when check on the live system. Evidence: check id.
CLOSED by the applier: the code-class ADR check (order text through `adr-validate.py --cites`, no warning, or a `Governing ADR: none: <why>` line), deployed sha, health line, post-deploy check id. The reconciler re-samples LIVE health daily; a failure reopens the contract as needs-ruling to the lead. It never starts a rollback or re-apply by itself.
Not covered: hard-rule items (the operator), money, irreversible external actions, signed releases and key intake, anything in FLEET rule 4.
