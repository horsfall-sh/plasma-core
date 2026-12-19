# Contract classes (v1, W-17; APPROVED red-keep c293c8ec on text @d94f318f; any edit voids it)

An order names a class (`--class <name>`). The class pre-authorizes every step below, for the owner named by role, under the order's id until the order expires. Each step owner hands straight to the next one, quoting the order id (FLEET S6). No the lead hop is needed between steps.

## Rules for every class
1. FLEET rule 4 beats every class. A step that would reach a reserved action stops and asks the lead on the bus, quoting the order id. The operator's signed approval stays where the rules require it.
   A class is never the lead AUTHORITY order that rule 4 requires. A reserved action, including every tier 2 apply, needs an order that names that action and is addressed to the executor. A gate PASS never travels in a class handoff line; it is only red-keep's direct message to sauron naming the full sha.
2. Each step ends with a handoff line: `STEP <order> <step> DONE | sha or FILE id | evidence | Next: <owner>`. It goes to the next owner with the lead on cc (cc is information, not a gate). `Next:` may name a role as `label:<name>` (see labels.yaml); the resolver (bus_route) picks one executor, and a reserved label is never routed.
3. A step that fails goes back to the step that produced the input, with the finding. It never skips forward.
4. A PASS names a sha. A moved sha voids every PASS and REVIEW on it; the step is redone on the new sha, and a PASS needs a new direct id (FLEET rule 5).
5. The last owner posts `CLOSED <order> | <close evidence>`. A close without the class's close evidence is not a close.
6. Stall limits (the delivery reconciler, W-11 D, rings without the Mac): a step idle 4 h rings its owner; 8 h rings the role backup; 24 h goes to the lead as needs-ruling.
7. Roles map to agents in `agents/*/IDENTITY.md` (Owns and Approves). The order may name a specific agent for a step; otherwise the role's owner takes it. No order may name the author of a sha as its reviewer, approver or applier.

## Classes
| File | Use for | Closes on |
|---|---|---|
| code.md | a code change that merges but does not deploy | RC sha + PASS ids + QA accept + FILE receipt |
| deliver.md | a change that must reach LIVE | deployed sha + health check + post-deploy QA |
| research.md | a question answered from sources | FILE receipt |
| analysis.md | data or evidence turned into findings and a next action | FILE receipt + findings order id |
| fleet-change.md | a change to this repo (rules, hooks, identities, classes) | merged sha + CHANGELOG line |
