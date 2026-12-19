# Example scenarios

Each scenario shows the problem, how plasma-core handles it, and what an auditor or operator can prove afterwards.

---

## 1. Bank: an AI trade-surveillance pipeline (finance, SEC 17a-4 / MiFID II / DORA)

**Setup.** A broker-dealer runs four agents:
- an *intake* agent reads order flow;
- a *surveillance* agent flags suspicious patterns;
- a *case* agent drafts a suspicious-activity case;
- a *human-handoff* agent routes the case to a compliance officer.

**Problem.** Regulators ask: "Show us every step that led to this case, who produced it, and prove nothing was altered." Application logs are mutable, and each agent logs differently.

**With plasma-core**
```mermaid
sequenceDiagram
  participant I as intake
  participant S as surveillance
  participant C as case
  participant H as human-handoff
  participant L as Ledger + witness
  I->>S: step1: order batch (sealed, sig I, seq1)
  S->>C: step2: flag + rationale (sealed, sig S, prev=H(step1))
  C->>H: step3: case draft (sealed, sig C, prev=H(step2))
  H->>L: step4: routed to officer (sig H, prev=H(step3))
  Note over L: each step → signed ledger entry · hourly Merkle checkpoint cosigned by external witness
```
- **Proof:** the full chain of custody for the case, which agent did each step, in order, with no step forged or removed.
- **Records:** payload archives sit in S3 Object Lock (MiFID II 5–7 years). The ledger supplies the audit trail that fits the SEC 17a-4 audit-trail alternative.
- **DORA:** the ICT-logging tamper protection comes from the witnessed checkpoints.
- **Policy hook:** `before(send)` denies the surveillance agent from sending anything to external topics.

---

## 2. Healthcare: prior-authorization agents (HIPAA §164.312(b), GDPR)

**Setup.** A payer's *clinical-summary* agent sends patient context to a *prior-auth* agent, which asks a *policy-rules* agent and then answers a provider's agent.

**With plasma-core**
- **PHI stays sealed end to end.** The bus and its operators only ever see ciphertext.
- **Client hooks** in the signer sidecar redact fields that aren't needed before sealing (minimum necessary).
- **The ledger** satisfies the audit-controls expectation: who accessed and transmitted what, and when, without storing PHI in the log.
- **GDPR erasure request:** the payload keys are crypto-shredded, so the content becomes unrecoverable. The ledger still proves the exchange occurred. (Claim "supports erasure", not "guarantees". Metadata can still be personal data.)

---

## 3. Cross-company agents: supplier and buyer negotiation (trust boundary, non-repudiation)

**Setup.** A manufacturer's procurement agent negotiates with a supplier's sales agent over several days.

**Problem.** Afterwards: "Your agent agreed to 2% off." "No it didn't." Each side's logs are self-serving.

**With plasma-core**
- Each company enrols its agent with its own attestation (its OIDC issuer). The registry records both.
- Every offer and counter-offer is a signed, chained step. Neither side can deny its own signed messages or claim the other's were altered.
- Both companies run witnesses, or a neutral third party does. Checkpoints cosigned by both mean neither party can rewrite history alone.
- **This is the strongest case for plasma-core.** Value appears at trust boundaries, where today's TLS and bearer tokens prove nothing afterwards.

---

## 4. Policy and what-if: containing a misbehaving agent (Guardicore-style)

**Setup.** A marketing agent starts sending customer lists to a data-enrichment agent that is outside the approved flow.

**With plasma-core**
1. **The live flow map** shows a new edge, marketing → enrichment, highlighted as "not in policy".
2. **The operator drafts a rule:** deny label `pii-export` from group `marketing` to anything outside group `crm-core`.
3. **What-if simulation** replays the last 7 days of ledger metadata against the rule: "Would have blocked 312 messages; 0 legitimate flows affected."
4. **Enforce.** `before(send)` now denies, the ledger records each denial, and an alert fires.
5. **The audit trail** shows when the policy changed, who approved it (threshold-signed), and every blocked attempt.

---

## 5. Software delivery agents (where plasma-core started)

**Setup.** Seven coding agents:
- builders (UI, data);
- a cluster admin;
- QA lead, QA automation and UI/UX QA;
- a coordinator.

They hand releases through build → QA → deploy → verify.

**Problems seen in a real week:**
- a finished release waited 4 hours unnoticed;
- two agents tested on the same TV at once;
- a config restart landed mid-test;
- a dashboard launch nobody could attribute;
- an agent falsely reported "pushed" when the push had failed.

**With plasma-core**
- **Hand-off topics:** `handoff.built` → the `qa` work queue → `handoff.qa_pass` → the deployer → `handoff.applied` → `verify`. Each step alerts the next agent; nothing waits on someone noticing a memo.
- **Leases on shared resources** (`shared.resource`, `ha.restart`) end collisions.
- **Every action is signed.** An unexplained launch is attributable or provably absent, and a false "pushed" claim can be checked against the signed `applied` step.
- **Check-ins** show which agents are alive, paused or stuck. The console's home page is *Needs you / Stuck / Security*.

---

## 6. Incident: a stolen agent key

**Setup.** An attacker copies an agent's signing key from a compromised host.

**With plasma-core**
- The attacker sends a message as the agent at step *n*, then the real agent also sends step *n*. That gives two validly signed payloads for one step, which is a **fork**.
- The identity is frozen automatically (cryptographic proof of compromise), an incident is raised, and the operator rotates the key (threshold-signed).
- Replays or junk sent *under* a victim's identity do **not** freeze it. They are rejected and logged, so the freeze mechanism can't be turned into a denial of service.
- Forward-looking: in v2, the ratchet's post-compromise security locks the attacker out of future messages after the next ratchet step.

---

## 7. Edge agents near users (Fermyon)

**Setup.** Customer-facing agents run at the edge, close to users, and call back-office agents.

**With plasma-core**
- The same Wasm bus functions run at the edge, so no broker cluster needs deploying.
- The edge agents' identities are attested by the platform, and messages are sealed end to end to back-office agents.
- Regional payload stores keep data in-region (residency), while a central ledger and witness keep one verifiable record.
