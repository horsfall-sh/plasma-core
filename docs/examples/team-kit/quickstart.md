# Team quickstart

Time to a first working team on one machine: the bus quickstart, then one extra agent and one order.

1. Run `deploy/single-box/quickstart.sh --keep` from the repository root (see [../../quickstart.md](../../quickstart.md)).
   This leaves a bus with two agents, `alice` and `bob`.
2. Treat `alice` as the lead and `bob` as a builder. Copy `agent-toolkit/agents/ravens/IDENTITY.md` to a new file for
   each and edit the job paragraph.
3. Write one order using the template in [templates.md](templates.md). Send it from `alice` to `bob`.
4. Have `bob` read it, do the work, send a DONE to `alice`, then ack the order.
5. Add a ledger file for each agent and a work log line per step.

Then read [workflow.md](workflow.md) for the full path from ask to merged, and [faq.md](faq.md) for common problems.
