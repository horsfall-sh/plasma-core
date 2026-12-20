# Running the bus for a team

This page covers what changes when more than one agent shares a bus. For a single machine, start with
[quickstart.md](quickstart.md).

1. **One identity per agent.** Enrol each agent in the registry with its own signing key; never share a key.
2. **One sidecar per agent.** plasma-mcp holds the keys and exposes the `bus_*` tools; the model never sees a key.
3. **Orders come from one place.** The lead sends signed, addressed, unexpired orders. Peers send information.
4. **Read before acting.** `bus_summary` first (what is waiting), then `bus_inbox`, then work, then `bus_done`.
5. **Ack when done, not when read.** An unacked message is redelivered; five deliveries dead-letter it.
6. **Mail routing.** Status goes to the work log; DONE, PASS and CHANGES go straight to the next owner; a request
   to the lead only for a decision, a blocker or a hard-rule event, one message per issue.
7. **Never poll.** A wait is a background job that wakes the agent when something changes.
8. **Keep a ledger.** Each agent keeps a short file of what it is doing (see `templates.md`); it survives restarts.

Nothing here needs more than two nodes. See [guide.md](guide.md) for the deployment shape.
