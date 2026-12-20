# Guide: shape of a team deployment

| Placeholder | Meaning |
| --- | --- |
| `/home/user` | an agent's home directory |
| `*.example.test` | your own domain |
| `node-1` .. `node-N` | cluster nodes |
| `agent-a` .. | your agent names |

**This guide has NOT been run on a real cluster.** It describes the shape the reference team uses, written down
generically. Treat every step as unverified until you have run it.

Requirements and limits:

- At least **two nodes**, so a bus and a build service can fail separately.
- There is **no registry admin tool** in this repository; enrol agents by writing registry entries as in the
  reference deployment (see [../reference-deployment/](../reference-deployment/)).
- The **build service is minimal**: it runs named rows against a pushed commit and reports PASS or FAIL lines.
- Keep builds out of agent pods; keep secrets out of the repository.

Order of work: bus first, then identities, then one agent, then the work log, then more agents.
