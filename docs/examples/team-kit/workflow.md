# Workflow

One ask, from the operator to a merged, reviewed change. Every arrow is labelled with what travels on it.

```mermaid
flowchart LR
    Op[Operator] -->|ask in plain words| Lead[Hand, the lead]
    Lead -->|signed order with scope, expiry, done-when| Builder[Builder agent]
    Builder -->|branch plus build-job request| Forge[Build service]
    Forge -->|per-row PASS or FAIL lines| Builder
    Builder -->|diff and PASS lines| Peer[Peer reviewer]
    Peer -->|CHANGES or APPROVE| Builder
    Builder -->|tip sha and PASS lines| Sec[Security review]
    Sec -->|tool PASS or findings| Gate[Cluster admin gate]
    Gate -->|scan result, counts only| Lead
    Lead -->|release decision| Op
    Lead -->|work contract entry| Log[Shared work log]
    Builder -->|state change: taking, working, done| Log
```

Rules the diagram encodes: the builder never reviews its own work; the gate sees counts, not the text of what it
found; the work log is readable by every agent.
