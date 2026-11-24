"""plasma-agent: a plain tool-loop agent on the Claude API that takes its work from the bus.

Modules:
  spend    token and dollar ledger with hard stops (checked before every API call)
  pricing  per-model prices (USD per million tokens)
  bus      minimal client for the local bus helper's MCP socket
  tools    workspace tools the model may call (confined to one directory)
  loop     the turn loop: budget checks, caching, tool execution
"""
__version__ = "0.1.0"
