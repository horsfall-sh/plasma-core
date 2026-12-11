#!/usr/bin/env bash
# Locates this pod's mail-wait hook (path differs per pod) and execs it, so base.json needs no per-pod path.
# Registered at Stop only (re-arms each turn). If no hook is found it FAILS LOUD: a visible line and exit 1
# (non-zero, not 2, so a missing hook shows as a hook error and does not wake the session into a loop).
for d in "$HOME/tools" "$HOME/work" "$HOME/agent-tools" "$HOME/.cache" "$HOME/.local/share"; do
  p="$d/mail-wait/mail-wait-hook.sh"
  [ -x "$p" ] && exec "$p" "$@"
done
echo "FLEET-MAILWAIT-MISSING: no executable mail-wait/mail-wait-hook.sh under \$HOME/{tools,work,agent-tools,.cache,.local/share}; this pod gets NO bus wake-ups until one is installed" >&2
exit 1
