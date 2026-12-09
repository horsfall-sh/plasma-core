#!/usr/bin/env bash
# Locates this pod's mail-wait hook (path differs per pod) and execs it, so base.json needs no per-pod path.
for p in "$HOME/tools/mail-wait/mail-wait-hook.sh" "$HOME/.local/share/mail-wait/mail-wait-hook.sh"; do
  [ -x "$p" ] && exec "$p" "$@"
done
echo "fleet mail-wait.sh: no mail-wait-hook.sh found under \$HOME/tools or \$HOME/.local/share" >&2
exit 0
