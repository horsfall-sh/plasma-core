#!/usr/bin/env bash
# PreToolUse Bash (d): FLEET rule 2, no builds in pods. Logic is kingsguard's c0f9be3a6 (block only), wrapped standalone.
# Always-deny on a command-word match; mentions (grep cargo build) pass; fmt/syntax checks pass. Fails open on parse error.
# NOTE: a guardrail, not a boundary (ravens F2). F2 hardening covers bash -c, time/env/nice/xargs prefixes, cargo +toolchain, (cargo build), absolute paths. F2b adds shell keywords (then/do/else/elif/if/while/until/!/{) and options with a separate argument (sudo -u bob). Still misses: eval, variables ($C build), scripts that call cargo, aliases. It still blocks make -n.
set -u
in="$(cat)"
bc="$(printf '%s' "$in" | jq -r 'select(.tool_name=="Bash") | .tool_input.command // empty' 2>/dev/null)" || exit 0
[ -n "$bc" ] || exit 0
# Command position: start, ; & | ( ` $( or a shell -c string. Optional wrappers: sudo/time/nice/ionice/exec/command/env/xargs/nohup/timeout
# (with flags, numbers, VAR=val), an absolute path to the tool, and cargo +toolchain.
SEP='(^|[;&|(`]|\$\()[[:space:]]*'
WRAP='((sudo|time|nice|ionice|exec|command|env|xargs|nohup|timeout)([[:space:]]+(-[^[:space:]]+[[:space:]]+[^-[:space:]][^[:space:]]*|-[^[:space:]]*|[0-9]+[smhd]?|[A-Za-z_][A-Za-z0-9_]*=[^[:space:]]*))*[[:space:]]+|(then|do|else|elif|if|while|until|!|\{)[[:space:]]+|(ba|z|da)?sh[[:space:]]+-[a-z]*c[[:space:]]+["'"'"']?)*'
TOOL='([^[:space:]]*/)?((cargo|go)[[:space:]]+(\+[^[:space:]]+[[:space:]]+)?(build|test|check|clippy|run|install|bench|vet|doc)|cargo-clippy|clippy-driver|rustc|gcc|g\+\+|cc|make)'
if printf '%s' "$bc" | grep -qE "${SEP}${WRAP}${TOOL}([[:space:]]|\$|[\"'\`);]|$)"; then
  jq -n '{hookSpecificOutput:{hookEventName:"PreToolUse",permissionDecision:"deny",permissionDecisionReason:"FLEET v1 rule 2: no builds in pods. Builds, tests, clippy and type checks go to the build service. Only formatting and syntax checks run here."}}'
fi
exit 0
