#!/usr/bin/env bash
# PreToolUse Bash (d): FLEET rule 2, no builds in pods. Logic is kingsguard's c0f9be3a6 (block only), wrapped standalone.
# Always-deny on a command-word match; mentions (grep cargo build) pass; fmt/syntax checks pass. Fails open on parse error.
# NOTE: a guardrail, not a boundary. It misses bash -c "cargo build", time/env cargo build, cargo +nightly build, (cargo build), | xargs cargo check; it blocks make -n. Do not treat it as enforcement (ravens F2).
set -u
in="$(cat)"
bc="$(printf '%s' "$in" | jq -r 'select(.tool_name=="Bash") | .tool_input.command // empty' 2>/dev/null)" || exit 0
[ -n "$bc" ] || exit 0
if printf '%s' "$bc" | grep -qE '(^|[;&|]|&&|\|\|)[[:space:]]*(sudo[[:space:]]+)?((cargo|go)[[:space:]]+(build|test|check|clippy|run|install|bench|vet|doc)|cargo-clippy|clippy-driver|rustc|gcc|g\+\+|cc|make)([[:space:]]|$)'; then
  jq -n '{hookSpecificOutput:{hookEventName:"PreToolUse",permissionDecision:"deny",permissionDecisionReason:"FLEET v1 rule 2: no builds in pods. Builds, tests, clippy and type checks go to the build service. Only formatting and syntax checks run here."}}'
fi
exit 0
