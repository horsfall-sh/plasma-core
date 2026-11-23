#!/usr/bin/env bash
# Generate the console's identity INSIDE the cluster and mint its enrol request.
#
#   console/deploy/identity.sh                       # mint (or re-mint) the request
#   CONSOLE_DIGEST=sha256:… console/deploy/identity.sh
#
# Run this from a node, like enrol.sh: it needs the registry image and `kubectl`, not a browser.
#
# WHAT IT DOES, AND WHY IN THIS ORDER
#   1. If the Secret `plasma-core-console-identity` does not exist, generate a 32-byte master from
#      /dev/urandom and create it. IF IT DOES EXIST, THE MASTER IS LEFT ALONE.
#   2. Run a Job in the console image that reads the mounted Secret and writes the enrol request.
#   3. Pull the request out of the Job's log and write enrol/console.request.cbor.
#
# STEP 1 IS CONDITIONAL ON PURPOSE AND IT IS THE WHOLE POINT OF SPLITTING THE TWO.
# The admin side (`plasma-core-smoke enrol`) accepts a request up to 24h old by default, and the PoP
# binds `ts`, so a stale request cannot be re-dated -- it has to be re-made. If re-making it also
# re-made the master, a re-run a day later would present a DIFFERENT KEY UNDER THE SAME NAME,
# which is a rotate or a recover, never an enrol: `plasma-core-smoke enrol` refuses it, and refusing is
# the correct behaviour. So re-running this script mints a new REQUEST from the SAME master, as
# often as needed, and is a no-op on the identity itself.
#
# The master is written with umask 077, handed to kubectl as a FILE (never argv -- argv is visible
# in `ps`), and removed. That temp file is the one moment it is on a node's disk; from then on it
# lives only in the Secret and in the console pod's mount. It is never printed, never committed,
# and never put in a ConfigMap. The request is public by construction: public keys, their kids, a
# one-byte attestation stand-in, a timestamp and a PoP.
set -euo pipefail
cd "$(dirname "$0")/../.."
NS=plasma-core-dev
SUBJECT=console
BUS_ID="${BUS_ID:-plasma-core-dev}"
SECRET=plasma-core-console-identity
JOB="plasma-core-console-identity"
REQ="enrol/${SUBJECT}.request.cbor"

DIGEST="${CONSOLE_DIGEST:-}"
if [ -z "$DIGEST" ]; then
  echo "CONSOLE_DIGEST is required: the sha256 digest the console image build pushed." >&2
  echo "A tag would make this unreproducible, and this step decides an identity." >&2
  exit 2
fi
case "$DIGEST" in
  sha256:[0-9a-f]*) [ ${#DIGEST} -eq 71 ] || { echo "not a sha256 digest: $DIGEST" >&2; exit 2; } ;;
  *) echo "not a sha256 digest: $DIGEST" >&2; exit 2 ;;
esac
IMAGE="192.0.2.10:5000/plasma-core/console@${DIGEST}"

# ---- 1. the master, only if it is not already there ------------------------------------------
if kubectl -n "$NS" get secret "$SECRET" >/dev/null 2>&1; then
  echo "=== identity: secret/$SECRET already exists -- the master is NOT regenerated"
else
  echo "=== identity: generating a new 32-byte master into secret/$SECRET"
  umask 077
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  # 32 bytes of /dev/urandom as 64 lower-case hex characters, newline-terminated (the reader
  # trims it). `od` rather than `xxd`: coreutils is in the slim image and vim-common is not.
  head -c 32 /dev/urandom | od -An -vtx1 | tr -d ' \n' > "$tmp/master.hex"
  printf '\n' >> "$tmp/master.hex"
  n=$(tr -d '\n' < "$tmp/master.hex" | wc -c)
  [ "$n" -eq 64 ] || { echo "generated $n hex chars, expected 64 -- refusing" >&2; exit 1; }
  kubectl -n "$NS" create secret generic "$SECRET" --from-file=master.hex="$tmp/master.hex"
  rm -rf "$tmp"; trap - EXIT
  echo "    created (64 hex chars; the value was not printed and is not in git)"
fi

# ---- 2. the request, in a Job that mounts the Secret -----------------------------------------
# The Job needs no network at all: `enrol-request` is pure local computation, so the namespace's
# `default-deny-all` is no obstacle and no policy is added for it.
#
# NOTE THE LABEL. The Job pod must NOT carry `app.kubernetes.io/name: plasma-core-console`: that is
# the console Service's selector, and a Job pod wearing it would be routed browser traffic for as
# long as it existed, as well as being picked up by the console's NetworkPolicies.
kubectl -n "$NS" delete job "$JOB" --ignore-not-found --wait=true >/dev/null
kubectl apply -f - >/dev/null <<YAML
apiVersion: batch/v1
kind: Job
metadata:
  name: ${JOB}
  namespace: ${NS}
  labels:
    app.kubernetes.io/name: plasma-core-console-identity
    app.kubernetes.io/part-of: plasma-core
spec:
  backoffLimit: 0
  template:
    metadata:
      labels:
        app.kubernetes.io/name: plasma-core-console-identity
        app.kubernetes.io/part-of: plasma-core
    spec:
      restartPolicy: Never
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        runAsGroup: 65532
        # fsGroup is REQUIRED, as in 30-console.yaml: a Secret volume's files are owned by root, so
        # without it uid 65532 cannot read master.hex. kubelet sets the volume's group to 65532,
        # and the 0440 below lets that group read it.
        fsGroup: 65532
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: mint
          image: ${IMAGE}
          command: ["/bin/sh", "-c"]
          # The human-readable summary goes to stderr; stdout carries only the base64 request
          # between two markers, so the script can lift it out of a merged log without parsing
          # prose. Writing raw CBOR to stdout would corrupt it against those same lines.
          args:
            - |
              set -e
              plasma-core-console enrol-request --bus-id "${BUS_ID}" --name "${SUBJECT}" --identity /secrets/console/master.hex --out /work/request.cbor >&2
              echo "-----BEGIN PLASMA CORE ENROL REQUEST-----"
              base64 -w0 /work/request.cbor
              echo
              echo "-----END PLASMA CORE ENROL REQUEST-----"
          securityContext:
            readOnlyRootFilesystem: true
            allowPrivilegeEscalation: false
            capabilities:
              drop: [ALL]
          resources:
            requests: { cpu: 10m, memory: 32Mi }
            limits: { memory: 128Mi }
          volumeMounts:
            - name: identity
              mountPath: /secrets/console
              readOnly: true
            - name: work
              mountPath: /work
      volumes:
        - name: identity
          secret:
            secretName: ${SECRET}
            defaultMode: 0440
        - name: work
          emptyDir: {}
YAML
echo "=== identity: waiting for job/$JOB"
kubectl -n "$NS" wait --for=condition=complete --timeout=120s "job/$JOB" >/dev/null 2>&1 || {
  echo "the job did not complete. Its own output follows; the master was NOT changed." >&2
  kubectl -n "$NS" logs "job/$JOB" --tail=40 >&2 || true
  exit 1
}

# ---- 3. the request, out of the log and into the repo ----------------------------------------
log=$(kubectl -n "$NS" logs "job/$JOB")
b64=$(printf '%s\n' "$log" \
  | sed -n '/-----BEGIN PLASMA CORE ENROL REQUEST-----/,/-----END PLASMA CORE ENROL REQUEST-----/p' \
  | sed '1d;$d' | tr -d '\n')
[ -n "$b64" ] || { echo "no request in the job log -- refusing to write $REQ" >&2; exit 1; }
mkdir -p enrol
printf '%s' "$b64" | base64 -d > "$REQ"
# The tool's own summary (subject, bus_id, ts, both kids), without the base64 block.
printf '%s\n' "$log" | grep -vE '^-----|^[A-Za-z0-9+/=]{64,}$' | sed 's/^/    /'
echo "=== wrote $REQ"
echo "    $(stat -c %s "$REQ") bytes  sha256 $(sha256sum "$REQ" | cut -d' ' -f1)"
echo "Next: commit it, then \`deploy/cluster-poc/enrol.sh ${SUBJECT}\` within 24h, then add"
echo "\`${SUBJECT}\` to the bus's \`auditors\` variable -- without that, ledger_get is DENIED and"
echo "every denial APPENDS an acl_denied entry to the ledger."
