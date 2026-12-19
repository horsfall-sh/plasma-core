#!/usr/bin/env bash
# drift-facts — deterministic, READ-ONLY snapshot of live cluster facts that docs
# and memories commonly assert (AUTOLEARN §8.1). JSON on stdout. kubectl get only.
set -uo pipefail
command -v kubectl >/dev/null || { echo '{"error":"kubectl missing"}'; exit 0; }
nodes=$(kubectl get nodes -o json 2>/dev/null | jq -c '[.items[] | {name:.metadata.name, kernel:.status.nodeInfo.kernelVersion, kubelet:.status.nodeInfo.kubeletVersion, ready:([.status.conditions[]|select(.type=="Ready")][0].status), mem:.status.capacity.memory, cpu:.status.capacity.cpu}]')
# Placement of the workloads docs talk about. Running pods only.
pods=$(kubectl get pods -A -o json 2>/dev/null | jq -c '[.items[] | select(.status.phase=="Running")
  | select(.metadata.namespace as $n | ["claude-memory","team","example-agent","istio-system","apps","registry","longhorn-system"] | index($n))
  | {ns:.metadata.namespace, app:(.metadata.labels.app // .metadata.labels["app.kubernetes.io/name"] // ((.metadata.ownerReferences[0].name // .metadata.name) | sub("-[a-z0-9]{8,10}$";""))), node:.spec.nodeName, images:[.spec.containers[].image]}]
  | group_by(.ns + "/" + .app) | map({workload:(.[0].ns + "/" + .[0].app), nodes:([.[].node]|unique), replicas:length, images:([.[].images[]]|unique)})')
deps=$(kubectl get deploy -A -o json 2>/dev/null | jq -c '[.items[] | select(.metadata.namespace as $n | ["claude-memory","team","example-agent"] | index($n)) | {name:(.metadata.namespace+"/"+.metadata.name), desired:.spec.replicas, ready:(.status.readyReplicas//0), nodeSelector:(.spec.template.spec.nodeSelector//null), affinity:(.spec.template.spec.affinity!=null)}]')
jq -n --argjson n "${nodes:-[]}" --argjson p "${pods:-[]}" --argjson d "${deps:-[]}" \
  '{collected_at:(now|todate), nodes:$n, workloads:$p, deployments:$d}'
