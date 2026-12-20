# Deploying the read-only console to `plasma-core-dev`

Files only. **Nothing here has been applied**, and the agent that wrote it applies nothing to the
cluster: the cluster administrator owns cluster changes. Images build on a node, never in an agent pod.

What the console is: a proxy that holds one auditor identity, issues exactly three read ops
(`ledger_get`, `registry_get`, `verify`), and serves the browser raw signed entries plus a
`verify.wasm` built from this repository's own `plasma-core-proto`, so **verification happens
client-side under pinned keys**. It renders metadata only; `tests/metadata_only.rs` is the
tripwire that keeps a body-shaped field out of a view.

## Exposure, and the accepted risk

v0 is reachable on the **LAN and over the operator's VPN only**, with **no additional sign-in**, and is
**read-only and metadata-only**. This is an accepted risk, recorded here as one: it matches how
the cluster's other admin web tools are already exposed on this cluster, and it is the operator's
decision, not an inference from the code.

The follow-up is named rather than left implicit: real authentication means **oauth2-proxy in
front of this Service, against the operator's identity provider**, which is how a host here becomes
genuinely authenticated. v0 deliberately does **not** invent an auth mechanism — the console
binary has none, and the only cluster-wide Istio `AuthorizationPolicy` is a DENY, so anything
improvised would be a new security surface decided by an agent rather than by the operator.
What v0 does have is a narrowing, not an auth mechanism: `45-authorizationpolicy.yaml` refuses
the console hosts at the ingress gateway to any source outside `OPERATOR_CIDR` (S4b review).

The DNS record for `example.com` is **DNS-only** → `192.0.2.240` (the
`istio-ingressgateway` LoadBalancer IP, as read live). **Never proxied**: a proxying CDN
terminates TLS at the CDN and would publish a LAN-only console to the internet.

## Hosts (A-084)

| host | state |
|---|---|
| `console.example.com` | **primary.** Needs `35-gateway-example.yaml` and its cert Secret. |
| `console.example.net` | **temporary mirror.** Works today under the existing `wildcard-example-net-tls`. Expected to be removed once the primary serves. |

Both are in the VirtualService, as decided. The mirror exists so the console is reachable before
the new certificate is issued; it is not a second permanent name.

## Step 0 — the two values this repo cannot supply

The console verifies against **pinned** keys, and nobody in this repository has the cluster bus's
pins. They go in a ConfigMap, and the pod will not start without it (fail closed, principle 5):

```sh
kubectl -n plasma-core-dev create configmap plasma-core-console-pins \
  --from-literal=ledger-pk.hex=<the bus's ledger public key, 64 hex chars> \
  --from-literal=checkpoint-key='<name>+<id>+<base64>'
```

`--ledger-pk` is given as a **path** into that ConfigMap; `--checkpoint-key` has no file form, so
it arrives as an environment variable and Kubernetes expands it in `args`.

**No `--witness-key`, on purpose.** No witness is deployed on this bus (**D63**), so finality is
UNREACHABLE and the console shows checkpoints as **amber UNWITNESSED**. That is the honest
display of the truth. Pinning a key that is not actually witnessing would turn an honest amber
into a false green, which is worse than an abort.

## Apply order

1. **Build and push the image on a node**, then pin:
   ```sh
   docker build -f console/deploy/Dockerfile -t 192.0.2.10:5000/plasma-core/console:0.1.0 .
   docker push 192.0.2.10:5000/plasma-core/console:0.1.0      # record the digest it prints
   echo CONSOLE_DIGEST=sha256:… > console/deploy/digests.env
   echo OPERATOR_CIDR=<the block you reach the gateway from, /8 to /32> >> console/deploy/digests.env
   console/deploy/pin.sh console/deploy/digests.env out/
   ```
   Two agent pods were OOMKilled building this workspace at a 4Gi limit on 2026-11-11. Build on a
   node.
2. **The identity, generated inside the cluster:**
   ```sh
   CONSOLE_DIGEST=sha256:… console/deploy/identity.sh
   ```
   Creates `secret/plasma-core-console-identity` **only if absent**, then runs a Job in the console
   image that mints `enrol/console.request.cbor`. **Commit that file.** The master never leaves
   the cluster: it is not in git, not in a ConfigMap, and never in argv (argv is visible in `ps`).
3. **Enrol it, within 24 hours:**
   ```sh
   deploy/cluster-poc/enrol.sh console
   ```
   Read the exit code the way `enrol.sh` documents it: `NO CHANGE` is a successful re-run;
   `SMOKE FAIL` is a **refusal**, and a different key under the same name is a rotate or a
   recover, never an enrol — **do not retry blindly**.
   If more than 24h has passed, re-run `identity.sh`: it mints a new **request** from the **same**
   master. The PoP binds `ts`, so a stale request cannot be re-dated.
4. **Add `console` to the declared auditor list and converge it.** `ledger_get` is
   auditors-only, so without this the console authenticates and then reads nothing.
   ```sh
   echo console >> deploy/cluster-poc/auditors     # with a line saying why, as the file does
   deploy/cluster-poc/auditors.sh --dry-run        # read the diff first
   deploy/cluster-poc/auditors.sh
   ```
   **Do not hand-patch the ConfigMap key**, and do not write a manifest for it:
   `auditors` is one of eight keys in the generated `plasma-core-bus-bootstrap`, and an apply of
   a partial ConfigMap prunes the other seven, which is a dead bus (`auditors.sh`, 2274fe9).
   The script merge-patches the one key and **rolls the bus by deleting the pod** — Spin
   variables resolve once at instance start, so until that roll a running bus cannot see the
   change. A re-run against a correct bus prints NO CHANGE.
5. `kubectl apply -f out/10-networkpolicy.yaml -f out/20-expected-roster.yaml -f out/30-console.yaml -f out/40-virtualservice.yaml -f out/45-authorizationpolicy.yaml`
   `20-expected-roster` is the roster the console compares against; without it `/api/expected`
   is empty. `45-authorizationpolicy` limits the console hosts to `OPERATOR_CIDR` at the ingress
   gateway. It matches the direct peer (`notIpBlocks`), never X-Forwarded-For, so a client cannot
   talk its way past it with a header. Before applying, read the peer address the gateway logs
   for one of your requests: a wrong block answers 403 to everyone (it fails closed, and only for
   the console), and a peer that is a proxy means the block cannot tell the operator apart, so
   stop and ask rather than set it.
6. **`35-gateway-example.yaml` only once `Secret/console-example-tls` exists in
   `istio-system`.** Applying the VirtualService first is safe: a VirtualService naming a Gateway
   that does not exist leaves that host unrouted and the mirror keeps working.

## Things that will cost someone an afternoon

**A refused read is a WRITE.** `/api/health` is implemented as `ledger_get(0, 1)`. `ledger_get` is
auditors-only and **a denial appends an `acl_denied` entry to the ledger**. A readiness probe on
`/api/health` before step 4 would write roughly **8,600 deny entries a day** into the very ledger
this console exists to display. **The probes therefore hit `/`**, which is static and touches no
bus. This is the same trap that got the `txn_state` view dropped: a refusal appends.

**Three NetworkPolicies, not two.** Allowing the console *out* to the bus does nothing unless the
bus allows the console *in*. The third policy selects the **bus**. Missing it fails as a connect
timeout with nothing naming a policy — it reads as a bus fault, and it cost the POC two runs.
DNS is **already** granted namespace-wide by `allow-dns-egress` (podSelector `{}`), so it is
deliberately not repeated here.

**A separate Gateway, not a server block on `example-gateway`.** That object currently serves only
`*.example.net` and programs the front door for every other host the cluster serves. A missing or malformed
new certificate must not be a defect in *that* object.

**`kubectl get gateways` lies here.** It resolves to the Kubernetes Gateway API CRD and reports
"No resources found". Istio's objects need the group:
`kubectl get gateways.networking.istio.io -A`.

**The default listen address is `127.0.0.1:8088`**, which inside a pod is unreachable. The
manifest states `0.0.0.0:8088` explicitly, because nothing in the image is a default.

**The identity Job must not wear the console's name label.** `app.kubernetes.io/name:
plasma-core-console` is the console Service's selector; a Job pod wearing it would be sent browser
traffic for as long as it lived. It uses `plasma-core-console-identity`.

**A missing `--identity` file used to be reported as "not hex"**, because `hex32` falls back to
reading its argument as a literal — so a Secret that failed to mount sent you looking at the
value instead of at the mount. Fixed in this bundle's commit, with a test
(`a_missing_identity_file_names_the_mount_not_the_hex`).

## What `plasma-core-console enrol-request` is, and why it had to exist

The console identity is a 32-byte **master** (`seeds_from_master`). Before this there was no way
to turn a master into an `enrol/<subject>.request.cbor`:

- `plasma-core-sidecar enrol request` writes the file, but reads a sidecar *home* of two independently
  generated seeds — there is no master to hand it.
- `plasma-core-checkpoint show` is master-based, but only **prints** the material as text.
- The admin side, `plasma-core-smoke enrol --request FILE`, needs the **file**.

So the binary that holds the master mints its own request. It builds `EnrolRequest` from
`plasma-core-client` rather than a CBOR map of its own, because that type is the one codec shared with
the tool that signs the entry, and two hand-written maps in two crates are two chances for a
field name to drift. Concretely: a request carries **ten** fields, not the nine D69 first
enumerated — there is a `v: 1` version tag (corrected after a QA decode of
all seven committed requests). A hand-written map here would have shipped nine. It prints public
halves only; the tests assert that neither the master nor its derived signing seed appears in the
file or in the output.

## Verifying it from outside, once applied

```sh
kubectl -n plasma-core-dev get deploy plasma-core-console   # ready 1/1, observedGeneration == generation
kubectl -n plasma-core-dev get pods -l app.kubernetes.io/name=plasma-core-console   # Ready, 0 restarts
curl -sS https://console.example.net/api/health   # bus "ok", a ledger_size
```

A green console shows **13 kinds at most 11 of which are live** (`failover` and `checkin` are
defined but never emitted, **D40**), `ts` in **seconds** since epoch, a first chain link reported
as "not checked" when a page starts mid-ledger (`prev` is all-zero exactly at `i == 0`), and
checkpoints as **amber UNWITNESSED**. None of those are defects.
