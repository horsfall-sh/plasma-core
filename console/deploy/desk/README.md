# The sign-in desk: deploy package for console slice 0 (tier 2)

This package gives the console its one route, to the sign-in desk, and lets the reader admit
the desk. It is a tier 2 change: the reviewer's PASS on the exact sha, then the cluster admin
applies it on the lead's order. Nothing here is applied by its author.

What the desk does, its sign-in and its limits: `console/plasma-core-desk/README.md`. The design
document behind it is not published with this repository.

## What changes on the cluster

| object | namespace | new or changed | why |
|---|---|---|---|
| ConfigMap `plasma-core-desk-install` (immutable) | `plasma-trial` | new | the list signing key's public half, the list floor, the desk's name |
| ConfigMap `plasma-core-desk-device-list` | `plasma-trial` | new, made in step 4 | the signed device list and its signature: the carrier of the list |
| PersistentVolumeClaim `plasma-core-desk-store` (16Mi) | `plasma-trial` | new | the highest list number accepted; not a secret |
| Service and Deployment `plasma-core-desk` | `plasma-trial` | new | the desk: no Secret, no bus identity, no service account token |
| NetworkPolicy `plasma-core-desk-from-ingressgateway` | `plasma-trial` | new | the desk is reached from the ingress gateway only |
| NetworkPolicy `plasma-core-desk-egress` | `plasma-trial` | new | the desk reaches the reader and DNS, nothing else |
| NetworkPolicy `plasma-core-console-from-desk` | `plasma-trial` | new | **the reader's policy change:** the reader admits the desk |
| AuthorizationPolicy `plasma-core-desk-home-and-tailnet-only` | `istio-system` | new | DENY for the desk's host from outside the two networks |
| VirtualService `plasma-core-desk` | `istio-system` | new | **the route** |

No Secret is made, read or changed. No object of the reader is changed: the reader's
Deployment, Service, identity and pins stay as they are. No route to the internet: the DNS
record of the desk's name must resolve inside the home network and the tailnet only and must
never be proxied by a CDN.

New exposure, stated once: the desk's sign-in page, `/desk/health` and the enrolment route can
be reached by anything on the home network or the tailnet. Everything else needs a sign-in on
a device the signed list names.

**The namespace.** The desk runs in `plasma-trial`, beside the reader `plasma-trial-console`, and
the commands below say so. The manifest files in this folder and their `pin.sh` still carry the
names they were written with, `plasma-core-dev` and `plasma-core-console`. Whoever fills them
sets both in `out/`; before step 2, `grep -n plasma-core-dev out/*` must print nothing.

## Values this repository cannot supply

`desk/pin.sh values.env out/` fills them and refuses a placeholder that is left, a block wider
than /8 and a signer line that is not one key.

| value | from whom |
|---|---|
| `CONSOLE_DIGEST` | the image build; the image must hold `/usr/local/bin/plasma-core-desk`, `desk/start.sh` as `/usr/local/bin/plasma-core-desk-start`, a shell, `openssl`, libcrypto and the OpenSSL FIPS provider 3.5.9. The image holds no install result and no configuration for the module: `start.sh` makes both at every start, on the machine that runs the desk, in the small memory volume at `/run/plasma-core-desk`. Without the provider the desk exits at start with "OpenSSL FIPS provider 3.5.9 is not active"; a start script that cannot write or cannot install exits before it with `plasma-core-desk: provider_dir` or `plasma-core-desk: provider_install`. |
| `DESK_HOST`, `DESK_GATEWAY` | the cluster admin: one name that resolves on the home network and on the tailnet, served by a Gateway **with a certificate both devices trust** (T1). A passkey is bound to this name: changing it later means every device enrols again. |
| `HOME_CIDR`, `TAILNET_CIDR` | the cluster admin: the two networks **as the gateway sees its direct peers**. Read the peer address the gateway logs for a request from each network first. If that peer is a proxy or a NAT address shared with other networks, stop and ask: the block would admit everyone behind it. |
| `LIST_SIGNER` | the operator: the public half of the SSH key the device list is signed with, type and key only. |
| `LIST_FLOOR` | the operator: the number of the first list (the `--first` given to `device-list.sh add`). |

## Apply order

Each step names what to read before the next one. Steps 1 to 4 open nothing: until step 5
the desk has no route.

1. **Read first, change nothing** (names only):

   ```
   kubectl -n plasma-trial get deploy,svc,networkpolicy
   kubectl -n istio-system get virtualservices.networking.istio.io,authorizationpolicies.security.istio.io
   kubectl -n plasma-trial get networkpolicy -o name
   ```

   Wanted: a reader Deployment and Service named `plasma-trial-console` with the label
   `app.kubernetes.io/name: plasma-trial-console`; no object named `plasma-core-desk*`. If the
   reader's pods carry another label, stop: the two policies that name the reader would select
   nothing.

2. **The desk, with no route and no list:**

   ```
   kubectl apply -f out/20-networkpolicy.yaml
   kubectl apply -f out/10-desk.yaml
   kubectl -n plasma-trial rollout status deploy/plasma-core-desk
   kubectl -n plasma-trial logs deploy/plasma-core-desk
   ```

   Wanted in the log: `desk: started at=… list-floor=<LIST_FLOOR>` and
   `device list refused (the list's folder does not hold the list and its signature): in force none`.
   A desk that exits here names what it lacks: the provider (or, from `start.sh`,
   `provider_dir` or `provider_install`), a flag, or the signer file.

3. **The desk reaches the reader, and nothing else reaches the desk.** From a pod that is
   neither the gateway nor the desk, `plasma-core-desk.plasma-trial.svc.cluster.local:8089`
   must not answer. The desk's own check of the reader comes with the first sign-in (step 5);
   a reader it cannot reach is a 502 with the code `reader`, and the desk goes on.

4. **The first signed list.** The operator makes it on the Mac (`device-list.sh add … --first
   <LIST_FLOOR>`, see the desk's README) and gives the cluster admin two files. The admin puts
   them in place and reads the desk's log:

   ```
   kubectl -n plasma-trial create configmap plasma-core-desk-device-list \
     --from-file=device-list --from-file=device-list.sig --dry-run=client -o yaml \
     | kubectl apply -f -
   kubectl -n plasma-trial logs deploy/plasma-core-desk | grep 'device list'
   ```

   Wanted, within about a minute and without a restart:
   `device list taken: in force number=<n> signed=… ends=… devices=<count>`. A refusal names
   its reason and leaves the list before it in force. When the reason is the desk's own (the
   list's number could not be stored, or the provider refused), the desk tries the same list
   again every two seconds, says the refusal once, and takes the list when the fault is gone:
   no restart. The admin cannot change the list: he cannot sign it.

   The first device has a chicken-and-egg step, and it is deliberate: a device can only show
   its key at the desk's page, and the page has no route before step 5. So the first list is
   made in one of two ways, the operator's choice: (a) step 5 is applied with no list in force
   (nobody can sign in; only the sign-in and enrolment page answers), the first device enrols,
   the operator signs list `<LIST_FLOOR>` with it, and this step follows; or (b) the admin
   forwards the desk's port to the operator's Mac for the enrolment only. With (b) the passkey
   must still be made under the desk's real name, so (a) is the plain way.

5. **The route, last:**

   ```
   kubectl apply -f out/30-route.yaml
   ```

   Then, from a device on each network: the page opens under `https://<DESK_HOST>/`, a listed
   device signs in and sees the first screen, and `/desk/health` shows the list's number. From
   a network outside the two blocks the gateway answers 403.

6. **The reader keeps no route of its own.** If step 1 showed a VirtualService or an
   AuthorizationPolicy named `plasma-core-console*` in `istio-system`, or a NetworkPolicy
   `plasma-core-console-from-ingressgateway`, they belong to the reader's old route
   (`manifests/35`, `40`, `45` and the first policy of `10`). With the desk in place they are
   removed, after the reviewer has seen their names in this run's record.

   Before the removal, ask for the host name that VirtualService lists (it is in this run's
   record), from a device on the home network:

   ```
   curl -sS -o /dev/null -w '%{http_code}\n' https://<the reader's old host>/
   ```

   Wanted: an answer from the reader, 200. It shows that the name is typed right and leads to
   the gateway, so that the same command means something after the removal. Without it, stop
   and correct the name first. Then remove them:

   ```
   kubectl -n istio-system delete virtualservices.networking.istio.io plasma-core-console
   kubectl -n istio-system delete authorizationpolicies.security.istio.io plasma-core-console-operator-only
   kubectl -n plasma-trial delete networkpolicy plasma-core-console-from-ingressgateway
   ```

   If step 1 showed none of them, nothing is removed.

   Then show that the reader's old way in is closed: the same command, from the same device.
   Wanted: 404 from the gateway, and only that. No answer at all proves nothing: a typing slip
   or a name that no longer resolves looks the same. A 200 means the reader is still open
   beside the sign-in: stop there, and do not call the desk installed. Until this check has
   been run and read, the reader counts as reachable without a sign-in.

## The emergency step: a device is lost and the Mac cannot sign

Who: the operator tells the lead by any way he has; the lead orders it; the cluster admin does
it. Nobody else may. The reviewer has read these commands with this package, so the emergency
does not wait for a review.

```
kubectl -n istio-system delete virtualservices.networking.istio.io plasma-core-desk
kubectl -n plasma-trial scale deploy/plasma-core-desk --replicas=0
kubectl -n plasma-trial get pods -l app.kubernetes.io/name=plasma-core-desk
```

Both, in this order. The first takes the route down; open connections may outlive it. The
second ends them, and it ends every sign-in, because the cookie key lives only in the desk's
memory. Wanted from the third: no pod.

What it stops: reading through the console, for every device, the operator's own included.
What it does not stop: the agents, the bus, the lead's reach to the gates, and the web
terminals for as long as they exist. A lost phone that is still in the tailnet can reach
those, so the operator also removes the phone from the tailnet.

### The undo

1. On the Mac: `device-list.sh remove <list folder> --key <signing key> --name <lost device>`.
   That is a new list with a higher number and without the lost device. If one passkey was
   shared by several devices, that key goes off the list and each device enrols again.
2. The admin puts the two files in place (the `create configmap … | kubectl apply -f -` of
   step 4), then starts the desk **with the route still down**:

   ```
   kubectl -n plasma-trial scale deploy/plasma-core-desk --replicas=1
   kubectl -n plasma-trial rollout status deploy/plasma-core-desk
   kubectl -n plasma-trial logs deploy/plasma-core-desk | grep 'device list'
   ```

   Wanted: `in force number=<the new number>`. That line is what the admin reads before the
   route goes back. An older list cannot come back in: the desk kept the highest number on its
   volume and refuses a lower one.
3. Only then: `kubectl apply -f out/30-route.yaml`.

### Run once before slice 0 opens

The two commands and the undo are run once, on purpose, after step 5 and before the operator
is told the console is open. Record for the run: with a device signed in and the live feed
open, the time of each command; that the page and the feed are gone after the second; the
desk's log line with the new number in the undo; that the device removed by the new list gets
"this passkey is not on the device list in force" and the others sign in again.

## Taking the package back

```
kubectl delete -f out/30-route.yaml
kubectl delete -f out/20-networkpolicy.yaml
kubectl -n plasma-trial delete deploy/plasma-core-desk svc/plasma-core-desk
kubectl -n plasma-trial delete configmap plasma-core-desk-device-list plasma-core-desk-install
```

The claim `plasma-core-desk-store` is left: it holds the list number, and deleting it would
let a lower-numbered list in again if the desk came back. Deleting it is its own decision.
If step 6 removed the reader's old route, taking this package back does not restore it.

## Things that will cost someone an afternoon

- **`kubectl get gateways`** answers for the Kubernetes Gateway API on some clusters. Istio's
  objects need the group: `gateways.networking.istio.io`, `virtualservices.networking.istio.io`.
- **A ConfigMap mounted with `subPath` never changes.** The list is mounted as a whole folder
  for that reason. A change reaches the pod after the kubelet's next sync, up to about a
  minute; the desk then takes it within 2 seconds.
- **The immutable ConfigMap.** A new signing key or floor is `kubectl delete configmap
  plasma-core-desk-install`, a new apply of `10-desk.yaml`, and a restart of the desk. That is
  a change of who can sign in and goes through review like this package.
- **The DENY fails closed.** If the gateway sees another peer than expected, the desk's host
  answers 403 to everyone and nothing else on the gateway is touched.
- **A passkey is bound to the name.** Signing in under an IP address or a second name does not
  work, and must not be made to.
