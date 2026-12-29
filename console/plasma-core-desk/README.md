# plasma-core-desk: the console's sign-in desk (slice 0)

The desk is the one part of the console that has a route. A browser reaches the desk and
nothing else; the desk reaches the reader (`plasma-core-console`) inside the cluster. Slice 0
is read only: sign-in, and a pass-through of read calls. The design document is not published
with this repository; "T12" here and in the code is the number of a test in it, and the comment
beside the test says what it checks.

The desk holds no bus identity and no bus key, and it has nothing to send. It writes one small
file: the highest device list number it has accepted.

## What it does

- **Sign-in with a passkey that a signed list names.** The device list is a small text file
  signed with the operator's SSH key. The desk is installed with that key's public half and
  with the lowest list number it may take. A passkey that is not on the list in force gets no
  cookie, whatever else is right about its answer.
- **A sign-in lasts 12 hours at most**, and ends at once when its device leaves the list: the
  cookie is checked against the list in force on every call, and once per second for as long
  as a live stream is open.
- **A list is good for 30 days.** Past its end date the desk still opens the page to read and
  says so wherever it shows the list. A list with a lower number than one the desk has taken
  is refused, so a removed device cannot come back with an old file.
- **Pass-through.** A signed-in `GET` is parsed by the desk and written out again to the
  reader; the reader gets no cookie, no header and no byte of the request as it came. One
  `POST` is passed on, `/api/verify`, because the reader's verify call takes its entry in the
  body; the desk reads the body as hex and writes it out again. Nothing under `/desk/` ever
  goes to the reader.
- **Malformed requests** get 400 or a closed connection, are counted on `/desk/health`, and
  leave the desk and the reader running with the start time they had (T12).

The desk uses the FIPS 140-3 validated OpenSSL FIPS Provider 3.5.9 (CMVP #5586), operated
outside its tested environment unless the host's OS and CPU match a listed one, for every
digest, signature check, message authentication code and random byte. Without the provider it
does not start. It adds no third-party crate: the passkey answer and the SSH signature are
read here, field by field.

## Run

```
plasma-core-desk serve --listen <addr:port> --reader <host:port> \
  --origin https://<name> --rp-id <name> \
  --list <folder> --store <folder> --signer <file> --list-floor <n> \
  [--terminals <file>]
```

| flag | what |
|---|---|
| `--origin`, `--rp-id` | the name the browser sees. A passkey is bound to it: a change of name means new passkeys. |
| `--list` | the folder with `device-list` and `device-list.sig`, mounted read only. The desk looks every 2 seconds and logs what it took or refused. |
| `--store` | a folder that survives the pod, for the highest list number accepted. |
| `--signer` | one line of an SSH public key file: the key the list must be signed with. |
| `--list-floor` | the lowest list number this desk takes. |
| `--terminals` | optional: a JSON file of terminal links the page may show. |

`GET /desk/health` needs no sign-in and shows the start time, the list's number and dates, the
stored number, the last refusal, and the counts of bad requests, faults and sign-ins.

## The device list, and how a device gets on it

Only the operator's Mac writes the list, with `tools/device-list.sh` (bash 3.2, `ssh-keygen`,
`shasum`, `curl`). Every change is a new list with the next number, signed now, ending 30 days
from now. The list before it is kept under `history/`.

Once, before the first device: on the Mac make a folder for the lists and put a copy of
`tools/device-list.sh` from the release that runs into it. Which folder is yours to choose: the
page starts with `~/console-list` and its line names the one written there. The public half of
the signing key lies in `~/.ssh` as a `.pub` file.

1. On the new device, open the desk's page, give the device a name and make a passkey. The
   page writes the name the way the list can hold it ("Pixel 10" becomes `pixel-10`) and shows
   a **code**: six groups of four, a digest of the whole key. The desk holds the key for half
   an hour and does nothing else with it.
2. On the Mac, the one line the page shows, with every part filled in:

   ```
   bash ~/console-list/device-list.sh add ~/console-list --first <n> \
     --desk https://<name> --code <code> --key "$(grep -lF <public key> ~/.ssh/*.pub | head -n 1)"
   ```

   `--first` is there only until the desk has taken its first list. The key's file is found by
   the public key the desk was installed with, so nobody has to say where it lies.

   The script fetches the waiting key by the code, computes the code again from the key that
   came back, and goes on only when the two are the same. It then shows the device's name and
   the number of devices and asks yes or no on the terminal before it signs; with no terminal
   to ask on it signs nothing. With `--line '<device line>'` instead
   of `--desk` and `--code` it takes the line as the device shows it and asks the operator to
   compare the code by eye.
3. The cluster admin puts the two files where the desk reads them. The desk logs
   `device list taken: in force number=<n>`, and the device can sign in.

A passkey that the browser says is synced is shown as such at enrolment; put it on the list
with `--devices <n>` and the pages show it as "one key on n devices". Removing it puts all of
them out.

```
device-list.sh show   <list folder> [--key <signing key>]
device-list.sh remove <list folder> --key <signing key> --name <name>
device-list.sh renew  <list folder> --key <signing key>
```

`remove` and `renew` refuse to build on a list the given key did not sign.

## What slice 0 does not do

No send, no order, no typing into a session: there is no route for them. No route to the
internet: the desk is meant for the home network and the tailnet only, and its deploy package
is a separate change with its own review. Stopping the desk in an emergency (route down, desk
to zero replicas) is in section 7 of the design and in that package.

## Tests

`cargo test -p plasma-core-desk` needs the provider, like the wrapper's own tests. The tests
use fixed passkey answers and list signatures made once with throwaway keys
(`src/fixtures.rs`); the list tool's test makes a fresh SSH key and is skipped, loudly, where
there is no `ssh-keygen`.
