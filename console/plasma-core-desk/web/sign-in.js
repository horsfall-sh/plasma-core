// SPDX-License-Identifier: AGPL-3.0-only
//
// The desk's sign-in page. It talks to the desk it came from and to nothing else, and writes
// what it is told into the page as text only.
//
// Sign in:  POST /desk/challenge, then the browser asks the passkey, then POST /desk/sign-in.
// Enrol:    the browser makes a passkey, then signs one desk challenge with it as proof,
//           then POST /desk/enrol. The desk answers with a code and a line; it opens nothing.
"use strict";

const TIMEOUT_MS = 120000;
// As long as the desk holds a waiting key.
const WAIT_MS = 1800000;
let waiting = 0;
// What the desk said of the key that waits; null when none does.
let held = null;

function el(id) {
  return document.getElementById(id);
}

function say(id, text, bad) {
  const p = el(id);
  p.textContent = text;
  p.classList.toggle("bad", Boolean(bad));
}

// URL base64 without padding, as the desk reads and writes it.
function encode(buffer) {
  let text = "";
  for (const byte of new Uint8Array(buffer)) {
    text += String.fromCharCode(byte);
  }
  return btoa(text).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function decode(text) {
  const plain = text.replace(/-/g, "+").replace(/_/g, "/");
  const padded = plain + "=".repeat((4 - (plain.length % 4)) % 4);
  const raw = atob(padded);
  const bytes = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i += 1) {
    bytes[i] = raw.charCodeAt(i);
  }
  return bytes;
}

async function ask(method, path, body) {
  const init = { method, credentials: "same-origin", cache: "no-store", redirect: "error" };
  if (method === "POST") {
    init.headers = { "Content-Type": "application/json" };
    init.body = body === undefined ? "" : JSON.stringify(body);
  }
  let res;
  try {
    res = await fetch(path, init);
  } catch (_) {
    throw new Error("The desk does not answer. Is this device on the home network or the tailnet?");
  }
  let said = null;
  try {
    said = await res.json();
  } catch (_) {
    said = null;
  }
  if (!res.ok) {
    throw new Error(said && typeof said.detail === "string" ? said.detail :
      "The desk refused and gave no reason (" + res.status + ").");
  }
  if (said === null || typeof said !== "object") {
    throw new Error("The desk's answer cannot be read. Try again.");
  }
  return said;
}

// What went wrong, in words. A passkey prompt that was closed or timed out is not an error of
// the desk.
function why(err) {
  if (err && err.name === "NotAllowedError") {
    return "The passkey prompt was closed, or this device has no passkey for the console.";
  }
  if (err && err.name === "InvalidStateError") {
    return "This device already holds a passkey for the console.";
  }
  if (err && err.name === "SecurityError") {
    return "The browser refused: the page is not open under the console's own name.";
  }
  if (err && err.name && err.name !== "Error") {
    return "The browser refused: " + (err.message || err.name);
  }
  return err && err.message ? err.message : "It did not work.";
}

// The same for an enrolment, which has two prompts. `made`: the first one gave a passkey.
function whyNotEnrolled(err, made) {
  const name = err ? err.name : "";
  if (name === "NotAllowedError" && made) {
    return "The passkey was made, but the second prompt, which proves it, was closed or ran out of time. " +
      "The desk holds nothing. Try again; the passkey of this try can be deleted.";
  }
  if (name === "NotAllowedError") {
    return "The passkey prompt was closed or ran out of time. No passkey was made. Try again.";
  }
  if (name === "NotSupportedError") {
    return "This device cannot make the kind of key the console takes (ES256).";
  }
  if (name === "ConstraintError") {
    return "This device cannot guard a passkey with a fingerprint, a face or a PIN. Set a screen lock and try again.";
  }
  return why(err);
}

// What a person typed as the name the device list can hold: 1 to 32 of a-z, 0-9 and -, with no
// - at its ends. Empty when nothing of it can stay. The desk checks the name again.
function listName(typed) {
  return typed
    .normalize("NFKD")
    .replace(/[\u0300-\u036f'\u2019]/g, "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-/, "")
    .slice(0, 32)
    .replace(/-$/, "");
}

// The Mac's folder as the line can hold it: from the home folder or from the root, in
// characters a shell leaves alone. Empty when what was typed is another thing.
function macFolder(typed) {
  const folder = typed.trim().replace(/\/+$/, "");
  return /^~?(?:\/[A-Za-z0-9._-]+)+$/.test(folder) ? folder : "";
}

// The line that signs this key onto the next list, with nothing left to fill in. The approval
// key's file is found by its public half, so the page names no path of a key.
function lineForTheMac(said, folder) {
  const first = said.first === null ? "" : " --first " + said.first;
  return "bash " + folder + "/device-list.sh add " + folder + first + " --yes --desk " + window.location.origin +
    " --code " + said.code + ' --key "$(grep -lF ' + said.signer + ' ~/.ssh/*.pub | head -n 1)"';
}

function showLine() {
  if (!held) {
    return;
  }
  const folder = macFolder(el("folder").value);
  el("command").textContent = folder ? lineForTheMac(held, folder) : "";
  el("copy").disabled = !folder;
  say("copy-said", folder ? "" : "No line for that folder. Write it as ~/name or /path/name, " +
    "with letters, digits, dots, - and _ and no spaces.", !folder);
}

function proofOf(credential) {
  const r = credential.response;
  return {
    id: encode(credential.rawId),
    authenticatorData: encode(r.authenticatorData),
    clientDataJSON: encode(r.clientDataJSON),
    signature: encode(r.signature),
  };
}

async function answerTo(challenge, allow) {
  const credential = await navigator.credentials.get({
    publicKey: {
      challenge: decode(challenge.challenge),
      rpId: challenge.rpId,
      userVerification: "required",
      allowCredentials: allow,
      timeout: TIMEOUT_MS,
    },
  });
  if (!credential) {
    throw new Error("The browser gave no answer of the passkey. Try again.");
  }
  return credential;
}

function showList(list, refusal) {
  if (!list) {
    say("list", "The desk holds no device list: nobody can sign in." + (refusal ? " (" + refusal + ")" : ""), true);
    return;
  }
  say("list", "Device list number " + list.number + ", signed " + list.signed + ", ends " + list.ends + ".", false);
  const note = el("note");
  note.hidden = !list.note;
  note.textContent = list.note || "";
}

async function signIn() {
  el("go").disabled = true;
  say("said", "Asking the passkey.", false);
  try {
    const challenge = await ask("POST", "/desk/challenge");
    const credential = await answerTo(challenge, []);
    const said = await ask("POST", "/desk/sign-in", proofOf(credential));
    showList(said.list, null);
    if (said.list && said.list.note) {
      // The list has ended or ends soon: say so before the console opens, not after.
      say("said", "Signed in as " + said.device + ".", false);
      el("on").hidden = false;
      return;
    }
    say("said", "Signed in as " + said.device + ". Opening the console.", false);
    window.location.replace(el("next").getAttribute("href"));
  } catch (err) {
    say("said", why(err), true);
  } finally {
    el("go").disabled = false;
  }
}

async function enrol(typed) {
  clearTimeout(waiting);
  held = null;
  el("enrolled").hidden = true;
  const name = listName(typed);
  if (!name) {
    say("enrol-said", "Give this device a name with at least one letter from a to z or one digit.", true);
    return;
  }
  el("name").value = name;
  el("make").disabled = true;
  say("enrol-said", "Making a passkey with the name " + name + ".", false);
  let made = null;
  try {
    // The desk names the passkeys' site. This challenge is not used for more than that: what
    // the desk checks is the proof below, made with a challenge asked after the key exists.
    const first = await ask("POST", "/desk/challenge");
    made = await navigator.credentials.create({
      publicKey: {
        rp: { id: first.rpId, name: "Console" },
        user: { id: crypto.getRandomValues(new Uint8Array(16)), name: name, displayName: name },
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        pubKeyCredParams: [{ type: "public-key", alg: -7 }],
        authenticatorSelection: { residentKey: "required", userVerification: "required" },
        attestation: "none",
        timeout: TIMEOUT_MS,
      },
    });
    if (!made) {
      throw new Error("The browser gave no passkey. Try again.");
    }
    if (typeof made.response.getPublicKey !== "function") {
      throw new Error("This browser is too old: it does not give the page a new passkey's key. " +
        "Update it or use another.");
    }
    const key = made.response.getPublicKey();
    const alg = made.response.getPublicKeyAlgorithm();
    if (!key || alg !== -7) {
      throw new Error("This device made a key the console cannot use (it must be ES256).");
    }
    say("enrol-said", "Passkey made. Asking it for a proof.", false);
    const challenge = await ask("POST", "/desk/challenge");
    const proof = await answerTo(challenge, [{ type: "public-key", id: made.rawId }]);
    const said = await ask("POST", "/desk/enrol", {
      name: name,
      publicKey: encode(key),
      alg: alg,
      proof: proofOf(proof),
    });
    el("code").textContent = said.code;
    held = said;
    showLine();
    el("line").textContent = said.line;
    el("synced").hidden = !said.synced;
    el("enrolled").hidden = false;
    say("enrol-said", "The desk holds the key of " + name + " for half an hour. It opens nothing yet.", false);
    waiting = setTimeout(tooLate, WAIT_MS);
  } catch (err) {
    say("enrol-said", whyNotEnrolled(err, made !== null), true);
  } finally {
    el("make").disabled = false;
  }
}

function tooLate() {
  held = null;
  el("enrolled").hidden = true;
  say("enrol-said", "Half an hour is over and the desk has let this key go. If the Mac has not signed it, " +
    "make a passkey again.", true);
}

async function copyLine() {
  try {
    await navigator.clipboard.writeText(el("command").textContent);
    say("copy-said", "Copied. Paste it on the Mac.", false);
  } catch (_) {
    say("copy-said", "The browser did not copy it. Select the line above and copy it from there.", true);
  }
}

async function start() {
  el("go").addEventListener("click", () => {
    signIn();
  });
  el("enrol-form").addEventListener("submit", (event) => {
    event.preventDefault();
    enrol(el("name").value);
  });
  el("folder").addEventListener("input", () => {
    showLine();
  });
  el("copy").addEventListener("click", () => {
    copyLine();
  });
  if (!window.PublicKeyCredential || !navigator.credentials) {
    const none = "This browser has no passkeys, or the page is not open over TLS.";
    say("said", none, true);
    say("enrol-said", none, true);
    el("go").disabled = true;
    el("make").disabled = true;
  }
  try {
    const health = await ask("GET", "/desk/health");
    showList(health.list, health.refusal);
  } catch (err) {
    say("list", why(err), true);
  }
}

start();
