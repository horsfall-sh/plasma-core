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
  const res = await fetch(path, init);
  let said = null;
  try {
    said = await res.json();
  } catch (_) {
    said = null;
  }
  if (!res.ok) {
    throw new Error(said && typeof said.detail === "string" ? said.detail : "the desk answered " + res.status);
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
  return err && err.message ? err.message : "It did not work.";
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
  return navigator.credentials.get({
    publicKey: {
      challenge: decode(challenge.challenge),
      rpId: challenge.rpId,
      userVerification: "required",
      allowCredentials: allow,
      timeout: TIMEOUT_MS,
    },
  });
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

async function enrol(name) {
  el("make").disabled = true;
  el("enrolled").hidden = true;
  say("enrol-said", "Making a passkey.", false);
  try {
    // The desk names the passkeys' site. This challenge is not used for more than that: what
    // the desk checks is the proof below, made with a challenge asked after the key exists.
    const first = await ask("POST", "/desk/challenge");
    const made = await navigator.credentials.create({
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
    el("command").textContent = "console/plasma-core-desk/tools/device-list.sh add <list folder> --key <signing key> \\\n" +
      "  --desk " + window.location.origin + " --code " + said.code;
    el("line").textContent = said.line;
    el("synced").hidden = !said.synced;
    el("enrolled").hidden = false;
    say("enrol-said", "The desk holds this key for half an hour. It opens nothing yet.", false);
  } catch (err) {
    say("enrol-said", why(err), true);
  } finally {
    el("make").disabled = false;
  }
}

async function start() {
  el("go").addEventListener("click", () => {
    signIn();
  });
  el("enrol-form").addEventListener("submit", (event) => {
    event.preventDefault();
    enrol(el("name").value.trim());
  });
  if (!window.PublicKeyCredential || !navigator.credentials) {
    say("said", "This browser has no passkeys, or the page is not open over TLS.", true);
    el("go").disabled = true;
    el("make").disabled = true;
  }
  try {
    const health = await ask("GET", "/desk/health");
    showList(health.list, health.refusal);
  } catch (err) {
    say("list", "The desk does not answer: " + why(err), true);
  }
}

start();
