// Unit checks of the passkey part (and the one-time code fill) of
// extension/background.js, with a mock of the chrome APIs.
//
//   node --test fixtures/passkey-bridge/*.unit.mjs        (from extension-tests/)
//
// The "app" here is a test function or the SYNTHETIC authenticator of this
// folder, never Apassy or a vault.

import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { test } from "node:test";
import { flush, loadBackground, senderFor, waitFor } from "./mock-chrome.mjs";
import { createSyntheticAuthenticator, fail, ok } from "./synthetic-authenticator.mjs";

const ORIGIN = "https://login.example.com";

test("bypass controls only send requests and never an approval or profile", async () => {
  const bg = setup();
  const seen = [];
  bg.setHost((wire, record) => {
    seen.push(wire);
    if (wire.cmd === "passkey_get") record.port.postMessage(fail("unsafe_browser", "Owner permission required"));
  });
  assert.equal((await bg.handle({ type: "bypass_request", scope: "once" })).ok, false);
  await request(bg, { op: "get", options: getOptions() });
  assert.equal((await bg.handle({ type: "bypass_request", scope: "once", approved: true, identity: "forged", profile: "forged" })).ok, true);
  assert.equal((await bg.handle({ type: "bypass_request", scope: "five_minutes" })).ok, true);
  assert.equal((await bg.handle({ type: "bypass_request", scope: "forever" })).ok, false);
  await flush();
  const controls = seen.filter(wire => wire.cmd === "bypass_request");
  assert.deepEqual(controls.map(({ cmd, scope }) => ({ cmd, scope })), [{ cmd: "bypass_request", scope: "once" }, { cmd: "bypass_request", scope: "five_minutes" }]);
  for (const wire of controls) {
    assert.deepEqual(Object.keys(wire).sort(), ["bypass_nonce", "cmd", "scope", "v"]);
    assert.match(wire.bypass_nonce, UUID);
  }

});
const b64u = (bytes) => Buffer.from(bytes).toString("base64url");
const b64 = (bytes) => Buffer.from(bytes).toString("base64");
const sha256 = (data) => createHash("sha256").update(data).digest();
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;

function getOptions(extra = {}) {
  return { challenge: b64u(randomBytes(32)), rpId: "example.com", allowCredentials: [], ...extra };
}

function createOptions(extra = {}) {
  return {
    rp: { id: "example.com", name: "Example" },
    user: { id: b64u(randomBytes(16)), name: "user@example.com", displayName: "User" },
    challenge: b64u(randomBytes(32)),
    pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }],
    excludeCredentials: [],
    ...extra,
  };
}

// A background whose tab 5 shows ORIGIN.
function setup(options = {}) {
  const bg = loadBackground({ passkeys: true, ...options });
  bg.tabs.set(5, `${ORIGIN}/login`);
  bg.documents.set("DOC-1", ORIGIN);
  return bg;
}

async function request(bg, message, sender = senderFor(ORIGIN)) {
  const port = bg.connect(sender);
  port.postMessage(message);
  await flush();
  return port;
}

function authDataFor(rpId, flags = 0x05, attested) {
  const parts = [sha256(rpId), Buffer.from([flags]), Buffer.from([0, 0, 0, 1])];
  if (attested) {
    const length = Buffer.alloc(2);
    length.writeUInt16BE(attested.length);
    parts.push(Buffer.alloc(16), length, attested, Buffer.from([0xa0]));
  }
  return Buffer.concat(parts);
}

function getAnswer(wire, overrides = {}) {
  return ok({
    type: "passkey",
    rid: wire.rid,
    credential_id: b64(Buffer.from("credential-one")),
    user_handle: b64(Buffer.from("user-handle")),
    authenticator_data: b64(authDataFor(wire.rp_id)),
    signature: b64(randomBytes(70)),
    client_data_json: wire.client_data_json,
    ...overrides,
  });
}

// --- the sender ------------------------------------------------------------------

test("a valid get goes to the app with the browser origin and a clientDataJSON built here", async () => {
  const bg = setup();
  const challenge = randomBytes(32);
  const port = await request(bg, { op: "get", options: getOptions({ challenge: b64u(challenge) }) });
  assert.equal(bg.natives.length, 1);
  const [wire] = bg.natives[0].sent;
  assert.deepEqual(Object.keys(wire).sort(), ["allowed", "client_data_json", "cmd", "origin", "rid", "rp_id", "v"]);
  assert.equal(wire.v, 1);
  assert.equal(wire.cmd, "passkey_get");
  assert.equal(wire.origin, ORIGIN);
  assert.equal(wire.rp_id, "example.com");
  assert.match(wire.rid, UUID);
  assert.deepEqual(wire.allowed, []);
  // Standard base64 with padding, of the exact bytes.
  assert.equal(Buffer.from(wire.client_data_json, "base64").toString("base64"), wire.client_data_json);
  assert.equal(Buffer.from(wire.client_data_json, "base64").toString("utf8"),
    `{"type":"webauthn.get","challenge":"${b64u(challenge)}","origin":"${ORIGIN}","crossOrigin":false}`);
  assert.equal(port.received.length, 0);
});

test("an owner-approved once retry includes the refused request nonce on its original port", async () => {
  const bg = setup();
  let initial;
  let nonce;
  bg.setHost((wire, record) => {
    if (wire.cmd === "bypass_request") {
      assert.equal(wire.scope, "once");
      nonce = wire.bypass_nonce;
      record.port.postMessage(ok({ type: "bypass", remaining: 1 }));
    } else if (!initial) {
      initial = wire;
      record.port.postMessage(fail("unsafe_browser", "Owner permission required"));
    } else {
      assert.deepEqual(wire, { ...initial, bypass_nonce: nonce });
      record.port.postMessage(getAnswer(wire));
    }
  });
  const port = await request(bg, { op: "get", options: getOptions() });
  assert.equal(Object.hasOwn(initial, "bypass_nonce"), false);
  assert.equal(port.received.length, 0);
  assert.equal((await bg.handle({ type: "bypass_request", scope: "once" })).ok, true);
  await flush();
  assert.match(nonce, UUID);
  assert.equal(bg.natives.length, 1);
  assert.equal(bg.natives[0].sent.length, 3);
  assert.equal(port.received[0].kind, "result");
});

test("the page cannot choose the origin: an extra field is refused before the app", async () => {
  const bg = setup();
  const port = await request(bg, { op: "get", options: { ...getOptions(), origin: "https://evil.example" } });
  assert.deepEqual(port.received, [{ kind: "fallback" }]);
  assert.equal(bg.natives.length, 0);
  const port2 = await request(bg, { op: "get", options: getOptions(), origin: "https://evil.example" });
  assert.deepEqual(port2.received, [{ kind: "fallback" }]);
  assert.equal(bg.natives.length, 0);
});

const BAD_SENDERS = {
  "another extension": senderFor(ORIGIN, { id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }),
  "no tab": { ...senderFor(ORIGIN), tab: undefined },
  "a subframe": senderFor(ORIGIN, { frameId: 3 }),
  "no documentId": senderFor(ORIGIN, { documentId: undefined }),
  "a prerendered document": senderFor(ORIGIN, { documentLifecycle: "prerender" }),
  "a cached document": senderFor(ORIGIN, { documentLifecycle: "cached" }),
  "an opaque origin": senderFor(ORIGIN, { origin: "null" }),
  "no origin": senderFor(ORIGIN, { origin: undefined }),
  "a url of another origin": senderFor(ORIGIN, { url: "https://evil.example/login" }),
  "a tab on another origin": senderFor(ORIGIN, { tab: { id: 5, url: "https://evil.example/" } }),
  "plain http": senderFor("http://login.example.com"),
  "http on 127.0.0.1": senderFor("http://127.0.0.1:8080"),
  "a file page": senderFor("file://"),
  "an origin with a path": senderFor(ORIGIN, { origin: `${ORIGIN}/x` }),
};

for (const [name, sender] of Object.entries(BAD_SENDERS)) {
  test(`a port from ${name} gets a fallback and nothing reaches the app`, async () => {
    const bg = setup();
    const port = await request(bg, { op: "get", options: getOptions() }, sender);
    assert.deepEqual(port.received, [{ kind: "fallback" }]);
    await waitFor(() => port.closed);
    assert.equal(port.closed, true);
    assert.equal(bg.natives.length, 0);
  });
}

test("a port with another name is closed at once", async () => {
  const bg = setup();
  const port = bg.connect(senderFor(ORIGIN), "other");
  await flush();
  await waitFor(() => port.closed);
  assert.equal(port.closed, true);
  assert.equal(bg.natives.length, 0);
});

test("http://localhost works for a local test site, with the RP ID localhost", async () => {
  const bg = loadBackground({ passkeys: true });
  bg.tabs.set(5, "http://localhost:4173/login");
  bg.documents.set("DOC-1", "http://localhost:4173");
  await request(bg, { op: "get", options: getOptions({ rpId: "localhost" }) }, senderFor("http://localhost:4173"));
  assert.equal(bg.natives[0].sent[0].origin, "http://localhost:4173");
  assert.equal(bg.natives[0].sent[0].rp_id, "localhost");
});

// --- the RP ID ---------------------------------------------------------------------

const RP_IDS = {
  "example.com": true,
  "login.example.com": true,
  undefined: true,
  "other.com": false,
  "com": false,
  "Example.com": false,
  "xample.com": false,
  "ogin.example.com": false,
  "deeper.login.example.com": false,
  "localhost": false,
  "": false,
  "example.com.": false,
  "exa_mple.com": false,
  "-example.com": false,
};

for (const [rpId, served] of Object.entries(RP_IDS)) {
  test(`RP ID ${JSON.stringify(rpId)} on ${ORIGIN}: ${served ? "served" : "left to the browser"}`, async () => {
    const bg = setup();
    const options = getOptions({ rpId: rpId === "undefined" ? undefined : rpId });
    if (rpId === "undefined") delete options.rpId;
    const port = await request(bg, { op: "get", options });
    if (served) {
      assert.equal(bg.natives.length, 1);
      assert.equal(bg.natives[0].sent[0].rp_id, rpId === "undefined" ? "login.example.com" : rpId);
    } else {
      assert.deepEqual(port.received, [{ kind: "fallback" }]);
      assert.equal(bg.natives.length, 0);
    }
  });
}

test("an IP address origin is never served", async () => {
  const bg = loadBackground({ passkeys: true });
  bg.tabs.set(5, "https://10.0.0.1/login");
  const port = await request(bg, { op: "get", options: getOptions({ rpId: undefined }) }, senderFor("https://10.0.0.1"));
  assert.deepEqual(port.received, [{ kind: "fallback" }]);
  assert.equal(bg.natives.length, 0);
});

// --- options that Apassy does not serve ----------------------------------------------

const UNSUPPORTED = {
  "conditional mediation": { op: "get", options: getOptions(), mediation: "conditional" },
  "immediate mediation": { op: "get", options: getOptions(), mediation: "immediate" },
  "a prf extension (get)": { op: "get", options: getOptions({ extensions: { prf: true } }) },
  "an appid extension": { op: "get", options: getOptions({ extensions: { appid: true } }) },
  "a large blob extension (create)": { op: "create", options: createOptions({ extensions: { largeBlob: true } }) },
  "no ES256": { op: "create", options: createOptions({ pubKeyCredParams: [{ type: "public-key", alg: -257 }] }) },
  "a cross-platform attachment": { op: "create", options: createOptions({ authenticatorSelection: { authenticatorAttachment: "cross-platform" } }) },
  "enterprise attestation": { op: "create", options: createOptions({ attestation: "enterprise" }) },
  "a security-key hint": { op: "get", options: getOptions({ hints: ["security-key"] }) },
  "a short challenge": { op: "get", options: getOptions({ challenge: b64u(randomBytes(15)) }) },
  "a long challenge": { op: "get", options: getOptions({ challenge: b64u(randomBytes(1025)) }) },
  "a non-canonical challenge": { op: "get", options: getOptions({ challenge: `${b64u(randomBytes(32))}=` }) },
  "a long user ID": { op: "create", options: createOptions({ user: { id: b64u(randomBytes(65)), name: "a", displayName: "" } }) },
  "an empty user ID": { op: "create", options: createOptions({ user: { id: "", name: "a", displayName: "" } }) },
  "a long user name": { op: "create", options: createOptions({ user: { id: b64u(randomBytes(8)), name: "x".repeat(257), displayName: "" } }) },
  "an empty user name": { op: "create", options: createOptions({ user: { id: b64u(randomBytes(8)), name: "‮", displayName: "" } }) },
  "65 allowed credentials": { op: "get", options: getOptions({ allowCredentials: Array.from({ length: 65 }, () => ({ type: "public-key", id: b64u(randomBytes(16)) })) }) },
  "a long credential ID": { op: "get", options: getOptions({ allowCredentials: [{ type: "public-key", id: b64u(randomBytes(1024)) }] }) },
  "a string timeout": { op: "get", options: getOptions({ timeout: "60000" }) },
  "an unknown op": { op: "sign", options: getOptions() },
  "no options": { op: "get" },
  "a message over 128 KiB": { op: "create", options: createOptions({ rp: { id: "example.com", name: "n".repeat(140000) } }) },
  ...getExtensionCases(),
};

// get extensions that Apassy does not serve: the browser does them, with its
// own errors.
function getExtensionCases() {
  const id = randomBytes(16);
  const allow = [{ type: "public-key", id: b64u(id) }];
  const get = (extensions, extra = {}) => ({ op: "get", options: getOptions({ allowCredentials: allow, extensions, ...extra }) });
  return {
    "a prf input of 1025 bytes": get({ prf: { eval: { first: b64u(randomBytes(1025)) } } }),
    "a second prf input of 1025 bytes": get({ prf: { eval: { first: b64u(randomBytes(32)), second: b64u(randomBytes(1025)) } } }),
    "a prf input in standard base64": get({ prf: { eval: { first: b64(Buffer.from([0xfb, 0xff, 0xfe])) } } }),
    "an unknown prf member": get({ prf: { eval: { first: b64u(randomBytes(32)) }, enabled: true } }),
    "an unknown prf input member": get({ prf: { eval: { first: b64u(randomBytes(32)), third: "AA" } } }),
    "prf evalByCredential without an allow list": get({ prf: { evalByCredential: { [b64u(id)]: { first: b64u(randomBytes(32)) } } } }, { allowCredentials: [] }),
    "prf evalByCredential outside the allow list": get({ prf: { evalByCredential: { [b64u(randomBytes(16))]: { first: b64u(randomBytes(32)) } } } }),
    "prf evalByCredential with a padded key": get({ prf: { evalByCredential: { [`${b64u(Buffer.from([1, 2]))}=`]: { first: b64u(randomBytes(32)) } } } }),
    "257 prf evalByCredential entries": get({ prf: { evalByCredential: Object.fromEntries(Array.from({ length: 257 }, (_, i) =>
      [b64u(Buffer.from([i & 0xff, i >> 8, 1])), { first: b64u(randomBytes(4)) }])) } }),
    "a largeBlob read of false": get({ largeBlob: { read: false } }),
    "a largeBlob read and write": get({ largeBlob: { read: true, write: b64u(randomBytes(4)) } }),
    "a largeBlob support member": get({ largeBlob: { support: "required" } }),
    "an empty largeBlob": get({ largeBlob: {} }),
    "a largeBlob write above 64 KiB": get({ largeBlob: { write: b64u(randomBytes(64 * 1024 + 1)) } }),
    "a largeBlob write without exactly one allowed credential": get({ largeBlob: { write: b64u(randomBytes(4)) } }, { allowCredentials: [] }),
    "a largeBlob write too large for the host": get({ largeBlob: { write: b64u(randomBytes(50 * 1024)) } }),
    "a boolean prf (get)": get({ prf: true }),
    "a credProps on get": get({ credProps: true }),
  };
}

for (const [name, message] of Object.entries(UNSUPPORTED)) {
  test(`${name}: a fallback to the browser, nothing to the app`, async () => {
    const bg = setup();
    const port = await request(bg, message);
    assert.deepEqual(port.received, [{ kind: "fallback" }]);
    assert.equal(bg.natives.length, 0);
  });
}

test("no request within 10 s: a fallback", async () => {
  const bg = setup();
  const port = bg.connect(senderFor(ORIGIN));
  await bg.clock.advance(9_999);
  assert.equal(port.received.length, 0);
  await bg.clock.advance(1);
  assert.deepEqual(port.received, [{ kind: "fallback" }]);
  await waitFor(() => port.closed);
  assert.equal(port.closed, true);
});

// --- answers of the app --------------------------------------------------------------

test("a signed answer reaches the page as base64url, and both ports close", async () => {
  const bg = setup();
  const port = await request(bg, { op: "get", options: getOptions() });
  const native = bg.natives[0];
  const wire = native.sent[0];
  const answer = getAnswer(wire);
  native.port.postMessage(answer);
  await flush();
  assert.equal(port.received.length, 1);
  const [reply] = port.received;
  assert.equal(reply.kind, "result");
  assert.equal(reply.op, "get");
  assert.deepEqual(reply.credential, {
    id: b64u(Buffer.from("credential-one")),
    clientDataJSON: b64u(Buffer.from(wire.client_data_json, "base64")),
    authenticatorData: b64u(Buffer.from(answer.data.authenticator_data, "base64")),
    signature: b64u(Buffer.from(answer.data.signature, "base64")),
    userHandle: b64u(Buffer.from("user-handle")),
    clientExtensionResults: {},
  });
  await waitFor(() => port.closed);
  assert.equal(port.closed, true);
  assert.equal(native.disconnected, true);
});

const FALLBACK_CODES = ["not_running", "none_open", "vault_locked", "no_match", "unsupported", "bad_request", "bad_version"];
for (const code of FALLBACK_CODES) {
  test(`app answer ${code} (before any owner check): a fallback`, async () => {
    const bg = setup();
    const port = await request(bg, { op: "get", options: getOptions() });
    bg.natives[0].port.postMessage(fail(code));
    await waitFor(() => port.received.length > 0);
    assert.deepEqual(port.received, [{ kind: "fallback" }]);
  });
}

// The owner learns why Apassy did not take the request: once per reason on the
// toolbar button, and in the popup for a few minutes.
const PASSKEY_NOTICES = {
  not_running: "Apassy wasn't open, so the browser handled this passkey.",
  none_open: "No vault was open, so the browser handled this passkey.",
  vault_locked: "Apassy was locked, so the browser handled this passkey.",
  bad_version: "Apassy needs an update, so the browser handled this passkey.",
};
for (const [code, notice] of Object.entries(PASSKEY_NOTICES)) {
  test(`app answer ${code}: a fallback, and the reason once on the toolbar and in the popup`, async () => {
    const bg = setup();
    const port = await request(bg, { op: "get", options: getOptions() });
    bg.natives[0].port.postMessage(fail(code));
    await waitFor(() => bg.badge.text === "!");
    assert.deepEqual(port.received, [{ kind: "fallback" }]);
    assert.deepEqual(bg.badge, { text: "!", title: `Apassy: ${notice}` });
    assert.deepEqual(await bg.handle({ type: "passkey_notice" }), { ok: true, code: "ok", message: notice });
    assert.ok(notice.split(" ").length <= 10, notice);
    await bg.clock.advance(10_000);
    assert.equal(bg.badge.text, "");
    // The same reason again: the browser still gets it, the toolbar stays quiet.
    const again = await request(bg, { op: "create", options: createOptions() });
    bg.natives[1].port.postMessage(fail(code));
    await waitFor(() => again.received.length > 0);
    await flush();
    assert.deepEqual(again.received, [{ kind: "fallback" }]);
    assert.equal(bg.badge.text, "");
    assert.equal((await bg.handle({ type: "passkey_notice" })).message, notice);
  });
}

for (const code of ["no_match", "bad_request"]) {
  test(`app answer ${code}: a quiet fallback`, async () => {
    const bg = setup();
    const port = await request(bg, { op: "get", options: getOptions() });
    bg.natives[0].port.postMessage(fail(code));
    await waitFor(() => port.received.length > 0);
    await flush();
    assert.deepEqual(port.received, [{ kind: "fallback" }]);
    assert.equal(bg.badge.text, "");
    assert.equal((await bg.handle({ type: "passkey_notice" })).message, "");
  });
}

test("no native host: the toolbar says Apassy isn't connected", async () => {
  const bg = setup();
  bg.setNative("missing");
  const port = await request(bg, { op: "get", options: getOptions() });
  await waitFor(() => bg.badge.text === "!");
  assert.deepEqual(port.received, [{ kind: "fallback" }]);
  assert.equal(bg.badge.title, "Apassy: Apassy isn't connected, so the browser handled this passkey.");
});

test("a page cannot read the passkey notice", async () => {
  const bg = setup();
  const port = await request(bg, { op: "get", options: getOptions() });
  bg.natives[0].port.postMessage(fail("vault_locked"));
  await waitFor(() => bg.badge.text === "!");
  const sendResponse = [];
  const handled = bg.chrome.runtime.onMessage.fire({ type: "passkey_notice" }, senderFor(ORIGIN), (reply) => sendResponse.push(reply));
  await flush();
  assert.deepEqual(port.received, [{ kind: "fallback" }]);
  assert.equal(sendResponse.some((reply) => reply && reply.message), false);
  assert.equal(handled.includes(true), false);
});

for (const code of ["cancelled", "owner_check_failed", "refused", "busy", "timeout", "stopped", "something_new"]) {
  test(`app answer ${code}: NotAllowedError, never a fallback`, async () => {
    const bg = setup();
    const port = await request(bg, { op: "create", options: createOptions() });
    bg.natives[0].port.postMessage(fail(code));
    await waitFor(() => port.received.length > 0);
    assert.deepEqual(port.received, [{ kind: "error", name: "NotAllowedError" }]);
  });
}

test("excluded: InvalidStateError for create, NotAllowedError for get", async () => {
  const bg = setup();
  const create = await request(bg, { op: "create", options: createOptions() });
  bg.natives[0].port.postMessage(fail("excluded"));
  await waitFor(() => create.received.length > 0);
  assert.deepEqual(create.received, [{ kind: "error", name: "InvalidStateError" }]);
  const get = await request(bg, { op: "get", options: getOptions() });
  bg.natives[1].port.postMessage(fail("excluded"));
  await waitFor(() => get.received.length > 0);
  assert.deepEqual(get.received, [{ kind: "error", name: "NotAllowedError" }]);
});

const BAD_ANSWERS = {
  "another rid": (wire) => getAnswer(wire, { rid: "00000000-0000-4000-8000-000000000000" }),
  "no rid": (wire) => getAnswer(wire, { rid: undefined }),
  "other client data": (wire) => getAnswer(wire, { client_data_json: b64(Buffer.from('{"type":"webauthn.get"}')) }),
  "another RP ID hash": (wire) => getAnswer(wire, { authenticator_data: b64(authDataFor("evil.example")) }),
  "no user verification flag": (wire) => getAnswer(wire, { authenticator_data: b64(authDataFor(wire.rp_id, 0x01)) }),
  "no user presence flag": (wire) => getAnswer(wire, { authenticator_data: b64(authDataFor(wire.rp_id, 0x04)) }),
  "base64 without padding": (wire) => getAnswer(wire, { credential_id: b64(Buffer.from("credential-on")).replace(/=+$/, "") }),
  "base64url instead of base64": (wire) => getAnswer(wire, { signature: b64u(Buffer.from([0xfb, 0xff, 0xfe, 0xfb, 0xff, 0xfe, 0xfb, 0xff, 0xfe])) }),
  "a created type for get": (wire) => ok({ ...getAnswer(wire).data, type: "passkey_created" }),
  "a short signature": (wire) => getAnswer(wire, { signature: b64(Buffer.from("1234")) }),
  "a long user handle": (wire) => getAnswer(wire, { user_handle: b64(randomBytes(65)) }),
  "data that is not an object": () => ({ ok: true, code: "ok", message: "", data: "passkey" }),
  "no ok field": (wire) => ({ data: getAnswer(wire).data }),
  "a string": () => "ok",
};

for (const [name, make] of Object.entries(BAD_ANSWERS)) {
  test(`an answer with ${name}: NotAllowedError, nothing delivered`, async () => {
    const bg = setup();
    const port = await request(bg, { op: "get", options: getOptions() });
    bg.natives[0].port.postMessage(make(bg.natives[0].sent[0]));
    await waitFor(() => port.received.length > 0);
    assert.deepEqual(port.received, [{ kind: "error", name: "NotAllowedError" }]);
  });
}

test("a credential outside the allow list is refused", async () => {
  const bg = setup();
  const allowed = randomBytes(16);
  const port = await request(bg, { op: "get", options: getOptions({ allowCredentials: [{ type: "public-key", id: b64u(allowed) }] }) });
  const wire = bg.natives[0].sent[0];
  assert.deepEqual(wire.allowed, [b64(allowed)]);
  bg.natives[0].port.postMessage(getAnswer(wire));
  await waitFor(() => port.received.length > 0);
  assert.deepEqual(port.received, [{ kind: "error", name: "NotAllowedError" }]);
});

// --- create ------------------------------------------------------------------------------

test("create: the wire request, clean names, and a checked answer with credProps", async () => {
  const bg = setup();
  const userId = randomBytes(20);
  const excluded = randomBytes(16);
  const options = createOptions({
    rp: { id: "example.com", name: "Ex‮ample\u0000 Bank​" },
    user: { id: b64u(userId), name: "  user⁦@example.com\n", displayName: "Rafał W." },
    excludeCredentials: [{ type: "public-key", id: b64u(excluded) }],
    extensions: { credProps: true },
    attestation: "direct",
    authenticatorSelection: { residentKey: "required", userVerification: "required" },
  });
  const port = await request(bg, { op: "create", options });
  const wire = bg.natives[0].sent[0];
  assert.deepEqual(Object.keys(wire).sort(), [
    "algorithms", "client_data_json", "cmd", "excluded", "origin", "rid", "rp_id", "title",
    "user_display_name", "user_handle", "user_name", "v",
  ]);
  assert.equal(wire.cmd, "passkey_create");
  assert.equal(wire.user_handle, b64(userId));
  assert.deepEqual(wire.excluded, [b64(excluded)]);
  assert.deepEqual(wire.algorithms, [-7, -257]);
  assert.equal(wire.user_name, "user @example.com");
  assert.equal(wire.user_display_name, "Rafał W.");
  assert.equal(wire.title, "Ex ample Bank");
  const clientData = JSON.parse(Buffer.from(wire.client_data_json, "base64").toString("utf8"));
  assert.deepEqual(clientData, { type: "webauthn.create", challenge: options.challenge, origin: ORIGIN, crossOrigin: false });

  const authenticator = createSyntheticAuthenticator();
  bg.natives[0].port.postMessage(ok(authenticator.create(wire)));
  await flush();
  const [reply] = port.received;
  assert.equal(reply.kind, "result");
  assert.equal(reply.op, "create");
  assert.equal(reply.item, undefined, "the item ID stays in the extension");
  assert.deepEqual(reply.credential.clientExtensionResults, { credProps: { rk: true } });
  assert.equal(reply.credential.publicKeyAlgorithm, -7);
  assert.deepEqual(reply.credential.transports, ["internal"]);
});

test("create: an untitled RP gets the RP ID as title", async () => {
  const bg = setup();
  await request(bg, { op: "create", options: createOptions({ rp: { id: "example.com", name: "​ ‮" } }) });
  assert.equal(bg.natives[0].sent[0].title, "example.com");
});

test("create: an empty pubKeyCredParams means ES256 and RS256", async () => {
  const bg = setup();
  await request(bg, { op: "create", options: createOptions({ pubKeyCredParams: [] }) });
  assert.deepEqual(bg.natives[0].sent[0].algorithms, [-7, -257]);
});

const BAD_CREATED = {
  "an excluded credential": (wire, data) => {
    return { ...data, credential_id: wire.excluded[0] };
  },
  "another credential ID than in the authenticator data": (wire, data) => ({ ...data, credential_id: b64(randomBytes(16)) }),
  "another algorithm": (wire, data) => ({ ...data, algorithm: -257 }),
  "no item": (wire, data) => ({ ...data, item: undefined }),
  "authenticator data without the attested flag": (wire, data) => {
    const auth = Buffer.from(data.authenticator_data, "base64");
    auth[32] &= ~0x40;
    return { ...data, authenticator_data: b64(auth) };
  },
  "an attestation object of other data": (wire, data) => ({ ...data, attestation_object: b64(Buffer.from("not cbor")) }),
};

for (const [name, change] of Object.entries(BAD_CREATED)) {
  test(`create answer with ${name}: NotAllowedError`, async () => {
    const bg = setup();
    const excluded = randomBytes(16);
    const port = await request(bg, { op: "create", options: createOptions({ excludeCredentials: [{ type: "public-key", id: b64u(excluded) }] }) });
    const wire = bg.natives[0].sent[0];
    const created = createSyntheticAuthenticator().create(wire);
    if (name === "an excluded credential") {
      // The authenticator data must name the same ID, so build it again.
      const auth = Buffer.from(created.authenticator_data, "base64");
      excluded.copy(auth, 55);
      created.authenticator_data = b64(auth);
    }
    bg.natives[0].port.postMessage(ok(change(wire, created)));
    await waitFor(() => port.received.length > 0);
    assert.deepEqual(port.received, [{ kind: "error", name: "NotAllowedError" }]);
  });
}

// --- cancel, navigation, deadline ------------------------------------------------------

test("the page closes its port: the native port closes and a late answer goes nowhere", async () => {
  const bg = setup();
  const port = await request(bg, { op: "get", options: getOptions() });
  const native = bg.natives[0];
  port.disconnect();
  await flush();
  assert.equal(native.disconnected, true, "the host sees the end of its input");
  // The app answers anyway (too late).
  assert.throws(() => native.port.postMessage(getAnswer(native.sent[0])));
  await flush();
  assert.equal(port.received.length, 0);
});

test("the tab went to another origin before the answer: nothing delivered", async () => {
  const bg = setup();
  const port = await request(bg, { op: "get", options: getOptions() });
  bg.tabs.set(5, "https://evil.example/");
  bg.natives[0].port.postMessage(getAnswer(bg.natives[0].sent[0]));
  await flush();
  assert.equal(port.received.length, 0);
  await waitFor(() => port.closed);
  assert.equal(port.closed, true);
  assert.equal(bg.badge.text, "", "no badge for a sign-in");
});

test("the document that asked is gone (same origin, new document): nothing delivered", async () => {
  const bg = setup();
  const port = await request(bg, { op: "get", options: getOptions() });
  bg.documents.delete("DOC-1");
  bg.documents.set("DOC-2", ORIGIN);
  bg.natives[0].port.postMessage(getAnswer(bg.natives[0].sent[0]));
  await flush();
  assert.equal(port.received.length, 0);
  await waitFor(() => port.closed);
  assert.equal(port.closed, true);
});

test("a created passkey that the page did not get shows a badge", async () => {
  const bg = setup();
  const port = await request(bg, { op: "create", options: createOptions() });
  const wire = bg.natives[0].sent[0];
  bg.tabs.delete(5);
  bg.natives[0].port.postMessage(ok(createSyntheticAuthenticator().create(wire)));
  await flush();
  assert.equal(port.received.length, 0);
  assert.equal(bg.badge.text, "!");
  assert.match(bg.badge.title, /passkey is in Apassy, but the page did not get it/);
});

test("the tab navigated before the request reached the app: nothing is sent", async () => {
  const bg = setup();
  bg.tabs.set(5, "https://evil.example/");
  const port = await request(bg, { op: "get", options: getOptions() });
  assert.equal(bg.natives.length, 0);
  await waitFor(() => port.closed);
  assert.equal(port.closed, true);
});

test("the deadline: the page timeout is clamped to 30 s, then NotAllowedError and the native port closes", async () => {
  const bg = setup();
  const port = await request(bg, { op: "get", options: getOptions({ timeout: 1000 }) });
  await bg.clock.advance(29_999);
  assert.equal(port.received.length, 0);
  assert.equal(bg.natives[0].disconnected, false);
  await bg.clock.advance(1);
  assert.deepEqual(port.received, [{ kind: "error", name: "NotAllowedError" }]);
  assert.equal(bg.natives[0].disconnected, true);
});

test("the deadline is at most 180 s", async () => {
  const bg = setup();
  const port = await request(bg, { op: "get", options: getOptions({ timeout: 3_600_000 }) });
  await bg.clock.advance(179_999);
  assert.equal(port.received.length, 0);
  await bg.clock.advance(1);
  assert.deepEqual(port.received, [{ kind: "error", name: "NotAllowedError" }]);
});

test("a new request of the same tab ends the old one", async () => {
  const bg = setup();
  const first = await request(bg, { op: "get", options: getOptions() });
  const second = await request(bg, { op: "get", options: getOptions() });
  assert.deepEqual(first.received, [{ kind: "error", name: "NotAllowedError" }]);
  assert.equal(bg.natives[0].disconnected, true);
  assert.equal(bg.natives[1].disconnected, false);
  // The old answer comes too late and the new one still works.
  bg.natives[1].port.postMessage(getAnswer(bg.natives[1].sent[0]));
  await flush();
  assert.equal(second.received[0].kind, "result");
});

test("requests of two tabs run side by side", async () => {
  const bg = setup();
  bg.tabs.set(6, `${ORIGIN}/other`);
  bg.documents.set("DOC-2", ORIGIN);
  const first = await request(bg, { op: "get", options: getOptions() });
  const second = await request(bg, { op: "get", options: getOptions() }, senderFor(ORIGIN, { tab: { id: 6, url: `${ORIGIN}/other` }, documentId: "DOC-2" }));
  assert.equal(first.received.length, 0);
  assert.equal(second.received.length, 0);
  assert.equal(bg.natives.length, 2);
});

test("a second message on the same port ends the request", async () => {
  const bg = setup();
  const port = await request(bg, { op: "get", options: getOptions() });
  port.postMessage({ op: "get", options: getOptions() });
  await flush();
  assert.deepEqual(port.received, [{ kind: "error", name: "NotAllowedError" }]);
  assert.equal(bg.natives[0].disconnected, true);
  assert.equal(bg.natives.length, 1);
});

test("no native host: a fallback (nothing reached the app)", async () => {
  const bg = setup();
  bg.setNative("missing");
  const port = await request(bg, { op: "get", options: getOptions() });
  await flush();
  assert.deepEqual(port.received, [{ kind: "fallback" }]);
});

test("the host ends without an answer: NotAllowedError (it may have shown the owner check)", async () => {
  const bg = setup();
  const port = await request(bg, { op: "get", options: getOptions() });
  bg.natives[0].port.disconnect("Native host has exited.");
  await flush();
  assert.deepEqual(port.received, [{ kind: "error", name: "NotAllowedError" }]);
});

test("one native port per request", async () => {
  const bg = setup();
  const authenticator = createSyntheticAuthenticator();
  bg.setHost((wire, record) => record.port.postMessage(ok(authenticator.create(wire))));
  await request(bg, { op: "create", options: createOptions() });
  bg.tabs.set(5, `${ORIGIN}/login`);
  await request(bg, { op: "create", options: createOptions() });
  assert.equal(bg.natives.length, 2);
  assert.deepEqual(bg.natives.map((n) => n.sent.length), [1, 1]);
  assert.ok(bg.natives.every((n) => n.disconnected));
  assert.notEqual(bg.natives[0].sent[0].rid, bg.natives[1].sent[0].rid);
});

// --- turning passkeys on and off ----------------------------------------------------------

test("passkeys turn on only with the permission, and register MAIN + ISOLATED top-frame scripts", async () => {
  const bg = loadBackground();
  assert.deepEqual(await bg.handle({ type: "passkeys_state" }), { ok: true, code: "ok", message: "", on: false });
  // Before the grant: only the wish is noted.
  assert.equal((await bg.handle({ type: "passkeys", on: true })).on, false);
  assert.equal(bg.registered.size, 0);
  // The owner grants in the browser prompt.
  bg.granted.add("https://*/*");
  bg.granted.add("http://localhost/*");
  bg.chrome.permissions.onAdded.fire({ origins: ["https://*/*", "http://localhost/*"] });
  await flush();
  const scripts = [...bg.registered.values()].sort((a, b) => a.id.localeCompare(b.id));
  assert.deepEqual(scripts, [
    { id: "apassy-passkey-bridge", js: ["passkey-bridge.js"], world: "ISOLATED", matches: ["https://*/*", "http://localhost/*"], runAt: "document_start", allFrames: false, matchOriginAsFallback: false, persistAcrossSessions: true },
    { id: "apassy-passkey-page", js: ["passkey-page.js"], world: "MAIN", matches: ["https://*/*", "http://localhost/*"], runAt: "document_start", allFrames: false, matchOriginAsFallback: false, persistAcrossSessions: true },
  ]);
  assert.equal((await bg.handle({ type: "passkeys_state" })).on, true);
  assert.equal((await bg.handle({ type: "passkeys", on: false })).on, false);
  assert.equal(bg.registered.size, 0);
});

test("a grant without a wish from the popup does not turn passkeys on", async () => {
  const bg = loadBackground();
  bg.granted.add("https://*/*");
  bg.chrome.permissions.onAdded.fire({ origins: ["https://*/*"] });
  await flush();
  assert.equal(bg.registered.size, 0);
});

test("removing the site access in the browser turns passkeys off", async () => {
  const bg = loadBackground({ permissions: ["https://*/*"] });
  assert.equal((await bg.handle({ type: "passkeys", on: true })).on, true);
  assert.deepEqual([...bg.registered.values()][0].matches, ["https://*/*"]);
  bg.granted.clear();
  bg.chrome.permissions.onRemoved.fire({ origins: ["https://*/*"] });
  await flush();
  assert.equal(bg.registered.size, 0);
});

test("a failed read after a removal in the browser does not turn passkeys off", async () => {
  const bg = loadBackground({ permissions: ["https://*/*"] });
  assert.equal((await bg.handle({ type: "passkeys", on: true })).on, true);
  const stored = bg.storage.get("passkeySwitch");
  bg.apiFaults.permissions = 1_000;
  bg.chrome.permissions.onRemoved.fire({ origins: ["https://example.com/*"] });
  await flush();
  assert.equal(bg.registered.size, 2, "the scripts stay registered");
  assert.deepEqual(bg.storage.get("passkeySwitch"), stored, "no off was stored from an error");
  // The browser answers again: a real removal still turns passkeys off.
  bg.apiFaults.permissions = 0;
  bg.granted.clear();
  bg.chrome.permissions.onRemoved.fire({ origins: ["https://*/*"] });
  await flush();
  assert.equal(bg.registered.size, 0);
  assert.equal(bg.storage.get("passkeySwitch").on, false);
});

test("turning off ends an open passkey request", async () => {
  const bg = setup({ permissions: ["https://*/*"] });
  await bg.handle({ type: "passkeys", on: true });
  const port = await request(bg, { op: "get", options: getOptions() });
  await bg.handle({ type: "passkeys", on: false });
  await flush();
  assert.deepEqual(port.received, [{ kind: "error", name: "NotAllowedError" }]);
  assert.equal(bg.natives[0].disconnected, true);
});

// --- the stored switch ------------------------------------------------------------------

test("switch migration: no stored switch with both scripts and the grant turns into on, once", async () => {
  const bg = setup();
  bg.storage.delete("passkeySwitch");
  const port = await request(bg, { op: "get", options: getOptions() });
  assert.equal(bg.natives.length, 1);
  assert.equal(bg.natives[0].sent[0].cmd, "passkey_get");
  assert.equal(port.received.length, 0);
  assert.deepEqual(bg.storage.get("passkeySwitch"), { on: true, generation: 1 });
  // Later reads keep the stored switch and write nothing new.
  const writes = bg.log.filter((e) => e.op === "storage.set").length;
  assert.equal((await bg.handle({ type: "passkeys_state" })).on, true);
  assert.equal(bg.log.filter((e) => e.op === "storage.set").length, writes);
});

test("switch migration: no stored switch and no registered scripts stores off and refuses", async () => {
  const bg = setup();
  bg.storage.delete("passkeySwitch");
  bg.registered.clear();
  const port = await request(bg, { op: "get", options: getOptions() });
  assert.deepEqual(port.received, [{ kind: "fallback" }]);
  assert.equal(bg.natives.length, 0);
  assert.deepEqual(bg.storage.get("passkeySwitch"), { on: false, generation: 1 });
  // A later registration alone (no turn on) does not bring it back.
  bg.registered.set("x", {});
  assert.equal((await bg.handle({ type: "passkeys_state" })).on, false);
});

test("not_running: the popup shows the cause that the host names", async () => {
  for (const message of ["Restart Apassy to finish its update.", "Open Apassy to fill logins."]) {
    const bg = setup();
    bg.setHost((wire, record) => {
      record.port.postMessage({ ok: false, code: "not_running", message, data: { type: "none" } });
    });
    const reply = await bg.handle({ type: "state" });
    assert.equal(reply.state, "not_running");
    assert.equal(reply.message, message);
  }
  // Without a message, the text of the extension.
  const bg = setup();
  bg.setHost((wire, record) => {
    record.port.postMessage({ ok: false, code: "not_running", data: { type: "none" } });
  });
  assert.equal((await bg.handle({ type: "state" })).message, "Open Apassy to fill logins.");
});

// The first read after an update migrates; the browser can fail a read then.
async function migrate(bg) {
  const read = bg.internals.readPasskeySwitch();
  await flush();
  await bg.clock.advance(5_000);
  return read;
}

for (const api of ["scripts", "permissions"]) {
  test(`switch migration: a transient ${api} read error does not turn passkeys off`, async () => {
    const bg = setup();
    bg.storage.delete("passkeySwitch");
    bg.apiFaults[api] = 2;
    const state = await migrate(bg);
    assert.equal(bg.apiFaults[api], 0, "both failures were seen");
    assert.equal(state.on, true);
    assert.deepEqual(bg.storage.get("passkeySwitch"), { on: true, generation: 1 });
  });

  test(`switch migration: a ${api} read that keeps failing stores nothing and refuses`, async () => {
    const bg = setup();
    bg.storage.delete("passkeySwitch");
    bg.apiFaults[api] = 1_000;
    const state = await migrate(bg);
    assert.equal(state.on, false);
    assert.equal(bg.storage.has("passkeySwitch"), false, "no off was stored from an error");
    assert.equal(bg.log.filter((e) => e.op === "storage.set").length, 0);
    // The browser answers again: the next read migrates to on.
    bg.apiFaults[api] = 0;
    const next = await migrate(bg);
    assert.equal(next.on, true);
    assert.equal(next.generation, 1);
    assert.deepEqual(bg.storage.get("passkeySwitch"), { on: true, generation: 1 });
  });
}

test("a stored switch that is not valid refuses and is never migrated over", async () => {
  for (const bad of [{ on: "yes", generation: 1 }, { on: true, generation: -3 }, { on: true }, "on", 1]) {
    const bg = setup();
    bg.storage.set("passkeySwitch", bad);
    const port = await request(bg, { op: "get", options: getOptions() });
    assert.deepEqual(port.received, [{ kind: "fallback" }], JSON.stringify(bad));
    assert.equal(bg.natives.length, 0);
    assert.deepEqual(bg.storage.get("passkeySwitch"), bad);
  }
});

test("a switch that cannot be read fails closed: no request reaches the app, state is off", async () => {
  const bg = setup();
  bg.storageFaults.read = true;
  const port = await request(bg, { op: "get", options: getOptions() });
  assert.deepEqual(port.received, [{ kind: "fallback" }]);
  assert.equal(bg.natives.length, 0);
  assert.equal((await bg.handle({ type: "passkeys_state" })).on, false);
  assert.equal(await bg.internals.passkeyRequestAllowed({ generation: 1, peer: { origin: ORIGIN } }), false);
  // Read fine again: the stored switch (on, generation 1) is used as before.
  bg.storageFaults.read = false;
  assert.equal(await bg.internals.passkeyRequestAllowed({ generation: 1, peer: { origin: ORIGIN } }), true);
});

test("a read failure while the app answers status ends the request without the operation", async () => {
  const bg = setup();
  let held;
  bg.setHost((wire, record) => { if (wire.cmd === "status") held = record; });
  const port = bg.connect(senderFor(ORIGIN));
  port.postMessage({ op: "get", trustedGesture: true, options: getOptions() });
  await flush();
  assert.deepEqual(bg.natives[0].sent.map((w) => w.cmd), ["status"]);
  bg.storageFaults.read = true;
  held.port.postMessage({ ok: true, data: { type: "status", version: "0.5.8" } });
  await flush();
  assert.deepEqual(bg.natives[0].sent.map((w) => w.cmd), ["status"]);
  assert.deepEqual(port.received, [{ kind: "fallback" }]);
});

test("a stale port after off and on again: its generation is refused, nothing reaches the app", async () => {
  const bg = setup();
  const { passkeyRequestAllowed, readPasskeySwitch } = bg.internals;
  // A bridge opens its port while passkeys are on (generation 1) and waits.
  const stale = bg.connect(senderFor(ORIGIN));
  await flush();
  assert.equal((await bg.handle({ type: "passkeys", on: false })).on, false);
  assert.equal((await bg.handle({ type: "passkeys", on: true })).on, true);
  const now = await readPasskeySwitch();
  assert.deepEqual({ ...now }, { on: true, generation: 3 });
  // Turning off ended the open port at once.
  await waitFor(() => stale.closed);
  assert.deepEqual(stale.received, [{ kind: "error", name: "NotAllowedError" }]);
  assert.equal(bg.natives.length, 0);
  // A session that still carried generation 1 is refused at every check; the
  // current generation passes.
  assert.equal(await passkeyRequestAllowed({ generation: 1, peer: { origin: ORIGIN } }), false);
  assert.equal(await passkeyRequestAllowed({ generation: 2, peer: { origin: ORIGIN } }), false);
  assert.equal(await passkeyRequestAllowed({ generation: 3, peer: { origin: ORIGIN } }), true);
  // A new port gets the new generation and works.
  await request(bg, { op: "get", options: getOptions() });
  assert.equal(bg.natives.length, 1);
  assert.equal(bg.natives[0].sent[0].cmd, "passkey_get");
});

test("a generation change while the app answers status keeps the operation from the app", async () => {
  const bg = setup();
  let held;
  bg.setHost((wire, record) => { if (wire.cmd === "status") held = record; });
  const port = bg.connect(senderFor(ORIGIN));
  port.postMessage({ op: "get", trustedGesture: true, options: getOptions() });
  await flush();
  // Off and on behind the back of the session (as a second worker or a lost
  // event would): only the stored generation changes.
  bg.storage.set("passkeySwitch", { on: true, generation: 7 });
  held.port.postMessage({ ok: true, data: { type: "status", version: "0.5.8" } });
  await flush();
  assert.deepEqual(bg.natives[0].sent.map((w) => w.cmd), ["status"]);
  assert.deepEqual(port.received, [{ kind: "fallback" }]);
});

// Runs `during()` at the n-th call of chrome.<api>.<name>, and answers that call
// only when `during()` has settled. An error of `during()` is kept in `failure`
// (the extension would only see a refused check).
function holdCall(bg, api, name, n, during) {
  const real = bg.chrome[api][name];
  const state = { calls: 0, failure: null };
  bg.chrome[api][name] = async (...args) => {
    state.calls += 1;
    if (state.calls === n) {
      try { await during(); } catch (error) { state.failure = error; }
    }
    return real(...args);
  };
  return state;
}

// A turn off or a new generation while a request checks its scripts or origin
// grant. A plain get checks twice before the app (2 script reads, 4 grant reads):
// each of those awaits gets the change once.
const CHANGES = {
  // The off is stored; unregistering the scripts is held, so the turn off has
  // not ended the open requests yet.
  "off stored": (bg) => {
    const unregister = bg.chrome.scripting.unregisterContentScripts;
    const held = [];
    bg.chrome.scripting.unregisterContentScripts = (details) =>
      new Promise((resolve) => held.push(() => resolve(unregister(details))));
    let off;
    return {
      during: async () => {
        off = bg.handle({ type: "passkeys", on: false });
        await waitFor(() => bg.storage.get("passkeySwitch").on === false);
      },
      after: async () => {
        await waitFor(() => held.length > 0);
        held.forEach((release) => release());
        assert.equal((await off).on, false);
        assert.deepEqual(bg.storage.get("passkeySwitch"), { on: false, generation: 2 });
        assert.equal(bg.registered.size, 0);
      },
    };
  },
  // The turn off began, but its write is not stored yet: the stored switch still
  // says on.
  "off being stored": (bg) => {
    const set = bg.chrome.storage.local.set;
    const held = [];
    let off;
    let seen;
    return {
      during: async () => {
        bg.chrome.storage.local.set = (items) => new Promise((resolve) => held.push(() => resolve(set(items))));
        off = bg.handle({ type: "passkeys", on: false });
        await waitFor(() => held.length > 0);
        seen = structuredClone(bg.storage.get("passkeySwitch"));
      },
      after: async () => {
        assert.deepEqual(seen, { on: true, generation: 1 });
        held.forEach((release) => release());
        assert.equal((await off).on, false);
        assert.deepEqual(bg.storage.get("passkeySwitch"), { on: false, generation: 2 });
      },
    };
  },
  // Off and on behind the back of this worker: only the stored generation changes.
  "new generation": (bg) => ({
    during: async () => { bg.storage.set("passkeySwitch", { on: true, generation: 9 }); },
    after: async () => {},
  }),
};

for (const [change, make] of Object.entries(CHANGES)) {
  for (const [api, name, count] of [["scripting", "getRegisteredContentScripts", 2], ["permissions", "contains", 4]]) {
    for (let n = 1; n <= count; n += 1) {
      test(`${change} during ${name} #${n} of a request: no native port, a fallback`, async () => {
        const bg = setup();
        const { during, after } = make(bg);
        const hold = holdCall(bg, api, name, n, during);
        const port = bg.connect(senderFor(ORIGIN));
        port.postMessage({ op: "get", options: getOptions() });
        await waitFor(() => port.received.length > 0);
        assert.equal(hold.failure, null);
        assert.ok(hold.calls >= n, `${name} was called ${hold.calls} times`);
        assert.deepEqual(port.received, [{ kind: "fallback" }]);
        assert.equal(bg.natives.length, 0);
        await after();
        await flush();
        assert.equal(bg.natives.length, 0);
        assert.deepEqual(port.received, [{ kind: "fallback" }]);
      });
    }
  }
}

test("without a change during the checks, the same request reaches the app", async () => {
  const bg = setup();
  const grants = holdCall(bg, "permissions", "contains", 0, async () => {});
  const scripts = holdCall(bg, "scripting", "getRegisteredContentScripts", 0, async () => {});
  await request(bg, { op: "get", options: getOptions() });
  assert.equal(grants.calls, 4);
  assert.equal(scripts.calls, 2);
  assert.equal(bg.natives.length, 1);
  assert.deepEqual(bg.natives[0].sent.map((w) => w.cmd), ["passkey_get"]);
});

test("turning off stores the switch off before it unregisters the scripts; on registers first", async () => {
  const bg = loadBackground({ permissions: ["https://*/*"] });
  assert.equal((await bg.handle({ type: "passkeys", on: true })).on, true);
  const onLog = bg.log.map((e) => e.op === "storage.set" ? `set:${e.value.on}:${e.value.generation}` : e.op);
  assert.ok(onLog.lastIndexOf("register") < onLog.indexOf("set:true:1"), onLog.join(","));
  bg.log.length = 0;
  assert.equal((await bg.handle({ type: "passkeys", on: false })).on, false);
  const offLog = bg.log.map((e) => e.op === "storage.set" ? `set:${e.value.on}:${e.value.generation}` : e.op);
  assert.deepEqual(offLog, ["set:false:2", "unregister"]);
  assert.deepEqual(bg.storage.get("passkeySwitch"), { on: false, generation: 2 });
});

test("a failed switch write: turning on fails and unregisters, turning off still unregisters", async () => {
  const bg = loadBackground({ permissions: ["https://*/*"] });
  bg.storageFaults.write = true;
  const on = await bg.handle({ type: "passkeys", on: true });
  assert.equal(on.ok, false);
  assert.equal(on.on, false);
  assert.equal(bg.registered.size, 0);
  bg.storageFaults.write = false;
  assert.equal((await bg.handle({ type: "passkeys", on: true })).on, true);
  bg.storageFaults.write = true;
  assert.equal((await bg.handle({ type: "passkeys", on: false })).on, false);
  assert.equal(bg.registered.size, 0);
  // The switch still says on (the write failed), but without the scripts no
  // request reaches the app.
  bg.tabs.set(5, `${ORIGIN}/login`);
  bg.documents.set("DOC-1", ORIGIN);
  const port = await request(bg, { op: "get", options: getOptions() });
  assert.deepEqual(port.received, [{ kind: "fallback" }]);
  assert.equal(bg.natives.length, 0);
});

// --- turning off when its protections fail ---------------------------------------

// unregisterContentScripts rejects (the browser could not remove the scripts).
function failUnregister(bg) {
  bg.chrome.scripting.unregisterContentScripts = async () => { throw new Error("unregister failed"); };
}

test("turning off: switch write and unregister both fail, so on stays true, and the open request still ends", async () => {
  const bg = setup();
  const port = await request(bg, { op: "get", options: getOptions() });
  assert.equal(bg.natives.length, 1);
  bg.storageFaults.write = true;
  failUnregister(bg);
  const off = await bg.handle({ type: "passkeys", on: false });
  assert.equal(off.ok, false);
  assert.equal(off.on, true);
  assert.equal(off.code, "fill_failed");
  assert.equal(bg.registered.size, 2);
  assert.deepEqual(bg.storage.get("passkeySwitch"), { on: true, generation: 1 });
  await flush();
  assert.deepEqual(port.received, [{ kind: "error", name: "NotAllowedError" }]);
  assert.equal(bg.natives[0].disconnected, true);
});

test("turning off: a failed write and a failed script read never count as absent scripts", async () => {
  const bg = setup();
  bg.storageFaults.write = true;
  // The read fails: unregistering finds nothing to remove, and absence is unknown.
  bg.chrome.scripting.getRegisteredContentScripts = async () => { throw new Error("read failed"); };
  const off = await bg.handle({ type: "passkeys", on: false });
  assert.equal(off.ok, false);
  assert.equal(off.on, true);
  assert.equal(bg.registered.size, 2);
});

test("turning off: only the switch write fails, the scripts go, so it is off", async () => {
  const bg = setup();
  const port = await request(bg, { op: "get", options: getOptions() });
  bg.storageFaults.write = true;
  const off = await bg.handle({ type: "passkeys", on: false });
  assert.equal(off.ok, true);
  assert.equal(off.on, false);
  assert.equal(bg.registered.size, 0);
  assert.deepEqual(bg.storage.get("passkeySwitch"), { on: true, generation: 1 });
  await flush();
  assert.deepEqual(port.received, [{ kind: "error", name: "NotAllowedError" }]);
});

test("turning off: only unregistering fails, the off is stored, so it is off and requests fall back", async () => {
  const bg = setup();
  const port = await request(bg, { op: "get", options: getOptions() });
  failUnregister(bg);
  const off = await bg.handle({ type: "passkeys", on: false });
  assert.equal(off.ok, true);
  assert.equal(off.on, false);
  assert.equal(bg.registered.size, 2);
  assert.deepEqual(bg.storage.get("passkeySwitch"), { on: false, generation: 2 });
  await flush();
  assert.deepEqual(port.received, [{ kind: "error", name: "NotAllowedError" }]);
  const later = await request(bg, { op: "get", options: getOptions() });
  assert.deepEqual(later.received, [{ kind: "fallback" }]);
  assert.equal(bg.natives.length, 1);
  assert.equal((await bg.handle({ type: "passkeys_state" })).on, false);
});

// --- held unsafe-browser passkey requests and the switch ---------------------------

// A passkey get that the app refused as unsafe_browser: it is held on its own
// native port. The app answers nothing else by itself; the test answers on
// `app().port`.
async function heldPasskeyGet(bg) {
  let app;
  bg.setHost((wire, record) => {
    app = record;
    if (wire.cmd === "passkey_get" && !Object.hasOwn(wire, "bypass_nonce")) {
      record.port.postMessage(fail("unsafe_browser", "Owner permission required"));
    }
  });
  const port = await request(bg, { op: "get", options: getOptions() });
  await flush();
  assert.deepEqual(bg.natives[0].sent.map((w) => w.cmd), ["passkey_get"]);
  assert.equal(port.received.length, 0);
  return { port, app: () => app };
}

const WAITING = ok({ type: "bypass", remaining: null });
const APPROVED = ok({ type: "bypass", remaining: 1 });

// Where the change comes: before the next post of the held request.
const HELD_STEPS = {
  // The owner clicks Allow once after the change: no approval request goes.
  "the approval request": async (bg, { change }) => {
    await change();
    const reply = await bg.handle({ type: "bypass_request", scope: "once" });
    assert.equal(reply.ok, false);
  },
  // The app approves after the change: the retry of the full request does not go.
  "the approved retry": async (bg, { app, change }) => {
    assert.equal((await bg.handle({ type: "bypass_request", scope: "once" })).ok, true);
    await flush();
    await change();
    app().port.postMessage(APPROVED);
    await flush();
  },
  // The app has not approved yet; the change comes before the status poll.
  "the status poll": async (bg, { app, change }) => {
    assert.equal((await bg.handle({ type: "bypass_request", scope: "once" })).ok, true);
    await flush();
    app().port.postMessage(WAITING);
    await flush();
    await change();
    await bg.clock.advance(500);
  },
  // The status poll went; the app approves in its answer after the change: the
  // retry of the full request does not go.
  "the retry after a status poll": async (bg, { app, change }) => {
    assert.equal((await bg.handle({ type: "bypass_request", scope: "once" })).ok, true);
    await flush();
    app().port.postMessage(WAITING);
    await flush();
    await bg.clock.advance(500);
    assert.deepEqual(bg.natives[0].sent.map((w) => w.cmd), ["passkey_get", "bypass_request", "bypass_status"]);
    await change();
    app().port.postMessage(APPROVED);
    await flush();
  },
};

const HELD_CHANGES = {
  // The turn off began; its write is held, so it has not ended the requests yet.
  "turn off": (bg) => {
    const set = bg.chrome.storage.local.set;
    const held = [];
    let off;
    return {
      change: async () => {
        bg.chrome.storage.local.set = (items) => new Promise((resolve) => held.push(() => resolve(set(items))));
        off = bg.handle({ type: "passkeys", on: false });
        await waitFor(() => held.length > 0);
      },
      after: async () => {
        held.forEach((release) => release());
        assert.equal((await off).on, false);
        assert.deepEqual(bg.storage.get("passkeySwitch"), { on: false, generation: 2 });
      },
    };
  },
  // Off and on behind the back of this worker: only the stored generation changes.
  "generation change": (bg) => ({
    change: async () => { bg.storage.set("passkeySwitch", { on: true, generation: 9 }); },
    after: async () => {},
  }),
};

for (const [step, run] of Object.entries(HELD_STEPS)) {
  for (const [name, make] of Object.entries(HELD_CHANGES)) {
    test(`held passkey request: a ${name} before ${step} ends it with a fallback, nothing more reaches the app`, async () => {
      const bg = setup();
      const { port, app } = await heldPasskeyGet(bg);
      const { change, after } = make(bg);
      let sentAtChange;
      await run(bg, {
        app,
        change: async () => {
          await change();
          sentAtChange = bg.natives[0].sent.length;
        },
      });
      await flush();
      const sent = () => bg.natives[0].sent;
      assert.equal(sent().length, sentAtChange, sent().map((w) => w.cmd).join(","));
      assert.equal(sent().filter((w) => w.cmd === "passkey_get").length, 1);
      assert.deepEqual(port.received, [{ kind: "fallback" }]);
      assert.equal(bg.natives[0].disconnected, true);
      assert.equal(bg.natives.length, 1);
      await after();
      // A later answer of the app or the end of the poll timer sends nothing.
      try { app().port.postMessage(APPROVED); } catch (_) { /* closed */ }
      await bg.clock.advance(1000);
      assert.equal(sent().length, sentAtChange);
      assert.equal(bg.natives.length, 1);
      assert.deepEqual(port.received, [{ kind: "fallback" }]);
    });
  }
}

test("held passkey request without a change: status poll, approval, and the retry reaches the app", async () => {
  const bg = setup();
  const { port, app } = await heldPasskeyGet(bg);
  assert.equal((await bg.handle({ type: "bypass_request", scope: "once" })).ok, true);
  await flush();
  app().port.postMessage(WAITING);
  await flush();
  await bg.clock.advance(500);
  assert.deepEqual(bg.natives[0].sent.map((w) => w.cmd), ["passkey_get", "bypass_request", "bypass_status"]);
  app().port.postMessage(APPROVED);
  await flush();
  const sent = bg.natives[0].sent;
  assert.deepEqual(sent.map((w) => w.cmd), ["passkey_get", "bypass_request", "bypass_status", "passkey_get"]);
  assert.deepEqual(sent[3], { ...sent[0], bypass_nonce: sent[1].bypass_nonce });
  app().port.postMessage(getAnswer(sent[3]));
  await waitFor(() => port.received.length > 0);
  assert.equal(port.received[0].kind, "result");
});

test("a held code fill retries as before, whatever the passkey switch says", async () => {
  const bg = setup();
  bg.storage.set("passkeySwitch", { on: false, generation: 4 });
  const seen = [];
  bg.setHost((wire, record) => {
    seen.push(wire);
    if (wire.cmd === "bypass_request") record.port.postMessage(APPROVED);
    else if (seen.length < 4) record.port.postMessage(fail("unsafe_browser", "Owner permission required"));
    else record.port.postMessage(fail("cancelled"));
  });
  const result = bg.context.askNative({ cmd: "fill_code", url: ORIGIN + "/login", item: 9 });
  await flush();
  assert.equal((await bg.handle({ type: "bypass_request", scope: "once" })).ok, true);
  await flush();
  await result;
  assert.deepEqual(seen.map((w) => w.cmd), ["fill_code", "fill_code", "bypass_request", "fill_code"]);
  assert.deepEqual(seen[1], seen[3]);
});

test("an origin whose host permission is gone is refused even with the switch on", async () => {
  const bg = setup();
  bg.granted.delete("https://*/*");
  const port = await request(bg, { op: "get", options: getOptions() });
  assert.deepEqual(port.received, [{ kind: "fallback" }]);
  assert.equal(bg.natives.length, 0);
});

test("the manifest asks for the passkey site access only as optional", async () => {
  const manifest = loadBackground().chrome.runtime.getManifest();
  assert.deepEqual(manifest.optional_host_permissions, ["https://*/*", "http://localhost/*"]);
  assert.deepEqual(manifest.permissions, ["nativeMessaging", "activeTab", "scripting", "storage"]);
  assert.equal(manifest.host_permissions, undefined);
  assert.equal(manifest.content_scripts, undefined);
  assert.ok(!JSON.stringify(manifest).includes("webAuthenticationProxy"));
});

// --- passwords unchanged, one-time codes ------------------------------------------------

function loginHost(bg, answers) {
  bg.setHost((request, record) => {
    const answer = answers[request.cmd];
    record.port.postMessage(typeof answer === "function" ? answer(request) : answer);
  });
}

test("state: the popup gets hasTotp only as a flag, and the login shape is unchanged without it", async () => {
  const bg = setup();
  loginHost(bg, {
    status: ok({ type: "status", vault: "unlocked", version: "0.3.6" }),
    logins: ok({ type: "logins", origin: ORIGIN, host: "login.example.com", logins: [
      { item: 1, title: "Plain", username: "a" },
      { item: 2, title: "With code", username: "b", has_totp: true, code: "123456", seed: "JBSWY3DPEHPK3PXP" },
    ] }),
  });
  const state = await bg.handle({ type: "state" });
  assert.deepEqual(state.logins, [
    { item: 1, title: "Plain", username: "a" },
    { item: 2, title: "With code", username: "b", hasTotp: true },
  ]);
  assert.ok(!JSON.stringify(state).includes("123456"));
  assert.ok(!JSON.stringify(state).includes("JBSWY3DPEHPK3PXP"));
});

test("a password fill keeps the native request but targets one exact browser document", async () => {
  const bg = setup();
  loginHost(bg, {
    fill: (r) => ok({ type: "fill", item: r.item, origin: ORIGIN, username: "u", password: "p4ss" }),
  });
  const scripts = [];
  bg.chrome.scripting.executeScript = async (details) => {
    scripts.push(details);
    return [{ documentId: "DOC-1", result: { ok: true, username: true, password: true } }];
  };
  const target = { tabId: 5, frameId: 0, documentId: "DOC-1", token: "11111111-1111-4111-8111-111111111111", url: `${ORIGIN}/login`, origin: ORIGIN };
  const reply = await bg.handle({ type: "fill", tabId: 5, url: `${ORIGIN}/login`, item: 7, target });
  assert.equal(reply.ok, true);
  assert.deepEqual(reply.filled, { username: true, password: true });
  assert.deepEqual(bg.natives[0].sent, [{ v: 1, cmd: "fill", url: `${ORIGIN}/login`, item: 7 }]);
  assert.ok(scripts.every((s) => s.target.documentIds[0] === "DOC-1"));
  assert.equal(scripts.at(-1).args[2], "fill");
});

test("a failed fill with the popup closed shows a badge for ten seconds", async () => {
  const bg = setup();
  const message = "The fill was cancelled. Nothing was filled.";
  loginHost(bg, { fill: { ok: false, code: "cancelled", message, data: { type: "none" } } });
  bg.chrome.scripting.executeScript = async () => [{ documentId: "DOC-1", result: { ok: true, username: true, password: true } }];
  const target = { tabId: 5, frameId: 0, documentId: "DOC-1", token: "11111111-1111-4111-8111-111111111111", url: `${ORIGIN}/login`, origin: ORIGIN };
  const reply = await bg.handle({ type: "fill", tabId: 5, url: `${ORIGIN}/login`, item: 7, target });
  assert.equal(reply.ok, false);
  assert.equal(reply.code, "cancelled");
  assert.equal(reply.message, message);
  assert.deepEqual(bg.badge, { text: "!", title: `Apassy: ${message}` });
  await bg.clock.advance(9_999);
  assert.deepEqual(bg.badge, { text: "!", title: `Apassy: ${message}` });
  await bg.clock.advance(1);
  assert.deepEqual(bg.badge, { text: "", title: "Apassy" });
});

test("fill code: the request, the fill in frame 0 with the code, and a reply without the code", async () => {
  const bg = setup();
  loginHost(bg, { fill_code: (r) => ok({ type: "code", item: r.item, origin: ORIGIN, code: "246810", remaining: 17 }) });
  bg.scripts.result = () => ({ ok: true, reason: "", fields: 1 });
  const reply = await bg.handle({ type: "fill_code", tabId: 5, url: `${ORIGIN}/login`, item: 9 });
  assert.deepEqual(reply, { ok: true, code: "ok", message: "Code filled.", filled: { fields: 1 } });
  const codeRequest = bg.natives[0].sent[0];
  assert.equal(Object.hasOwn(codeRequest, "bypass_nonce"), false);
  assert.equal(bg.natives[0].sent.length, 1);
  assert.deepEqual(codeRequest, { v: 1, cmd: "fill_code", url: `${ORIGIN}/login`, item: 9 });
  assert.equal(bg.scripts[0].func.name, "fillOneTimeCode");
  assert.deepEqual(bg.scripts[0].target, { tabId: 5, frameIds: [0] });
  assert.deepEqual(bg.scripts[0].args, [ORIGIN, "246810"]);
  assert.ok(!JSON.stringify(reply).includes("246810"));
});

const BAD_CODES = {
  "another origin": { origin: "https://evil.example" },
  "another item": { item: 10 },
  "letters in the code": { code: "12ab56" },
  "a short code": { code: "12345" },
  "a long code": { code: "123456789" },
  "another type": { type: "fill" },
};

for (const [name, change] of Object.entries(BAD_CODES)) {
  test(`fill code answer with ${name}: nothing filled`, async () => {
    const bg = setup();
    loginHost(bg, { fill_code: (r) => ok({ type: "code", item: r.item, origin: ORIGIN, code: "246810", remaining: 17, ...change }) });
    const reply = await bg.handle({ type: "fill_code", tabId: 5, url: `${ORIGIN}/login`, item: 9 });
    assert.equal(reply.ok, false);
    assert.equal(reply.code, "host_failed");
    assert.equal(bg.scripts.length, 0);
  });
}

test("fill code: the tab went elsewhere during the owner check, nothing filled", async () => {
  const bg = setup();
  loginHost(bg, {
    fill_code: (r) => {
      bg.tabs.set(5, "https://evil.example/");
      return ok({ type: "code", item: r.item, origin: ORIGIN, code: "246810", remaining: 17 });
    },
  });
  const reply = await bg.handle({ type: "fill_code", tabId: 5, url: `${ORIGIN}/login`, item: 9 });
  assert.deepEqual(reply, { ok: false, code: "page_changed", message: "The page changed. No code was filled." });
  assert.equal(bg.scripts.length, 0);
});

test("fill code: no field on the page is a message, and a cancel is the message of the app", async () => {
  const bg = setup();
  loginHost(bg, { fill_code: (r) => ok({ type: "code", item: r.item, origin: ORIGIN, code: "246810", remaining: 17 }) });
  bg.scripts.result = () => ({ ok: false, reason: "no_fields", fields: 0 });
  const reply = await bg.handle({ type: "fill_code", tabId: 5, url: `${ORIGIN}/login`, item: 9 });
  assert.deepEqual(reply, { ok: false, code: "no_code_field", message: "Apassy found no field for a one-time code on this page." });
  loginHost(bg, { fill_code: { ok: false, code: "cancelled", message: "The check was cancelled.", data: { type: "none" } } });
  const cancelled = await bg.handle({ type: "fill_code", tabId: 5, url: `${ORIGIN}/login`, item: 9 });
  assert.deepEqual(cancelled, { ok: false, code: "cancelled", message: "The check was cancelled." });
});

test("fill code needs a tab, a url, and an integer item", async () => {
  const bg = setup();
  for (const message of [
    { type: "fill_code", tabId: 5, url: `${ORIGIN}/login` },
    { type: "fill_code", tabId: 5, url: `${ORIGIN}/login`, item: "9" },
    { type: "fill_code", url: `${ORIGIN}/login`, item: 9 },
  ]) {
    assert.equal((await bg.handle(message)).code, "bad_request");
  }
  assert.equal(bg.natives.length, 0);
});

test("the passkey internals are pure helpers", () => {
  const { cleanText } = setup().internals;
  assert.equal(cleanText("a‮b⁦c\u0007d\ud800e", 64), "a b c d e");
  assert.equal(cleanText("x".repeat(200), 64).length, 64);
  assert.equal(cleanText("😀".repeat(100), 64), "😀".repeat(64));
});

const UNSAFE_BROWSER_MESSAGE = "This browser was started with remote debugging or a test extension, so other programs can control it. Apassy doesn't fill passkeys or codes there. Quit the browser and open it normally.";

for (const op of ["get", "create"]) {
  test(`unsafe browser ${op}: display the host message and retain fallback`, async () => {
    const bg = setup();
    const port = await request(bg, { op, options: op === "get" ? getOptions() : createOptions() });
    bg.natives[0].port.postMessage({ ok: false, code: "unsupported", message: UNSAFE_BROWSER_MESSAGE, data: { type: "none" } });
    await flush();
    assert.deepEqual(port.received, [{ kind: "fallback" }]);
    assert.equal(bg.badge.text, "!");
    assert.equal(bg.badge.title, `Apassy: ${UNSAFE_BROWSER_MESSAGE}`);
  });
}

test("unsafe browser code: preserve the actionable message for the popup", async () => {
  const bg = setup();
  loginHost(bg, { fill_code: { ok: false, code: "unsupported", message: UNSAFE_BROWSER_MESSAGE, data: { type: "none" } } });
  const reply = await bg.handle({ type: "fill_code", tabId: 5, url: `${ORIGIN}/login`, item: 1 });
  assert.equal(reply.ok, false);
  assert.equal(reply.message, UNSAFE_BROWSER_MESSAGE);
});

test("code binds only after Allow once and retries the exact packet on the same port", async () => {
  const bg = setup();
  const seen = [];
  bg.setHost((wire, record) => {
    seen.push(wire);
    if (wire.cmd === "bypass_request") {
      record.port.postMessage(ok({ type: "bypass", remaining: 1 }));
    } else if (seen.length < 4) {
      record.port.postMessage(fail("unsafe_browser", "Owner permission required"));
    } else {
      record.port.postMessage(fail("cancelled"));
    }
  });
  const result = bg.context.askNative({ cmd: "fill_code", url: ORIGIN + "/login", item: 9 });
  await flush();
  assert.equal(seen.length, 1);
  assert.equal(Object.hasOwn(seen[0], "bypass_nonce"), false);
  await bg.handle({ type: "bypass_request", scope: "once" });
  await flush();
  await result;
  assert.deepEqual(seen.map(w => w.cmd), ["fill_code", "fill_code", "bypass_request", "fill_code"]);
  assert.deepEqual(seen[1], seen[3]);
  assert.equal(seen[1].bypass_nonce, seen[2].bypass_nonce);
  assert.equal(bg.natives.length, 1);
});

// --- get extensions: prf and largeBlob --------------------------------------------------

const PRF_FIRST = randomBytes(32);
const PRF_SECOND = randomBytes(32);

async function extensionRequest(bg, extensions, allowed = [randomBytes(16)]) {
  const options = getOptions({ allowCredentials: allowed.map((id) => ({ type: "public-key", id: b64u(id) })), extensions });
  const port = await request(bg, { op: "get", options });
  return { port, wire: bg.natives.at(-1).sent[0] };
}

// An answer of the app for the first allowed credential of the wire.
function extensionAnswer(wire, extra) {
  return getAnswer(wire, { credential_id: wire.allowed[0], ...extra });
}

test("get with prf and largeBlob: the wire members, standard base64 values, base64url credential keys", async () => {
  const bg = setup();
  const id = randomBytes(16);
  const first = randomBytes(32);
  const second = randomBytes(1024);
  const mine = randomBytes(1);
  const { wire } = await extensionRequest(bg, {
    prf: { eval: { first: b64u(first), second: b64u(second) }, evalByCredential: { [b64u(id)]: { first: b64u(mine) } } },
    largeBlob: { read: true },
  }, [id]);
  assert.deepEqual(Object.keys(wire).sort(), ["allowed", "client_data_json", "cmd", "large_blob", "origin", "prf", "rid", "rp_id", "v"]);
  assert.deepEqual(wire.prf, {
    eval: { first: b64(first), second: b64(second) },
    eval_by_credential: { [b64u(id)]: { first: b64(mine) } },
  });
  assert.deepEqual(wire.large_blob, { read: true });

  // A write that fits the 64 KiB request of the host reaches the app.
  const write = await extensionRequest(setup(), { largeBlob: { write: b64u(randomBytes(40 * 1024)) } });
  assert.equal(Buffer.from(write.wire.large_blob.write, "base64").length, 40 * 1024);
  assert.equal(write.wire.prf, undefined);
});

test("get with empty prf inputs and an empty largeBlob write: the wire carries empty values", async () => {
  const bg = setup();
  const id = randomBytes(16);
  const { port, wire } = await extensionRequest(bg, {
    prf: { eval: { first: "", second: "" }, evalByCredential: { [b64u(id)]: { first: "" } } },
    largeBlob: { write: "" },
  }, [id]);
  assert.deepEqual(wire.prf, { eval: { first: "", second: "" }, eval_by_credential: { [b64u(id)]: { first: "" } } });
  assert.deepEqual(wire.large_blob, { write: "" });
  // The chosen credential has its own (empty) first input and no second one.
  bg.natives[0].port.postMessage(extensionAnswer(wire, { prf: { first: b64(PRF_FIRST) }, large_blob: { written: false } }));
  await flush();
  assert.equal(port.received[0].kind, "result");
  assert.deepEqual(port.received[0].credential.clientExtensionResults, {
    prf: { results: { first: b64u(PRF_FIRST) } },
    largeBlob: { written: false },
  });
});

test("an empty largeBlob write is answered written: false", async () => {
  const bg = setup();
  const { port, wire } = await extensionRequest(bg, { largeBlob: { write: "" } });
  bg.natives[0].port.postMessage(extensionAnswer(wire, { large_blob: { written: false } }));
  await flush();
  assert.equal(port.received[0].kind, "result");
  assert.deepEqual(port.received[0].credential.clientExtensionResults, { largeBlob: { written: false } });
});

test("get with prf: no inputs for any credential sends no prf", async () => {
  const bg = setup();
  const { wire } = await extensionRequest(bg, { prf: {} });
  assert.equal(wire.prf, undefined);
});

test("prf outputs reach the page as base64url results, with the algorithm of the passkey", async () => {
  const bg = setup();
  const { port, wire } = await extensionRequest(bg, { prf: { eval: { first: b64u(randomBytes(32)), second: b64u(randomBytes(32)) } } });
  bg.natives[0].port.postMessage(extensionAnswer(wire, {
    signature: b64(randomBytes(64)), algorithm: -8, prf: { first: b64(PRF_FIRST), second: b64(PRF_SECOND) },
  }));
  await flush();
  const [reply] = port.received;
  assert.equal(reply.kind, "result");
  assert.deepEqual(reply.credential.clientExtensionResults, { prf: { results: { first: b64u(PRF_FIRST), second: b64u(PRF_SECOND) } } });
  assert.equal(Buffer.from(reply.credential.signature, "base64url").length, 64);
});

test("prf outputs of evalByCredential: a second output only for a second input of that credential", async () => {
  const id = randomBytes(16);
  const extensions = { prf: { eval: { first: b64u(randomBytes(8)), second: b64u(randomBytes(8)) }, evalByCredential: { [b64u(id)]: { first: b64u(randomBytes(8)) } } } };
  const good = setup();
  const one = await extensionRequest(good, extensions, [id]);
  good.natives[0].port.postMessage(extensionAnswer(one.wire, { prf: { first: b64(PRF_FIRST) } }));
  await flush();
  assert.deepEqual(one.port.received[0].credential.clientExtensionResults, { prf: { results: { first: b64u(PRF_FIRST) } } });

  const bad = setup();
  const two = await extensionRequest(bad, extensions, [id]);
  bad.natives[0].port.postMessage(extensionAnswer(two.wire, { prf: { first: b64(PRF_FIRST), second: b64(PRF_SECOND) } }));
  await flush();
  assert.deepEqual(two.port.received, [{ kind: "error", name: "NotAllowedError" }]);
});

test("largeBlob outputs: data after a read, {} without data, written after a write", async () => {
  const blob = randomBytes(1000);
  for (const [extensions, output, expected] of [
    [{ largeBlob: { read: true } }, { data: b64(blob) }, { largeBlob: { blob: b64u(blob) } }],
    [{ largeBlob: { read: true } }, { data: null }, { largeBlob: {} }],
    [{ largeBlob: { read: true } }, {}, { largeBlob: {} }],
    // A read of a passkey without a blob: the app leaves the output out.
    [{ largeBlob: { read: true } }, undefined, { largeBlob: {} }],
    [{ largeBlob: { write: b64u(blob) } }, { written: true }, { largeBlob: { written: true } }],
    [{ largeBlob: { write: b64u(blob) } }, { written: false }, { largeBlob: { written: false } }],
    [{ largeBlob: { write: b64u(blob) } }, undefined, {}],
  ]) {
    const bg = setup();
    const { port, wire } = await extensionRequest(bg, extensions);
    bg.natives[0].port.postMessage(extensionAnswer(wire, output === undefined ? {} : { large_blob: output }));
    await flush();
    assert.equal(port.received[0].kind, "result", JSON.stringify(output));
    assert.deepEqual(port.received[0].credential.clientExtensionResults, expected);
  }
});

const BAD_EXTENSION_ANSWERS = {
  "prf outputs without prf inputs": [{}, { prf: { first: b64(PRF_FIRST) } }],
  "a prf output of 31 bytes": [{ prf: { eval: { first: b64u(randomBytes(8)) } } }, { prf: { first: b64(randomBytes(31)) } }],
  "a prf output of 64 bytes": [{ prf: { eval: { first: b64u(randomBytes(8)) } } }, { prf: { first: b64(randomBytes(64)) } }],
  "a prf output in base64url": [{ prf: { eval: { first: b64u(randomBytes(8)) } } }, { prf: { first: b64u(Buffer.alloc(32, 0xff)) } }],
  "a second prf output without a second input": [{ prf: { eval: { first: b64u(randomBytes(8)) } } }, { prf: { first: b64(PRF_FIRST), second: b64(PRF_SECOND) } }],
  "an unknown prf output member": [{ prf: { eval: { first: b64u(randomBytes(8)) } } }, { prf: { first: b64(PRF_FIRST), enabled: true } }],
  "a large blob output without a large blob input": [{}, { large_blob: { data: b64(randomBytes(4)) } }],
  "written after a read": [{ largeBlob: { read: true } }, { large_blob: { written: true } }],
  "data after a write": [{ largeBlob: { write: b64u(randomBytes(4)) } }, { large_blob: { data: b64(randomBytes(4)) } }],
  "a written that is not a boolean": [{ largeBlob: { write: b64u(randomBytes(4)) } }, { large_blob: { written: "yes" } }],
  "a blob above 64 KiB": [{ largeBlob: { read: true } }, { large_blob: { data: b64(randomBytes(64 * 1024 + 1)) } }],
  "an algorithm that is not a number": [{}, { algorithm: "EdDSA" }],
  "an algorithm that is a fraction": [{}, { algorithm: -7.5 }],
};

for (const [name, [extensions, overrides]] of Object.entries(BAD_EXTENSION_ANSWERS)) {
  test(`a get answer with ${name}: NotAllowedError, nothing delivered`, async () => {
    const bg = setup();
    const { port, wire } = await extensionRequest(bg, Object.keys(extensions).length ? extensions : undefined);
    bg.natives[0].port.postMessage(extensionAnswer(wire, overrides));
    await flush();
    assert.deepEqual(port.received, [{ kind: "error", name: "NotAllowedError" }]);
  });
}

test("signatures of other algorithms than ES256 pass for get: EdDSA, ES384, RS256", async () => {
  for (const [algorithm, size] of [[-8, 64], [-35, 103], [-257, 256], [-257, 512], [undefined, 70]]) {
    const bg = setup();
    const { port, wire } = await extensionRequest(bg, undefined);
    bg.natives[0].port.postMessage(extensionAnswer(wire, { signature: b64(randomBytes(size)), algorithm }));
    await flush();
    assert.equal(port.received[0].kind, "result", `${algorithm}`);
    assert.equal(Buffer.from(port.received[0].credential.signature, "base64url").length, size);
    assert.deepEqual(port.received[0].credential.clientExtensionResults, {});
  }
});
