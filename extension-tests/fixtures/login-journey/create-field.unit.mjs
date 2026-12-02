// "Use Strong Password" in the field panel: the worker route "login_create", with
// a mocked native host. The app makes the password and saves the login after its
// owner check; only then is the bound form filled. A declined or failed create
// fills nothing.
import assert from "node:assert/strict";
import { test } from "node:test";
import { loadBackground, senderFor } from "../passkey-bridge/mock-chrome.mjs";

const ORIGIN = "https://login.example.com";
const TOKEN = "11111111-1111-4111-8111-111111111111";
const URL = `${ORIGIN}/signup`;
const MADE = "made-by-apassy-not-in-replies";
const ok = (data) => ({ ok: true, code: "ok", message: "", data });
const fail = (code, message) => ({ ok: false, code, message, data: { type: "none" } });

function setup({ page = {} } = {}) {
  const bg = loadBackground({ permissions: [`${ORIGIN}/*`] });
  const local = {};
  bg.chrome.storage = { local: {
    get: async () => structuredClone(local),
    set: async (values) => Object.assign(local, structuredClone(values)),
  } };
  bg.chrome.permissions.getAll = async () => ({ origins: [...bg.granted] });
  bg.tabs.set(5, URL);
  bg.registered.set("apassy-login-suggestions", { id: "apassy-login-suggestions", matches: [`${ORIGIN}/*`], matchOriginAsFallback: true,
    js: ["login-target.js", "login-suggestions.js", "login-save.js"] });
  const calls = [];
  bg.chrome.scripting.executeScript = async (details) => {
    calls.push(structuredClone({ target: details.target, args: details.args }));
    const op = details.args?.[2];
    return [{ documentId: details.target.documentIds[0], result: op === "fill"
      ? { ok: true, username: true, password: true, passwords: 2 }
      : { ok: true, username: "new@example.com", hasPassword: false, passwordFields: 2, newPasswordFields: 2, ...page } }];
  };
  const api = bg.context.apassyLoginTest;
  const create = (message = {}, sender = senderFor(ORIGIN, { url: URL, tab: { id: 5, url: URL } })) =>
    api.handleLoginField({ type: "login_create", token: TOKEN, length: 20, symbols: true, trustedGesture: true, ...message }, sender);
  const fills = () => calls.filter((c) => c.args?.[2] === "fill");
  return { bg, create, fills };
}
const answer = (createReply) => (request, { port }) => port.postMessage(request.cmd === "status"
  ? ok({ type: "status", version: "0.5.22" }) : createReply(request));

test("the app makes and saves the login after its owner check; then both new password fields are filled", async () => {
  const { bg, create, fills } = setup();
  bg.setHost(answer((request) => ok({ type: "fill", item: 13, origin: ORIGIN, username: request.username, password: MADE })));
  const result = await create();
  assert.equal(result.ok, true);
  assert.deepEqual(bg.natives.map((n) => n.sent[0].cmd), ["status", "create"]);
  assert.deepEqual(bg.natives[1].sent[0], {
    v: 1, cmd: "create", url: URL, title: "login.example.com", username: "new@example.com", length: 20, symbols: true, trusted_gesture: true,
  });
  // One delivery, to the bound document and form, in mode "new" (password and confirmation).
  assert.equal(fills().length, 1);
  const [origin, token, , [fillOrigin, username, password, mode], inline] = fills()[0].args;
  assert.deepEqual([origin, token, fillOrigin, username, password, mode, inline], [ORIGIN, TOKEN, ORIGIN, "new@example.com", MADE, "new", true]);
  assert.deepEqual(fills()[0].target.documentIds, ["DOC-1"]);
  assert.equal(JSON.stringify(result).includes(MADE), false);
});

test("the length and symbols of the panel go to the app; the username comes from the form", async () => {
  const { bg, create } = setup({ page: { username: " owner@example.com " } });
  bg.setHost(answer((request) => ok({ type: "fill", item: 13, origin: ORIGIN, username: request.username, password: MADE })));
  assert.equal((await create({ length: 16, symbols: false })).ok, true);
  const sent = bg.natives[1].sent[0];
  assert.equal(sent.length, 16);
  assert.equal(sent.symbols, false);
  assert.equal(sent.username, "owner@example.com");
});

for (const [name, reply, message] of [
  ["the owner declines", fail("cancelled", "You cancelled the check in Apassy."), "You cancelled the check in Apassy."],
  ["the login already exists", fail("exists", "\"Example\" is in Apassy for this page with the username new@example.com. Nothing was saved."), /Nothing was saved/],
  ["the vault is locked", fail("vault_locked", "Unlock Apassy to fill logins."), "Unlock Apassy to fill logins."],
  ["the answer is lost", fail("host_failed", ""), /may be in Apassy/],
]) {
  test(`nothing is filled when ${name}`, async () => {
    const { bg, create, fills } = setup();
    bg.setHost(answer(() => reply));
    const result = await create();
    assert.equal(result.ok, false);
    assert.equal(result.code, reply.code);
    if (typeof message === "string") assert.equal(result.message, message);
    else assert.match(result.message, message);
    assert.equal(fills().length, 0);
  });
}

for (const [name, message] of [
  ["no trusted gesture", { trustedGesture: undefined }],
  ["a length under 12", { length: 11 }],
  ["a length over 64", { length: 65 }],
  ["a fractional length", { length: 20.5 }],
  ["symbols that are not a boolean", { symbols: "yes" }],
  ["a password in the message", { password: "from-the-page" }],
  ["a username in the message (it comes from the form)", { username: "attacker@example.com" }],
]) {
  test(`login_create refuses ${name} before the native host`, async () => {
    const { bg, create, fills } = setup();
    const result = await create(message);
    assert.equal(result.ok, false);
    assert.equal(bg.natives.length, 0);
    assert.equal(fills().length, 0);
  });
}

test("login_create needs a username and a new-password field on the bound form", async () => {
  for (const [page, code] of [[{ username: "  " }, "no_username"], [{ newPasswordFields: 0 }, "no_fields"], [{ ok: false }, "page_changed"]]) {
    const { bg, create } = setup({ page });
    const result = await create();
    assert.equal(result.code, code);
    assert.equal(bg.natives.length, 0);
  }
});

test("login_create from another extension or a cached document is refused", async () => {
  for (const override of [{ id: "another" }, { documentLifecycle: "cached" }]) {
    const { bg, create } = setup();
    const result = await create({}, senderFor(ORIGIN, { url: URL, tab: { id: 5, url: URL }, ...override }));
    assert.equal(result.ok, false);
    assert.equal(bg.natives.length, 0);
  }
});
