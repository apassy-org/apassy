// "Use Strong Password" in the field panel: the worker route "login_create", with
// a mocked native host. The app makes the password and saves the login after its
// owner check; only then is the bound form filled. A declined or failed create
// fills nothing.
import assert from "node:assert/strict";
import { test } from "node:test";
import { loadBackground, senderFor, waitFor } from "../passkey-bridge/mock-chrome.mjs";

const ORIGIN = "https://login.example.com";
const TOKEN = "11111111-1111-4111-8111-111111111111";
const URL = `${ORIGIN}/signup`;
const MADE = "made-by-apassy-not-in-replies";
const ok = (data) => ({ ok: true, code: "ok", message: "", data });
const fail = (code, message) => ({ ok: false, code, message, data: { type: "none" } });

function setup({ page = {}, rule = { ok: true, length: 20, symbols: true }, filled = { ok: true, username: true, password: true, passwords: 2, fields: 2 } } = {}) {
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
    return [{ documentId: details.target.documentIds[0], result: op === "fill" ? filled
      : op === "newPassword" ? rule
        : { ok: true, username: "new@example.com", hasPassword: false, passwordFields: 2, newPasswordFields: 2, ...page } }];
  };
  const api = bg.context.apassyLoginTest;
  const create = (message = {}, sender = senderFor(ORIGIN, { url: URL, tab: { id: 5, url: URL } })) =>
    api.handleLoginField({ type: "login_create", token: TOKEN, trustedGesture: true, ...message }, sender);
  const fills = () => calls.filter((c) => c.args?.[2] === "fill");
  return { bg, create, fills };
}
const answer = (createReply) => (request, { port }) => port.postMessage(request.cmd === "status"
  ? ok({ type: "status", version: "0.5.22" }) : createReply(request));

test("nothing is filled before the app answers create after its owner check; then both new password fields are", async () => {
  const { bg, create, fills } = setup();
  // The app holds its answer while the owner check is open.
  let held = null;
  bg.setHost((request, record) => {
    if (request.cmd === "status") record.port.postMessage(ok({ type: "status", version: "0.5.22" }));
    else held = { request, record };
  });
  const pending = create();
  await waitFor(() => held);
  assert.equal(held.request.cmd, "create");
  assert.equal(fills().length, 0, "no fill while the owner check is open");
  held.record.port.postMessage(ok({ type: "fill", item: 13, origin: ORIGIN, username: held.request.username, password: MADE }));
  const result = await pending;
  assert.equal(result.ok, true);
  assert.deepEqual(bg.natives.map((n) => n.sent[0].cmd), ["status", "create"]);
  assert.deepEqual(bg.natives[1].sent[0], {
    v: 1, cmd: "create", url: URL, title: "login.example.com", username: "new@example.com", length: 20, symbols: true, trusted_gesture: true,
  });
  // One delivery, to the bound document and form, in mode "new" (password and confirmation).
  assert.equal(fills().length, 1);
  // The page must still show the approved account (bindAccount).
  const [origin, token, , [fillOrigin, username, password, mode, bindAccount], inline] = fills()[0].args;
  assert.deepEqual([origin, token, fillOrigin, username, password, mode, bindAccount, inline], [ORIGIN, TOKEN, ORIGIN, "new@example.com", MADE, "new", true, true]);
  assert.deepEqual(fills()[0].target.documentIds, ["DOC-1"]);
  assert.equal(JSON.stringify(result).includes(MADE), false);
});

test("the username and the rule of the fields (length, symbols) come from the bound form", async () => {
  const { bg, create } = setup({ page: { username: " owner@example.com " }, rule: { ok: true, length: 16, symbols: false } });
  bg.setHost(answer((request) => ok({ type: "fill", item: 13, origin: ORIGIN, username: request.username, password: MADE })));
  assert.equal((await create()).ok, true);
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
  ["a length in the message (it comes from the form)", { length: 64 }],
  ["symbols in the message (they come from the form)", { symbols: false }],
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

test("login_create needs a username, a new-password field and a rule that the app can meet", async () => {
  for (const [options, code] of [[{ page: { username: "  " } }, "no_username"], [{ page: { newPasswordFields: 0 } }, "no_fields"],
    [{ page: { ok: false } }, "page_changed"], [{ rule: { ok: false, reason: "max_length" } }, "no_rule"],
    [{ rule: { ok: true, length: 65, symbols: true } }, "no_rule"], [{ rule: { ok: false, reason: "target" } }, "page_changed"]]) {
    const { bg, create } = setup(options);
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

test("a press the panel could not confirm still creates, but the app asks the owner again", async () => {
  const { bg, create, fills } = setup();
  bg.setHost(answer((request) => ok({ type: "fill", item: 13, origin: ORIGIN, username: request.username, password: MADE })));
  assert.equal((await create({ trustedGesture: false })).ok, true);
  // No trusted_gesture: no reuse of a recent owner check, and no version probe for it.
  assert.deepEqual(bg.natives.map((n) => n.sent[0]), [
    { v: 1, cmd: "create", url: URL, title: "login.example.com", username: "new@example.com", length: 20, symbols: true },
  ]);
  assert.equal(fills().length, 1);
});

test("a confirmation that the page replaced is reported: saved, not a plain success", async () => {
  const { bg, create } = setup({ filled: { ok: true, username: false, password: true, passwords: 1, fields: 2 } });
  bg.setHost(answer((request) => ok({ type: "fill", item: 13, origin: ORIGIN, username: request.username, password: MADE })));
  const result = await create();
  assert.deepEqual([result.ok, result.code, result.item, result.message], [false, "partial", 13, "Saved in Apassy. Confirmation not filled."]);
});

test("an account that changed on the page during the owner check gets nothing; the reply says so", async () => {
  const { bg, create } = setup({ filled: { ok: false, reason: "account_changed", username: false, password: false, passwords: 0, fields: 2 } });
  bg.setHost(answer((request) => ok({ type: "fill", item: 13, origin: ORIGIN, username: request.username, password: MADE })));
  const result = await create();
  assert.deepEqual([result.ok, result.code, result.item], [false, "account_changed", 13]);
  assert.match(result.message, /account on the page changed/);
});

test("rules that changed during the owner check: saved, nothing filled, and the reply says so", async () => {
  const { bg, create } = setup({ filled: { ok: false, reason: "rules_changed", username: false, password: false, passwords: 0, fields: 2 } });
  bg.setHost(answer((request) => ok({ type: "fill", item: 13, origin: ORIGIN, username: request.username, password: MADE })));
  const result = await create();
  assert.deepEqual([result.ok, result.code, result.item, result.message],
    [false, "rules_changed", 13, "Saved in Apassy. Not filled: this field's rules changed."]);
});

test("a fill that the page did not keep in any field, read back after its events, is not a success", async () => {
  const { bg, create } = setup({ filled: { ok: true, username: false, password: true, passwords: 0, fields: 2 } });
  bg.setHost(answer((request) => ok({ type: "fill", item: 13, origin: ORIGIN, username: request.username, password: MADE })));
  const result = await create();
  assert.deepEqual([result.ok, result.code, result.item], [false, "fill_failed", 13]);
});

test("a saved login fill with a confirmation left empty is reported, never as full success", async () => {
  for (const [passwords, code] of [[1, "partial"], [0, "fill_failed"]]) {
    const { bg } = setup({ filled: { ok: true, username: true, password: true, passwords, fields: 2 } });
    bg.setHost((request, { port }) => port.postMessage(ok({ type: "fill", item: 7, origin: ORIGIN, username: "u", password: "saved" })));
    const target = { tabId: 5, frameId: 0, documentId: "DOC-1", token: TOKEN, origin: ORIGIN, url: URL };
    const reply = await bg.handle({ type: "fill", tabId: 5, url: URL, item: 7, target });
    assert.deepEqual([reply.ok, reply.code], [false, code]);
  }
});

test("the waiting note follows asks_each_time of the app's bypass_status answer (metadata only)", async () => {
  for (const [asks, note] of [[true, "Asks each time: this browser allows remote control"], [false, ""], [undefined, ""]]) {
    const { bg } = setup();
    bg.setHost((request, { port }) => port.postMessage(ok({ type: "bypass", identity: null, remaining: null,
      ...(asks === undefined ? {} : { asks_each_time: asks }) })));
    const reply = await new Promise((resolve) => {
      bg.chrome.runtime.onMessage.fire({ type: "login_wait_note" }, senderFor(ORIGIN, { url: URL, tab: { id: 5, url: URL } }), resolve);
    });
    assert.deepEqual([reply.ok, reply.note], [true, note]);
    assert.deepEqual(bg.natives.map((n) => n.sent[0].cmd), ["bypass_status"]);
  }
});

test("Fill Again: the login that Use Strong Password saved can be filled in the same document, not in another", async () => {
  const { bg, create, fills } = setup({ filled: { ok: true, username: false, password: true, passwords: 1, fields: 2 } });
  bg.setHost((request, { port }) => port.postMessage(request.cmd === "status" ? ok({ type: "status", version: "0.5.22" })
    : request.cmd === "create" ? ok({ type: "fill", item: 13, origin: ORIGIN, username: request.username, password: MADE })
      : ok({ type: "fill", item: 13, origin: ORIGIN, username: "new@example.com", password: MADE })));
  assert.equal((await create()).code, "partial");
  const sender = (documentId) => senderFor(ORIGIN, { url: URL, tab: { id: 5, url: URL }, documentId });
  const NEW_TOKEN = "33333333-3333-4333-8333-333333333333";
  const other = await bg.context.apassyLoginTest.handleLoginField({ type: "login_fill", token: NEW_TOKEN, item: 13, trustedGesture: false }, sender("DOC-2"));
  assert.equal(other.code, "bad_request");
  const again = await bg.context.apassyLoginTest.handleLoginField({ type: "login_fill", token: NEW_TOKEN, item: 13, trustedGesture: false }, sender("DOC-1"));
  assert.equal(again.code, "partial"); // the same page still misses the confirmation: reported, not a success
  assert.deepEqual(bg.natives.map((n) => n.sent[0].cmd), ["status", "create", "fill"]);
  assert.equal(fills().length, 2);
  // Another item is never filled through it.
  const wrong = await bg.context.apassyLoginTest.handleLoginField({ type: "login_fill", token: NEW_TOKEN, item: 14, trustedGesture: false }, sender("DOC-1"));
  assert.equal(wrong.code, "bad_request");
});

test("the worker routes every field message of a content script to the field handler", async () => {
  for (const type of ["login_suggestions", "login_fill", "login_show", "login_create", "login_wait_note"]) {
    const { bg } = setup();
    bg.setHost((request, { port }) => port.postMessage(ok({ type: "bypass", identity: null, remaining: null })));
    const reply = await new Promise((resolve) => {
      const handled = bg.chrome.runtime.onMessage.fire({ type, token: TOKEN }, senderFor(ORIGIN, { url: URL, tab: { id: 5, url: URL } }), resolve);
      // A message that no listener takes resolves at once with nothing.
      if (!handled.includes(true)) resolve(undefined);
    });
    assert.ok(reply && typeof reply.ok === "boolean", `${type}: ${JSON.stringify(reply)}`);
  }
});
