import assert from "node:assert/strict";
import { test } from "node:test";
import { loadBackground, senderFor, flush } from "../passkey-bridge/mock-chrome.mjs";
const origin = "https://example.com", username = "alice@example.test", password = "synthetic-typed-value";
const attempt = "11111111-1111-4111-8111-111111111111";
const ok = (data) => ({ ok: true, data });
function setup(logins = []) {
  const bg = loadBackground({ permissions: [`${origin}/*`] });
  bg.context.Date = class extends Date { static now() { return 1000000 + bg.clock.now; } };
  const stored = {};
  bg.chrome.storage = { local: { get: async () => ({ ...stored }), set: async (v) => Object.assign(stored, v) } };
  bg.chrome.permissions.getAll = async () => ({ origins: [...bg.granted] });
  bg.tabs.set(5, origin + "/login");
  bg.chrome.scripting.executeScript = async ({ target }) => [{ documentId: target.documentIds?.[0], result: true }];
  bg.setHost((r, { port }) => port.postMessage(r.cmd === "suggestions" ? ok({ type: "logins", origin, logins }) :
    r.cmd === "status" ? ok({ type: "status", version: "0.5.8" }) :
    r.cmd === "update" ? ok({ type: "updated", item: r.item, origin, username: r.username }) : ok({ type: "saved", item: 12 })));
  const api = bg.context.apassySaveTest;
  const send = (message, extra) => api.handleLoginSave(message, senderFor(origin, extra));
  const capture = (extra = {}, peer) => send({ type: "login_save_capture", attempt, username, password, ...extra }, peer);
  const ready = () => send({ type: "login_save_ready", attempt });
  return { bg, api, stored, send, capture, ready };
}
test("capture stays only in worker memory; metadata query and banner response contain no password", async () => {
  const s = setup(); await s.capture();
  assert.equal(s.api.pendingSaves.get(5).password, password);
  assert.equal(s.bg.natives.length, 0);
  assert.equal((await s.send({ type: "login_save_offer" })).offer, null);
  const reply = await s.ready();
  assert.equal(reply.offer.mode, "save");
  assert(!JSON.stringify(reply).includes(password));
  assert.equal(s.bg.natives[0].sent[0].cmd, "suggestions");
  assert(!JSON.stringify(s.bg.natives[0].sent).includes(password));
  assert(!JSON.stringify(s.stored).includes(password));
});
test("same-tab same-origin next document resumes an offer; old document cannot accept it", async () => {
  const s = setup(); await s.capture();
  const reply = await s.send({ type: "login_save_offer" }, { documentId: "NEXT" });
  assert.equal(reply.offer.mode, "save");
  const rejected = await s.send({ type: "login_save_action", id: reply.offer.id, action: "accept", trustedGesture: true });
  assert.equal(rejected.ok, false);
  assert.equal(s.bg.natives.length, 1);
});
test("exact existing metadata chooses update; only trusted accept sends the typed password once", async () => {
  const s = setup([{ item: 7, title: "Alice", username }]); await s.capture();
  const { offer } = await s.ready(); assert.equal(offer.mode, "update");
  const action = { type: "login_save_action", id: offer.id, action: "accept" };
  assert.equal((await s.send(action)).ok, false);
  assert.equal(s.bg.natives.length, 1);
  const retained = s.api.pendingSaves.get(5);
  assert.equal((await s.send({ ...action, trustedGesture: true })).ok, true);
  const requests = s.bg.natives.flatMap((n) => n.sent);
  const updates = requests.filter((r) => r.cmd === "update");
  assert.equal(updates.length, 1); assert.equal(updates[0].password, password); assert.equal(updates[0].item, 7);
  assert.equal(retained.password, ""); assert.equal(s.api.pendingSaves.size, 0);
  await s.send({ ...action, trustedGesture: true });
  assert.equal(s.bg.natives.flatMap((n) => n.sent).filter((r) => r.cmd === "update").length, 1);
});
test("new login accept uses existing SaveLogin packet and no password in response", async () => {
  const s = setup(); await s.capture(); const { offer } = await s.ready();
  const result = await s.send({ type: "login_save_action", id: offer.id, action: "accept", trustedGesture: true });
  const save = s.bg.natives.flatMap((n) => n.sent).find((r) => r.cmd === "save");
  assert.equal(save.password, password); assert.equal(save.url, origin); assert.equal(save.trusted_gesture, true);
  assert(!JSON.stringify(result).includes(password));
});
for (const reason of ["dismiss", "timeout", "no transition", "tab close", "other origin", "ungranted origin", "disable", "permission removed"]) {
  test(`pending password erased on ${reason}`, async () => {
    const s = setup(); await s.capture(); const retained = s.api.pendingSaves.get(5);
    if (reason !== "no transition") await s.ready();
    if (reason === "dismiss") await s.send({ type: "login_save_action", id: retained.id, action: "dismiss", trustedGesture: true });
    if (reason === "timeout") await s.bg.clock.advance(180000);
    if (reason === "no transition") await s.bg.clock.advance(15000);
    if (reason === "tab close") s.bg.chrome.tabs.onRemoved.fire(5);
    if (reason === "other origin") s.bg.chrome.tabs.onUpdated.fire(5, { url: "https://other.example/" });
    if (reason === "ungranted origin") s.bg.chrome.tabs.onUpdated.fire(5, { status: "loading" }, { id: 5 });
    if (reason === "disable") await s.bg.context.apassyLoginTest.loginAccessChange(origin, false);
    if (reason === "permission removed") s.bg.chrome.permissions.onRemoved.fire({});
    assert.equal(retained.password, ""); assert.equal(s.api.pendingSaves.size, 0);
  });
}
test("Never shares toolbar hostname exclusion and erases the secret", async () => {
  const s = setup(); await s.capture(); const { offer } = await s.ready();
  await s.send({ type: "login_save_action", id: offer.id, action: "never", trustedGesture: true });
  assert.deepEqual(Array.from(s.stored.loginSuggestionsExcluded), ["example.com"]);
  assert.equal(s.api.pendingSaves.size, 0); assert.equal((await s.capture()).ok, false);
});
test("username-first memory is tab/origin bound and expires without extending password lifetime", async () => {
  const s = setup(); await s.capture({ password: "" });
  await s.capture({ username: "" });
  assert.equal(s.api.pendingSaves.get(5).username, username); assert.equal(s.api.saveUsernames.size, 0);
  await s.capture({ password: "" }); await s.bg.clock.advance(180000);
  assert.equal((await s.capture({ username: "" })).ok, false);
  await s.capture({ password: "" }); s.bg.chrome.tabs.onUpdated.fire(5, { url: "https://other.example" });
  assert.equal(s.api.saveUsernames.size, 0);
  assert.equal((await s.capture({ username: "" }, { tab: { id: 6, url: origin + "/login" } })).ok, false);
});
for (const extra of [{ id: "other" }, { frameId: 2 }, { origin: "https://evil.example" }, { documentLifecycle: "cached" }]) {
  test(`untrusted sender rejected: ${JSON.stringify(extra)}`, async () => {
    const s = setup(); const message = { type: "login_save_capture", attempt, username, password };
    assert.equal((await s.send(message, extra)).ok, false); assert.equal(message.password, "");
    assert.equal(s.api.pendingSaves.size, 0); assert.equal(s.bg.natives.length, 0);
  });
}
test("metadata decisions fail closed on errors, wrong origins, ambiguity and a full prefix result", () => {
  const { api } = setup();
  const plain = (value) => JSON.parse(JSON.stringify(value));
  assert.deepEqual(plain(api.saveDecision(ok({ type: "logins", origin: "https://evil.example", logins: [] }), origin, username)), { blocked: "host_failed" });
  assert.deepEqual(plain(api.saveDecision({ ok: false }, origin, username)), { blocked: "host_failed" });
  assert.deepEqual(plain(api.saveDecision({ ok: false, code: "vault_locked" }, origin, username)), { blocked: "vault_locked" });
  assert.deepEqual(plain(api.saveDecision(ok({ type: "logins", origin, logins: Array.from({ length: 50 }, (_, item) => ({ item, username: username + item })) }), origin, username)), { ambiguous: "many" });
  assert.deepEqual(plain(api.saveDecision(ok({ type: "logins", origin, logins: [{ item: 1, username }, { item: 2, username }] }), origin, username)), { ambiguous: "several" });
});
// A host that answers suggestions with `code` (an error) until the test clears it.
function blockedHost(s, state) {
  s.bg.setHost((r, { port }) => port.postMessage(
    r.cmd === "suggestions" ? (state.code ? { ok: false, code: state.code, message: "app text" } : ok({ type: "logins", origin, logins: state.logins || [] })) :
    r.cmd === "status" ? ok({ type: "status", version: "0.5.8" }) :
    r.cmd === "show" ? (state.code === "not_running" ? { ok: false, code: "not_running" } : ok({ type: "none" })) :
    r.cmd === "update" ? ok({ type: "updated", item: r.item, origin, username: r.username }) : ok({ type: "saved", item: 12 })));
}
const sent = (s, cmd) => s.bg.natives.flatMap((n) => n.sent).filter((r) => r.cmd === cmd);
for (const [code, text] of [["vault_locked", "Apassy is locked. Unlock it, then press Save."],
  ["none_open", "No vault is open in Apassy. Open one, then press Save."],
  ["not_running", "Apassy is not running. Open it, then press Save."],
  ["timeout", "Apassy did not answer in time. Open it, then press Save."]]) {
  test(`a ${code} answer still offers, names the reason, and Save asks the app again`, async () => {
    const s = setup(); const state = { code }; blockedHost(s, state);
    await s.capture(); const reply = await s.ready();
    assert.equal(reply.offer.mode, "save"); assert.equal(reply.offer.blocked, code); assert.equal(reply.offer.message, text);
    assert(!JSON.stringify(reply).includes(password));
    // The password waits only in worker memory, until the offer ends.
    assert.equal(s.api.pendingSaves.get(5).password, password);
    const accept = { type: "login_save_action", id: reply.offer.id, action: "accept", trustedGesture: true };
    const again = await s.send(accept);
    assert.equal(again.ok, false); assert.equal(again.retry, true); assert.equal(again.message, text);
    assert.equal(sent(s, "suggestions").length, 2); assert.equal(sent(s, "save").length, 0);
    assert.equal(s.api.pendingSaves.get(5).password, password);
    state.code = null;
    const saved = await s.send(accept);
    assert.equal(saved.ok, true); assert.equal(saved.message, "Login saved in Apassy.");
    assert.equal(sent(s, "save").length, 1); assert.equal(sent(s, "save")[0].password, password);
    assert.equal(s.api.pendingSaves.size, 0);
  });
}
test("a blocked offer whose retry finds the saved username updates that login", async () => {
  const s = setup(); const state = { code: "vault_locked" }; blockedHost(s, state);
  await s.capture(); const { offer } = await s.ready();
  state.code = null; state.logins = [{ item: 7, title: "Alice", username }];
  const result = await s.send({ type: "login_save_action", id: offer.id, action: "accept", trustedGesture: true });
  assert.equal(result.ok, true); assert.equal(result.message, "Login updated in Apassy.");
  assert.equal(sent(s, "update").length, 1); assert.equal(sent(s, "update")[0].item, 7); assert.equal(sent(s, "save").length, 0);
});
test("Show Apassy on a blocked offer asks the app to come forward and keeps the offer", async () => {
  const s = setup(); const state = { code: "vault_locked" }; blockedHost(s, state);
  await s.capture(); const { offer } = await s.ready();
  const shown = await s.send({ type: "login_save_action", id: offer.id, action: "show", trustedGesture: true });
  assert.equal(shown.ok, true); assert.equal(sent(s, "show").length, 1);
  assert.equal(s.api.pendingSaves.get(5).password, password);
  state.code = "not_running";
  const failed = await s.send({ type: "login_save_action", id: offer.id, action: "show", trustedGesture: true });
  assert.equal(failed.ok, false); assert.equal(failed.message, "Apassy is not running. Open it, then press Save.");
  assert.equal((await s.send({ type: "login_save_action", id: offer.id, action: "show" })).ok, false);
  assert(!sent(s, "show").some((r) => JSON.stringify(r).includes(password)));
});
for (const [logins, text] of [[[{ item: 1, username }, { item: 2, username: username.toUpperCase() }], "Several logins in Apassy use this username. Update the right one in Apassy."],
  [Array.from({ length: 50 }, (_, item) => ({ item, username: username + item })), "This site has too many logins in Apassy to choose one here. Save or update this login in Apassy."]]) {
  test(`an ambiguous decision (${logins.length} logins) offers only why, and erases the password`, async () => {
    const s = setup(logins); await s.capture(); const retained = s.api.pendingSaves.get(5);
    const { offer } = await s.ready();
    assert.equal(offer.mode, "ambiguous"); assert.equal(offer.message, text);
    assert.equal(retained.password, ""); assert.equal(s.api.pendingSaves.size, 0);
    await s.send({ type: "login_save_action", id: offer.id, action: "accept", trustedGesture: true });
    assert.equal(sent(s, "save").length + sent(s, "update").length, 0);
  });
}
test("a blocked offer that turns ambiguous on Save saves nothing and erases the password", async () => {
  const s = setup(); const state = { code: "vault_locked" }; blockedHost(s, state);
  await s.capture(); const { offer } = await s.ready(); const retained = s.api.pendingSaves.get(5);
  state.code = null; state.logins = [{ item: 1, username }, { item: 2, username }];
  const result = await s.send({ type: "login_save_action", id: offer.id, action: "accept", trustedGesture: true });
  assert.equal(result.ok, false); assert.equal(result.code, "ambiguous"); assert.match(result.message, /Several logins/);
  assert.equal(retained.password, ""); assert.equal(sent(s, "save").length, 0);
});
test("a blocked offer still expires at the absolute deadline", async () => {
  const s = setup(); blockedHost(s, { code: "vault_locked" });
  await s.capture(); await s.ready(); const retained = s.api.pendingSaves.get(5);
  await s.bg.clock.advance(180000);
  assert.equal(retained.password, ""); assert.equal(s.api.pendingSaves.size, 0);
});
test("navigation during metadata lookup cannot resurrect an expired or dismissed offer", async () => {
  const s = setup(); await s.capture();
  let pending;
  s.bg.setHost((_, record) => { pending = record; });
  const offering = s.ready(); await flush(); assert(pending);
  s.bg.chrome.tabs.onUpdated.fire(5, { url: "https://other.example" });
  pending.port.postMessage(ok({ type: "logins", origin, logins: [] }));
  assert.equal((await offering).ok, false); assert.equal(s.api.pendingSaves.size, 0);
});

test("a stalled metadata-only compatibility probe cannot retain or later send a password past the deadline", async () => {
  const s = setup(); await s.capture(); const { offer } = await s.ready();
  let status;
  s.bg.setHost((r, record) => { assert.equal(r.cmd, "status"); status = record; });
  const action = s.send({ type: "login_save_action", id: offer.id, action: "accept", trustedGesture: true });
  await flush(); assert(status);
  const retained = s.api.pendingSaves.get(5);
  await s.bg.clock.advance(180000); assert.equal(retained.password, "");
  status.port.postMessage(ok({ type: "status", version: "0.5.8" }));
  assert.equal((await action).ok, false);
  assert.equal(s.bg.natives.flatMap((n) => n.sent).filter((r) => r.cmd === "save").length, 0);
});

test("a destroyed source document cannot replace the destination banner binding", async () => {
  const s = setup(); await s.capture();
  await s.send({ type: "login_save_offer" }, { documentId: "NEXT" });
  s.bg.chrome.scripting.executeScript = async ({ target }) => {
    if (target.documentIds[0] === "DOC-1") throw new Error("document gone");
    return [{ documentId: target.documentIds[0], result: true }];
  };
  assert.equal((await s.ready()).ok, false);
  assert.equal(s.api.pendingSaves.get(5).offerDocument, "NEXT");
});

test("case-insensitive duplicate metadata preserves the exact selected username in an update", async () => {
  const canonical = "Alice@Example.Test";
  const s = setup([{ item: 7, username: canonical }]); await s.capture();
  const { offer } = await s.ready(); assert.equal(offer.mode, "update"); assert.equal(offer.username, canonical);
  await s.send({ type: "login_save_action", id: offer.id, action: "accept", trustedGesture: true });
  assert.equal(s.bg.natives.flatMap((n) => n.sent).find((r) => r.cmd === "update").username, canonical);
});


test("revocation while capture awaits browser validation cannot repopulate memory", async () => {
  for (const revoke of [(s) => s.bg.context.apassyClearSaveOffers(),
    (s) => s.bg.chrome.tabs.onRemoved.fire(5),
    (s) => s.bg.chrome.tabs.onUpdated.fire(5, { url: "https://other.example/" })]) {
    const s = setup(); let release;
    s.bg.chrome.tabs.get = () => new Promise((r) => { release = r; });
    const captured = s.capture(); await flush();
    revoke(s); release({ id: 5, url: origin + "/login" });
    assert.equal((await captured).ok, false);
    assert.equal(s.api.pendingSaves.size, 0);
  }
});

test("a stalled capture validation erases its incoming secret and fails closed", async () => {
  const s = setup(); let release;
  s.bg.chrome.tabs.get = () => new Promise((r) => { release = r; });
  const captured = s.capture(); await flush();
  await s.bg.clock.advance(15000); release({ id: 5, url: origin + "/login" });
  assert.equal((await captured).ok, false); assert.equal(s.api.pendingSaves.size, 0);
});

test("browser validation time cannot extend the absolute capture deadlines", async () => {
  const s = setup(); let release;
  s.bg.chrome.tabs.get = () => new Promise((r) => { release = r; });
  const captured = s.capture(); await flush(); await s.bg.clock.advance(14000);
  release({ id: 5, url: origin + "/login" }); assert.equal((await captured).ok, true);
  assert.equal(s.api.pendingSaves.get(5).until, 1000000 + 180000);
  await s.bg.clock.advance(1000); assert.equal(s.api.pendingSaves.size, 0);
});

test("permission revocation stops existing content scripts without executeScript permission", async () => {
  const s = setup(), messages = [];
  s.bg.chrome.tabs.sendMessage = async (id, message) => messages.push({ id, message });
  s.bg.chrome.scripting.executeScript = async () => { throw new Error("grant revoked"); };
  s.bg.granted.clear(); s.bg.chrome.permissions.onRemoved.fire({}); await flush();
  assert(messages.some(({ id, message }) => id === 5 && message.type === "login_features_stop"));
});
