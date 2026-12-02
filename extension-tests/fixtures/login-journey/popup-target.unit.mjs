// The popup's page target in the worker: the frame of the field the owner was in, a
// short message for each reason it has none, the sign-up flag for the popup, and
// "Use Strong Password" from the popup. Frames report what capture() in
// login-target.js reports; remember.unit.mjs checks that side.
import assert from "node:assert/strict";
import { test } from "node:test";
import { loadBackground } from "../passkey-bridge/mock-chrome.mjs";

const ORIGIN = "https://login.example.com";
const URL = `${ORIGIN}/signup`;
const TOKEN = "11111111-1111-4111-8111-111111111111";
const CHILD_TOKEN = "22222222-2222-4222-8222-222222222222";
const ok = (data) => ({ ok: true, code: "ok", message: "", data });

const MESSAGE = {
  ambiguous: "Click the password field you want, then open Apassy.",
  no_fields: "No login form on this page.",
  frame: "This sign-in form is in another frame. Open it in its own tab, then use Apassy.",
  form_origin: "This form sends your login to another origin. Open the sign-in site in its own tab.",
};

function setup({ frames = [], page = {}, rule = { ok: true, length: 20, symbols: true }, allFramesRefused = false } = {}) {
  const bg = loadBackground({ permissions: [`${ORIGIN}/*`] });
  bg.tabs.set(5, URL);
  const captures = [], calls = [];
  bg.chrome.scripting.executeScript = async (details) => {
    if (details.target.allFrames && allFramesRefused) throw new Error("Cannot access a frame");
    if (details.files) return [];
    if (!details.target.documentIds) {
      captures.push(structuredClone(details.target));
      const wanted = details.target.frameIds ? frames.filter((f) => details.target.frameIds.includes(f.frameId)) : frames;
      return structuredClone(wanted);
    }
    calls.push(structuredClone({ target: details.target, args: details.args }));
    const op = details.args[2];
    const result = op === "fill" ? { ok: true, username: true, password: true, passwords: 2 }
      : op === "newPassword" ? rule
        : { ok: true, username: "new@example.com", hasPassword: false, passwordFields: 2, newPasswordFields: 2, ...page };
    return [{ documentId: details.target.documentIds[0], result }];
  };
  const api = bg.context.apassyLoginTest;
  return { bg, api, captures, calls, capture: async () => structuredClone(await api.captureLoginTarget(5, URL)) };
}
const frame = (frameId, result, documentId = frameId ? `CHILD-${frameId}` : "TOP") => ({ frameId, documentId, result });
const found = (source, focusAt = 0, token = TOKEN, extra = {}) =>
  ({ ok: true, token, source, focusAt, signup: true, username: "new@example.com", ...extra });

test("the field in a same-origin frame is found when the top frame's focus is in that frame", async () => {
  const { capture, captures } = setup({ frames: [
    frame(0, { ok: false, reason: "frame", source: "focus", focusPath: true }),
    frame(3, found("focus", 0, CHILD_TOKEN, { focusPath: true })),
  ] });
  const target = await capture();
  assert.deepEqual({ frameId: target.frameId, documentId: target.documentId, token: target.token }, { frameId: 3, documentId: "CHILD-3", token: CHILD_TOKEN });
  assert.deepEqual(target.page, { signup: true, account: "new@example.com" });
  assert.equal(captures[0].allFrames, true);
});

test("a frame of another origin stays refused with the frame message", async () => {
  // A frame of another origin runs no capture: it answers null.
  const { bg, capture } = setup({ frames: [frame(0, { ok: false, reason: "frame", source: "focus" }), frame(4, null)] });
  assert.deepEqual(await capture(), { failure: "frame" });
  const peek = await bg.handle({ type: "peek", tabId: 5, url: URL });
  assert.equal(peek.message, MESSAGE.frame);
});

test("the latest owner choice wins across frames; the top frame wins a tie", async () => {
  for (const [topAt, childAt, want] of [[200, 100, 0], [100, 200, 3], [0, 0, 0]]) {
    const { capture } = setup({ frames: [frame(0, found("remembered", topAt)), frame(3, found("remembered", childAt, CHILD_TOKEN))] });
    assert.equal((await capture()).frameId, want, `${topAt} vs ${childAt}`);
  }
});

test("focus inside a frame: never a remembered field or a stale focused field elsewhere", async () => {
  const focusInFrame = { ok: false, reason: "frame", source: "focus", focusPath: true };
  for (const [name, frames] of [
    ["a remembered field in a same-origin frame", [frame(0, focusInFrame), frame(3, found("remembered", 9, CHILD_TOKEN, { focusPath: false }))]],
    ["a focused field in a frame off the focus path", [frame(0, focusInFrame), frame(3, found("focus", 9, CHILD_TOKEN, { focusPath: false }))]],
    ["the top frame's only form", [frame(0, focusInFrame), frame(3, null)]],
  ]) {
    const { capture } = setup({ frames });
    assert.deepEqual(await capture(), { failure: "frame" }, name);
  }
});

test("two frames that both claim the latest choice are not guessed", async () => {
  const { capture } = setup({ frames: [frame(0, { ok: false, reason: "no_fields", source: "single" }),
    frame(3, found("remembered", 7, CHILD_TOKEN)), frame(4, found("remembered", 7, CHILD_TOKEN))] });
  assert.deepEqual(await capture(), { failure: "ambiguous" });
});

test("without a focused field, the only login form of the tab is used, also in a frame", async () => {
  const { capture } = setup({ frames: [frame(0, { ok: false, reason: "no_fields", source: "single" }), frame(3, found("single", 0, CHILD_TOKEN))] });
  assert.equal((await capture()).frameId, 3);
});

for (const [name, frames, code] of [
  ["several forms and nothing focused", [frame(0, { ok: false, reason: "ambiguous", source: "single" })], "ambiguous"],
  ["a single form in each of two frames", [frame(0, found("single")), frame(3, found("single", 0, CHILD_TOKEN))], "ambiguous"],
  ["no login form", [frame(0, { ok: false, reason: "no_fields", source: "single" })], "no_fields"],
  ["a remembered form that posts to another origin", [frame(0, { ok: false, reason: "form_origin", source: "remembered", focusAt: 9 })], "form_origin"],
]) {
  test(`peek says why for ${name}`, async () => {
    const { bg, capture } = setup({ frames });
    assert.deepEqual(await capture(), { failure: code });
    const peek = await bg.handle({ type: "peek", tabId: 5, url: URL });
    assert.deepEqual([peek.code, peek.message], [code, MESSAGE[code]]);
    assert.equal(bg.natives.length, 0);
  });
}

test("a browser that refuses one frame still gets the top frame", async () => {
  const { capture, captures } = setup({ allFramesRefused: true, frames: [frame(0, found("remembered", 5)), frame(3, found("focus", 9, CHILD_TOKEN))] });
  const target = await capture();
  assert.equal(target.frameId, 0);
  assert.deepEqual(captures.at(-1), { tabId: 5, frameIds: [0] });
});

test("state gives the popup the sign-up flag and the account beside a plain target", async () => {
  const { bg } = setup({ frames: [frame(0, found("remembered", 5))] });
  bg.setHost((request, { port }) => port.postMessage(request.cmd === "status"
    ? ok({ type: "status", vault: "unlocked", version: "0.5.22" })
    : ok({ type: "logins", origin: ORIGIN, host: "login.example.com", logins: [] })));
  const state = await bg.handle({ type: "state" });
  assert.equal(state.state, "empty");
  assert.equal(state.signup, true);
  assert.equal(state.account, "new@example.com");
  assert.deepEqual(state.target, { tabId: 5, url: URL, origin: ORIGIN, frameId: 0, documentId: "TOP", token: TOKEN, topNav: 0 });
});

test("Use Strong Password from the popup: the app gets the rule of the form, then the form is filled", async () => {
  const { bg, capture, calls } = setup({ frames: [frame(0, found("remembered", 5))], rule: { ok: true, length: 16, symbols: false } });
  const { page: _page, ...target } = await capture();
  bg.setHost((request, { port }) => port.postMessage(request.cmd === "status" ? ok({ type: "status", version: "0.5.22" })
    : ok({ type: "fill", item: 13, origin: ORIGIN, username: request.username, password: "made-by-apassy" })));
  const reply = await bg.handle({ type: "create_strong", tabId: 5, url: URL, target, trustedGesture: true, pageAccount: "new@example.com" });
  assert.equal(reply.ok, true);
  assert.deepEqual(bg.natives[1].sent[0], { v: 1, cmd: "create", url: URL, title: "login.example.com", username: "new@example.com",
    length: 16, symbols: false, trusted_gesture: true });
  assert.deepEqual(calls.filter((c) => c.args[2] === "fill").map((c) => c.args[3][3]), ["new"]);
  assert.equal(JSON.stringify(reply).includes("made-by-apassy"), false);
});

test("Use Strong Password from the popup asks nothing of the app without an account or a rule", async () => {
  for (const [options, code] of [[{ page: { username: "" } }, "no_username"], [{ rule: { ok: false, reason: "max_length" } }, "no_rule"],
    [{ rule: { ok: true, length: 8, symbols: true } }, "no_rule"]]) {
    const { bg, capture } = setup({ frames: [frame(0, found("remembered", 5))], ...options });
    const { page: _page, ...target } = await capture();
    const reply = await bg.handle({ type: "create_strong", tabId: 5, url: URL, target, trustedGesture: true, pageAccount: "new@example.com" });
    assert.equal(reply.code, code);
    assert.equal(bg.natives.length, 0);
  }
});

test("the popup acts only for the account it showed: create and save refuse another one", async () => {
  const { bg, capture } = setup({ frames: [frame(0, found("remembered", 5))], page: { username: "bob@example.com", hasPassword: true } });
  const { page: _page, ...target } = await capture();
  for (const message of [
    { type: "create_strong", pageAccount: "alice@example.com" },
    { type: "save", title: "Example", username: "alice@example.com", pageAccount: "alice@example.com" },
    { type: "create", title: "Example", username: "alice@example.com", length: 20, symbols: true, pageAccount: "alice@example.com" },
  ]) {
    const reply = await bg.handle({ tabId: 5, url: URL, target, trustedGesture: true, ...message });
    assert.deepEqual([reply.ok, reply.code, reply.message], [false, "account_changed", "The account on the page changed. Open Apassy again."], message.type);
  }
  assert.equal(bg.natives.length, 0);
  // create_strong must say which account it showed.
  assert.equal((await bg.handle({ type: "create_strong", tabId: 5, url: URL, target, trustedGesture: true })).code, "bad_request");
});

test("a route change of the top document ends a target, also one in a frame", async () => {
  const { bg, capture } = setup({ frames: [frame(0, { ok: false, reason: "frame", source: "focus", focusPath: true }),
    frame(3, found("focus", 0, CHILD_TOKEN, { focusPath: true }))] });
  const { page: _page, ...target } = await capture();
  assert.equal(target.frameId, 3);
  bg.chrome.tabs.onUpdated.fire(5, { url: `${ORIGIN}/other` }, { id: 5, url: `${ORIGIN}/other` });
  bg.tabs.set(5, URL); // and back to the same address
  bg.chrome.tabs.onUpdated.fire(5, { url: URL }, { id: 5, url: URL });
  const peek = await bg.handle({ type: "peek", tabId: 5, url: URL, target });
  assert.equal(peek.code, "page_changed");
  const reply = await bg.handle({ type: "create_strong", tabId: 5, url: URL, target, trustedGesture: true, pageAccount: "new@example.com" });
  assert.equal(reply.code, "page_changed");
  assert.equal(bg.natives.length, 0);
});
