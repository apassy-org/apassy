// The guards of the inline actions and of the sign-up fill, in the isolated-world
// scripts: when a press may reuse a recent owner check, the account checked before
// each password write, the field rules at delivery, an honest read-back, the read-only
// account's form and visibility, targets ended by committed navigations, and the save
// offer that ignores values Apassy filled. Synthetic DOM; the Helium tests in CI run
// the real top-layer panel.
import assert from "node:assert/strict";
import { test } from "node:test";
import { el, input, form, page } from "./mini-dom.mjs";

function signupPage({ email = { type: "email", name: "email", value: "alice@example.com", readonly: true }, password = {}, extra = [], context = {} } = {}) {
  const account = input(email);
  const pw = input({ type: "password", name: "password", autocomplete: "new-password", ...password });
  const confirm = input({ type: "password", name: "confirm", autocomplete: "new-password" });
  const p = page([el("h1", {}, "Create your account"),
    form({ id: "join" }, account, pw, confirm, ...extra, el("button", { type: "submit" }, "Create account"))], { extra: context });
  p.run("login-target.js");
  return { ...p, api: p.context.apassyLoginTarget, account, password: pw, confirm };
}
const strictFill = async (p, token, username = "alice@example.com", password = "Made-by-Apassy-20ch1") =>
  ({ ...(await p.api.fill(token, p.location.origin, username, password, "new", true)) });

// --- When an inline press may reuse a recent owner check ---------------------------

test("only a mouse press that started on a steady panel and ended on the same spot reuses the owner check", () => {
  const p = signupPage();
  p.run("login-suggestions.js");
  const { gestureConfirmed, STEADY, NEAR, PRESS_LIMIT } = p.context.apassyLoginPanelView;
  assert.deepEqual([STEADY, NEAR, PRESS_LIMIT], [500, 8, 2000]);
  const button = {}, other = {};
  // Visible since 1000, placed at 2000, pressed at 2600 on (100, 50), clicked at 2700.
  const press = { at: 2_600, x: 100, y: 50, target: button, seenAt: 1_000, movedAt: 2_000 };
  const good = { now: 2_700, seenAt: 1_000, movedAt: 2_000, open: true, pageVisible: true, styleVisible: true,
    keyboard: false, press, click: { target: button, x: 103, y: 52 }, hit: true };
  assert.equal(gestureConfirmed(good), true);
  for (const [rule, change] of [
    ["a key press (Enter, Space) never reuses an approval", { keyboard: true }],
    ["no trusted pointerdown before the click", { press: null }],
    ["never seen fully visible and unoccluded", { seenAt: null }],
    ["pressed less than 500 ms after the panel became visible", { press: { ...press, at: 1_400, movedAt: 0 }, movedAt: 0 }],
    ["pressed less than 500 ms after the panel moved", { press: { ...press, at: 2_300 } }],
    ["the visibility changed between press and click", { seenAt: 2_650 }],
    ["the panel moved between press and click", { movedAt: 2_650 }],
    ["the click ended on another button", { click: { target: other, x: 100, y: 50 } }],
    ["the click ended away from the press", { click: { target: button, x: 120, y: 50 } }],
    ["the click came long after the press", { now: 2_600 + 2_001 }],
    ["not in the top layer", { open: false }],
    ["the page is hidden", { pageVisible: false }],
    ["hidden or transparent by style", { styleVisible: false }],
    ["the click point is not on the panel", { hit: false }],
  ]) assert.equal(gestureConfirmed({ ...good, ...change }), false, rule);
  // Exactly at the limits counts.
  assert.equal(gestureConfirmed({ ...good, press: { ...press, at: 2_500 }, click: { target: button, x: 108, y: 50 } }), true);
});

// --- The approved account is checked before each password is written -------------------

test("a read-only account that changes while approval waits gets nothing", async () => {
  const p = signupPage();
  const capture = p.api.capture(p.password);
  assert.equal(capture.username, "alice@example.com");
  p.account.value = "bob@example.com"; // the same node, another account
  const fill = await strictFill(p, capture.token);
  assert.deepEqual([fill.ok, fill.reason], [false, "account_changed"]);
  assert.deepEqual([p.password.value, p.confirm.value], ["", ""]);
});

test("an account that the page switches during the fill empties what was written", async () => {
  const p = signupPage({ email: { type: "email", name: "email", value: "alice@example.com" } });
  const capture = p.api.capture(p.password);
  // The page's input handler of the first password field switches the account.
  p.password.dispatchEvent = (event) => { if (event.type === "input") p.account.value = "bob@example.com"; };
  const fill = await strictFill(p, capture.token);
  assert.deepEqual([fill.ok, fill.password, fill.reason], [false, false, "account_changed"]);
  assert.deepEqual([p.password.value, p.confirm.value], ["", ""]);
});

test("an editable account is checked; the same account (case and spaces aside) is filled", async () => {
  const p = signupPage({ email: { type: "email", name: "email", value: "alice@example.com" } });
  const capture = p.api.capture(p.password);
  p.account.value = "bob@example.com";
  assert.equal((await strictFill(p, capture.token)).reason, "account_changed");
  assert.equal(p.password.value, "");
  p.account.value = "Alice@Example.com ";
  const fill = await strictFill(p, capture.token);
  assert.deepEqual([fill.ok, fill.passwords, fill.fields], [true, 2, 2]);
});

test("without the binding (the popup's New password) the typed username is filled as before", async () => {
  const p = signupPage({ email: { type: "email", name: "email", value: "" } });
  const capture = p.api.capture(p.password);
  const fill = await p.api.fill(capture.token, p.location.origin, "typed@example.com", "made", "new");
  assert.equal(fill.ok, true);
  assert.equal(p.account.value, "typed@example.com");
});

// --- The field rules at delivery -----------------------------------------------------

test("rules that changed during approval (maxlength, minlength, pattern) get nothing", async () => {
  for (const [change, value] of [
    [(f) => { f.attrs.maxlength = "12"; }, "Made-by-Apassy-20ch1"],
    [(f) => { f.attrs.minlength = "30"; }, "Made-by-Apassy-20ch1"],
    [(f) => { f.attrs.pattern = "[A-Za-z0-9]{20}"; }, "Made-by-Apassy-20ch1"],
    [(f) => { f.attrs.pattern = ""; }, "Made-by-Apassy-20ch1"],
    [(f) => { f.attrs.pattern = "(?=.*!).{12,}"; }, "Made-by-Apassy-20ch1"],
  ]) {
    const p = signupPage();
    const capture = p.api.capture(p.password);
    change(p.password);
    const fill = await strictFill(p, capture.token, "alice@example.com", value);
    assert.deepEqual([fill.ok, fill.reason], [false, "rules_changed"]);
    assert.equal(p.password.value, "");
  }
  // In the v-flag syntax of patterns a literal "-" in a class is escaped.
  const p = signupPage({ password: { pattern: "[A-Za-z0-9\\-]{20}" } });
  const capture = p.api.capture(p.password);
  assert.equal((await strictFill(p, capture.token)).ok, true);
});

// --- An honest read-back ---------------------------------------------------------------

test("a confirmation field replaced during the fill is reported as not filled", async () => {
  const p = signupPage();
  const capture = p.api.capture(p.password);
  const fresh = input({ type: "password", name: "confirm", autocomplete: "new-password" });
  p.password.dispatchEvent = (event) => {
    if (event.type !== "input" || fresh.parentNode) return;
    const parent = p.confirm.parentNode;
    parent.children.splice(parent.children.indexOf(p.confirm), 1, fresh);
    fresh.parentNode = parent;
    p.confirm.parentNode = null;
    p.confirm.isConnected = false;
  };
  const fill = await strictFill(p, capture.token);
  assert.deepEqual([fill.ok, fill.passwords, fill.fields], [true, 1, 2]);
  assert.equal(fresh.value, "");
});

test("a field that the page empties after the events counts as not filled", async () => {
  const p = signupPage();
  const capture = p.api.capture(p.password);
  // A controlled input that puts back its own state a moment later.
  p.confirm.dispatchEvent = (event) => { if (event.type === "change") setTimeout(() => { p.confirm.value = ""; }, 0); };
  const fill = await strictFill(p, capture.token);
  assert.deepEqual([fill.ok, fill.passwords, fill.fields], [true, 1, 2]);
});

test("a saved login fills the password and its confirmation of a sign-up form, read back", async () => {
  const p = signupPage();
  const capture = p.api.capture(p.password);
  const fill = await p.api.fill(capture.token, p.location.origin, "alice@example.com", "saved-password");
  assert.deepEqual([fill.passwords, fill.fields], [2, 2]);
  assert.equal(p.confirm.value, "saved-password");
});

// --- The read-only account belongs to the form and is really visible ------------------

test("a read-only email of another form, transparent, tiny, offscreen or clipped away is not the account", () => {
  const owned = signupPage();
  assert.equal(owned.api.capture(owned.password).username, "alice@example.com");
  const foreign = signupPage();
  Object.defineProperty(foreign.account, "form", { value: form({ id: "other" }) }); // form="other"
  assert.equal(foreign.api.capture(foreign.password).username, "");
  const transparent = signupPage({ email: { type: "email", name: "email", value: "alice@example.com", readonly: true, transparent: true } });
  assert.equal(transparent.api.capture(transparent.password).username, "");
  for (const box of [{ left: 0, top: 0, right: 4, bottom: 4, width: 4, height: 4 }, // tiny
    { left: -9_000, top: 10, right: -8_800, bottom: 42, width: 200, height: 32 }, // left of the document
    { left: 10, top: 9_000, right: 210, bottom: 9_032, width: 200, height: 32 }]) { // below the document
    const p = signupPage({ context: { innerWidth: 1000, innerHeight: 800 } });
    p.account.getBoundingClientRect = () => box;
    assert.equal(p.api.capture(p.password).username, "", JSON.stringify(box));
  }
  // Clipped to nothing by an ancestor with overflow hidden.
  const clipped = signupPage({ context: { getComputedStyle: (node) => (node.tagName === "LABEL"
    ? { overflowX: "hidden", overflowY: "hidden", clip: "auto" } : { overflowX: "visible", overflowY: "visible", clip: "auto" }) } });
  const label = el("label", {});
  label.getBoundingClientRect = () => ({ left: 0, top: 0, right: 0, bottom: 0, width: 0, height: 0 });
  const parent = clipped.account.parentNode;
  parent.children.splice(parent.children.indexOf(clipped.account), 1, label);
  label.parentNode = parent;
  label.append(clipped.account);
  assert.equal(clipped.api.capture(clipped.password).username, "");
});

test("the read-only account is checked again on read and fill: moved to another form, it does not count", async () => {
  const p = signupPage();
  const capture = p.api.capture(p.password);
  Object.defineProperty(p.account, "form", { value: form({ id: "other" }) });
  assert.equal(p.api.read(capture.token).username, "");
  assert.equal((await strictFill(p, capture.token)).reason, "account_changed");
});

// --- A committed navigation inside the document ends its targets -----------------------

test("leaving the URL and coming back, a history step or a hash change ends a target", async () => {
  const commit = (p, url) => { const from = { url: p.location.href }; p.location.href = url; p.fire("navigation:currententrychange", { from }); };
  for (const [name, navigate] of [
    ["away and back", (p) => { commit(p, "https://site.example/other"); commit(p, "https://site.example/"); }],
    ["a history step", (p) => p.fire("popstate")],
    ["a hash change", (p) => p.fire("hashchange")],
  ]) {
    const p = signupPage();
    const capture = p.api.capture(p.password);
    navigate(p);
    assert.equal(p.location.href, "https://site.example/");
    assert.equal(p.api.read(capture.token).ok, false, name);
    assert.equal((await strictFill(p, capture.token)).reason, "target", name);
    assert.equal(p.password.value, "", name);
  }
});

test("a navigation that is cancelled, or a state-only replace of the same URL, keeps the target", () => {
  const p = signupPage();
  const capture = p.api.capture(p.password);
  // navigate fires, but the page cancels it: it never commits.
  p.fire("navigation:navigate", { destination: { url: "https://site.example/other" } });
  p.fire("navigation:currententrychange", { from: { url: p.location.href } });
  assert.equal(p.api.read(capture.token).ok, true);
});

test("a navigation forgets the remembered field", () => {
  const p = signupPage();
  const second = form({ id: "signin" }, input({ type: "email", name: "username", autocomplete: "username" }),
    input({ type: "password", name: "current", autocomplete: "current-password" }));
  p.document.append(second);
  p.focusIn(p.password);
  p.document.activeElement = null;
  assert.equal(p.api.capture().source, "remembered");
  const from = { url: p.location.href };
  p.location.href = "https://site.example/step";
  p.fire("navigation:currententrychange", { from });
  assert.equal(p.api.capture().reason, "ambiguous");
});

// --- The save offer ignores what Apassy filled ------------------------------------------

test("a value that Apassy filled is never a typed password, also after an edit that comes back to it", () => {
  const p = signupPage();
  const typed = p.api.typedTracker({ schedule: () => 0, cancel() {} });
  p.password.value = "made-by-apassy";
  typed.filled(p.password);
  assert.equal(typed.has(p.password), false);
  // Type then delete, or edit then revert: the value is Apassy's again.
  for (const value of ["made-by-apassyx", "made-by-apassy"]) { p.password.value = value; typed.input(p.password, true); }
  assert.equal(typed.has(p.password), false);
  // A real change is the owner's own password.
  p.password.value = "owners-own-choice";
  typed.input(p.password, true);
  assert.equal(typed.has(p.password), true);
  // After the document is left, nothing is remembered.
  p.password.value = "made-by-apassy";
  typed.input(p.password, true);
  typed.forget();
  assert.equal(typed.has(p.password), true);
});
