// The guards of the inline actions and of the sign-up fill, in the isolated-world
// scripts: when a press may reuse a recent owner check, the account bound at approval,
// an honest partial fill, the read-only account's form and visibility, targets ended
// by navigation, and the save offer that ignores values Apassy filled. Synthetic DOM;
// the Helium tests in CI run the real top-layer panel.
import assert from "node:assert/strict";
import { test } from "node:test";
import { el, input, form, page } from "./mini-dom.mjs";

function signupPage({ email = { type: "email", name: "email", value: "alice@example.com", readonly: true }, extra = [] } = {}) {
  const account = input(email);
  const password = input({ type: "password", name: "password", autocomplete: "new-password" });
  const confirm = input({ type: "password", name: "confirm", autocomplete: "new-password" });
  const p = page([el("h1", {}, "Create your account"),
    form({ id: "join" }, account, password, confirm, ...extra, el("button", { type: "submit" }, "Create account"))]);
  p.run("login-target.js");
  return { ...p, api: p.context.apassyLoginTarget, account, password, confirm };
}

// --- When an inline press may reuse a recent owner check ---------------------------

test("a press reuses the owner check only on a visible, steady, unoccluded panel that it landed on", () => {
  const p = signupPage();
  p.run("login-suggestions.js");
  const { gestureConfirmed, STEADY } = p.context.apassyLoginPanelView;
  assert.equal(STEADY, 500);
  const good = { now: 10_000, seenAt: 1_000, movedAt: 2_000, open: true, pageVisible: true, styleVisible: true, pointer: true, hit: true };
  assert.equal(gestureConfirmed(good), true);
  for (const [rule, change] of [
    ["never seen fully visible and unoccluded", { seenAt: null }],
    ["not in the top layer", { open: false }],
    ["the page is hidden", { pageVisible: false }],
    ["hidden or transparent by style", { styleVisible: false }],
    ["visible for less than 500 ms", { seenAt: 9_600 }],
    ["moved less than 500 ms ago", { movedAt: 9_700 }],
    ["the pointer press landed on something else", { hit: false }],
  ]) assert.equal(gestureConfirmed({ ...good, ...change }), false, rule);
  // A key press on the focused button has no point to check; the other rules hold.
  assert.equal(gestureConfirmed({ ...good, pointer: false, hit: false }), true);
  assert.equal(gestureConfirmed({ ...good, pointer: false, hit: false, seenAt: 9_900 }), false);
  // Exactly at the limit counts as steady.
  assert.equal(gestureConfirmed({ ...good, seenAt: 9_500, movedAt: 9_500 }), true);
});

// --- The account approved is the account filled -------------------------------------

test("a read-only account that changes while approval waits gets nothing", () => {
  const p = signupPage();
  const capture = p.api.capture(p.password);
  assert.equal(capture.username, "alice@example.com");
  p.account.value = "bob@example.com"; // the same node, another account
  const fill = { ...p.api.fill(capture.token, p.location.origin, "alice@example.com", "made-by-apassy", "new", true) };
  assert.equal(fill.ok, false);
  assert.equal(fill.reason, "account_changed");
  assert.equal(p.password.value, "");
  assert.equal(p.confirm.value, "");
});

test("an editable account that changes while approval waits gets nothing; the same one is filled", () => {
  const p = signupPage({ email: { type: "email", name: "email", value: "alice@example.com" } });
  const capture = p.api.capture(p.password);
  p.account.value = "bob@example.com";
  assert.equal(p.api.fill(capture.token, p.location.origin, "alice@example.com", "made", "new", true).reason, "account_changed");
  assert.equal(p.password.value, "");
  p.account.value = "Alice@Example.com "; // case and spaces do not make another account
  const fill = { ...p.api.fill(capture.token, p.location.origin, "alice@example.com", "made", "new", true) };
  assert.deepEqual([fill.ok, fill.passwords, fill.fields], [true, 2, 2]);
  assert.equal(p.confirm.value, "made");
});

test("without the binding (the popup's New password) the typed username is filled as before", () => {
  const p = signupPage({ email: { type: "email", name: "email", value: "" } });
  const capture = p.api.capture(p.password);
  const fill = { ...p.api.fill(capture.token, p.location.origin, "typed@example.com", "made", "new") };
  assert.equal(fill.ok, true);
  assert.equal(p.account.value, "typed@example.com");
});

// --- A partial fill is reported --------------------------------------------------------

test("a confirmation field replaced during the fill is reported as not filled", () => {
  const p = signupPage();
  const capture = p.api.capture(p.password);
  const fresh = input({ type: "password", name: "confirm", autocomplete: "new-password" });
  // The page re-renders its confirmation field on the first input event.
  p.password.dispatchEvent = (event) => {
    if (event.type !== "input" || fresh.parentNode) return;
    const parent = p.confirm.parentNode;
    parent.children.splice(parent.children.indexOf(p.confirm), 1, fresh);
    fresh.parentNode = parent;
    p.confirm.parentNode = null;
    p.confirm.isConnected = false;
  };
  const fill = { ...p.api.fill(capture.token, p.location.origin, "alice@example.com", "made", "new", true) };
  assert.deepEqual([fill.ok, fill.passwords, fill.fields], [true, 1, 2]);
  assert.equal(fresh.value, "");
});

test("a saved login fills the password and its confirmation of a sign-up form", () => {
  const p = signupPage();
  const capture = p.api.capture(p.password);
  const fill = { ...p.api.fill(capture.token, p.location.origin, "alice@example.com", "saved-password") };
  assert.deepEqual([fill.passwords, fill.fields], [2, 2]);
  assert.equal(p.confirm.value, "saved-password");
});

// --- The read-only account belongs to the form and is really visible ------------------

test("a read-only email of another form or a transparent one is not the account", () => {
  const other = form({ id: "other" });
  const owned = signupPage();
  assert.equal(owned.api.capture(owned.password).username, "alice@example.com");
  const foreign = signupPage();
  Object.defineProperty(foreign.account, "form", { value: other }); // form="other"
  assert.equal(foreign.api.capture(foreign.password).username, "");
  const transparent = signupPage({ email: { type: "email", name: "email", value: "alice@example.com", readonly: true, transparent: true } });
  assert.equal(transparent.api.capture(transparent.password).username, "");
});

// --- A navigation inside the document ends its targets ---------------------------------

test("leaving the URL and coming back, a history step or a hash change ends a target", () => {
  const away = (p, url) => p.fire("navigation:navigate", { destination: { url } });
  for (const [name, navigate] of [
    ["away and back", (p) => { away(p, "https://site.example/other"); away(p, "https://site.example/"); }],
    ["a history step", (p) => p.fire("popstate")],
    ["a hash change", (p) => p.fire("hashchange")],
  ]) {
    const p = signupPage();
    const capture = p.api.capture(p.password);
    navigate(p);
    assert.equal(p.location.href, "https://site.example/");
    assert.equal(p.api.read(capture.token).ok, false, name);
    assert.equal(p.api.fill(capture.token, p.location.origin, "alice@example.com", "made", "new", true).reason, "target", name);
    assert.equal(p.password.value, "", name);
  }
});

test("a navigation to the same URL (a state-only replace) keeps the target", () => {
  const p = signupPage();
  const capture = p.api.capture(p.password);
  p.fire("navigation:navigate", { destination: { url: p.location.href } });
  assert.equal(p.api.read(capture.token).ok, true);
});

test("a navigation forgets the remembered field", () => {
  const p = signupPage({ extra: [] });
  const second = form({ id: "signin" }, input({ type: "email", name: "username", autocomplete: "username" }),
    input({ type: "password", name: "current", autocomplete: "current-password" }));
  p.document.append(second);
  p.focusIn(p.password);
  p.document.activeElement = null;
  assert.equal(p.api.capture().source, "remembered");
  p.fire("navigation:navigate", { destination: { url: "https://site.example/step" } });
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
