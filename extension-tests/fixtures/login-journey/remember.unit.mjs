// Opening the toolbar popup can take the focus from the page. capture() then falls back
// to the login field that last had a trusted focus in this document, if it is still
// connected, still eligible, on the same URL and at most five minutes old.
// Synthetic DOM only; tests/login-suggestions.spec.mjs runs the popup in Helium.
import assert from "node:assert/strict";
import { test } from "node:test";
import { el, input, form, page } from "./mini-dom.mjs";

const MINUTE = 60 * 1000;
// Two forms, so that without a remembered field capture() cannot choose one.
function twoForms({ signupAction } = {}) {
  const clock = { now: 1_000_000 };
  const signIn = {
    username: input({ type: "email", name: "username", autocomplete: "username" }),
    password: input({ type: "password", name: "password", autocomplete: "current-password" }),
  };
  const signUp = {
    email: input({ type: "email", name: "email", autocomplete: "email", value: "new@example.com" }),
    password: input({ type: "password", name: "new", autocomplete: "new-password" }),
    confirm: input({ type: "password", name: "confirm", autocomplete: "new-password" }),
  };
  const p = page([
    form({ id: "signin" }, signIn.username, signIn.password, el("button", {}, "Sign in")),
    el("h2", {}, "Create your account"),
    form({ id: "join", ...(signupAction ? { action: signupAction } : {}) }, signUp.email, signUp.password, signUp.confirm,
      el("button", { type: "submit" }, "Create account")),
  ], { extra: { Date: { now: () => clock.now } } });
  p.run("login-target.js");
  const api = p.context.apassyLoginTarget;
  // The popup opens: the page has no focused field any more.
  const blur = () => { p.document.activeElement = null; };
  return { ...p, api, clock, signIn, signUp, blur };
}
const capture = (p) => ({ ...p.api.capture() });

test("after a blur, the popup's capture finds the field the owner was in", async () => {
  const p = twoForms();
  p.focusIn(p.signUp.password);
  p.clock.now += 4 * MINUTE;
  p.blur();
  const result = capture(p);
  assert.equal(result.ok, true);
  assert.equal(result.source, "remembered");
  assert.equal(result.focusAt, 1_000_000);
  assert.equal(result.signup, true);
  assert.equal(result.username, "new@example.com");
  // The token binds that form: a fill reaches the sign-up fields only.
  const fill = await p.api.fill(result.token, p.location.origin, "new@example.com", "made-by-apassy", "new");
  assert.equal(fill.passwords, 2);
  assert.equal(p.signUp.confirm.value, "made-by-apassy");
  assert.equal(p.signIn.password.value, "");
});

test("two forms and nothing remembered: the popup cannot choose", () => {
  const p = twoForms();
  p.blur();
  assert.deepEqual(capture(p), { ok: false, reason: "ambiguous", source: "single", focusPath: true });
});

test("a focus that a page script made is not remembered, also when its focus events are trusted", () => {
  const p = twoForms();
  p.focusIn(p.signUp.password, false);
  p.scriptFocus(p.signIn.password); // el.focus(): trusted focus events, no owner input
  p.blur();
  assert.equal(capture(p).reason, "ambiguous");
});

test("a Tab into a field is the owner's choice", () => {
  const p = twoForms();
  p.tabInto(p.signUp.password);
  p.blur();
  assert.equal(capture(p).source, "remembered");
  assert.equal(capture(p).signup, true);
});

test("a field that a page script focused in another form than the owner's choice is not taken", () => {
  const p = twoForms();
  p.focusIn(p.signUp.password); // the owner clicks the sign-up password
  p.scriptFocus(p.signIn.username); // then the page moves the focus to the sign-in form
  assert.deepEqual([capture(p).ok, capture(p).reason], [false, "ambiguous"]);
  // Typing in it makes it the owner's choice.
  p.typeIn(p.signIn.username);
  assert.deepEqual([capture(p).ok, capture(p).source, capture(p).signup], [true, "focus", false]);
});

test("a page script that moves the focus inside the owner's form keeps that form", () => {
  const p = twoForms();
  p.focusIn(p.signUp.email);
  p.scriptFocus(p.signUp.password); // e.g. the page moves on to the password field
  const result = capture(p);
  assert.deepEqual([result.ok, result.source, result.signup], [true, "focus", true]);
});

test("a remembered field older than five minutes is not used", () => {
  const p = twoForms();
  p.focusIn(p.signUp.password);
  p.clock.now += 5 * MINUTE + 1;
  p.blur();
  assert.equal(capture(p).reason, "ambiguous");
});

test("a remembered field that left the page is not used", () => {
  const p = twoForms();
  p.focusIn(p.signUp.password);
  const parent = p.signUp.password.parentNode;
  parent.children.splice(parent.children.indexOf(p.signUp.password), 1);
  p.signUp.password.parentNode = null;
  p.signUp.password.isConnected = false;
  p.blur();
  assert.equal(capture(p).reason, "ambiguous");
});

test("a remembered field from another URL of the document is not used", () => {
  const p = twoForms();
  p.focusIn(p.signUp.password);
  p.location.href = "https://site.example/next";
  p.blur();
  assert.equal(capture(p).reason, "ambiguous");
});

test("a field that the owner focused later beats the remembered one", () => {
  const p = twoForms();
  p.focusIn(p.signUp.password);
  p.focusIn(p.signIn.username);
  const result = capture(p);
  assert.equal(result.source, "focus");
  assert.equal(result.signup, false);
});

test("a remembered field keeps the form-origin check", () => {
  const p = twoForms({ signupAction: "https://other.example/join" });
  p.focusIn(p.signUp.password);
  p.blur();
  assert.deepEqual(capture(p), { ok: false, reason: "form_origin", source: "remembered", focusAt: 1_000_000, focusPath: true });
});
