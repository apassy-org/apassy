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

test("after a blur, the popup's capture finds the field the owner was in", () => {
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
  const fill = p.api.fill(result.token, p.location.origin, "new@example.com", "made-by-apassy", "new");
  assert.equal(fill.passwords, 2);
  assert.equal(p.signUp.confirm.value, "made-by-apassy");
  assert.equal(p.signIn.password.value, "");
});

test("two forms and nothing remembered: the popup cannot choose", () => {
  const p = twoForms();
  p.blur();
  assert.deepEqual(capture(p), { ok: false, reason: "ambiguous", source: "single" });
});

test("a focus that a page script made is not remembered", () => {
  const p = twoForms();
  p.focusIn(p.signUp.password, false);
  p.blur();
  assert.equal(capture(p).reason, "ambiguous");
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

test("a focused field beats the remembered one", () => {
  const p = twoForms();
  p.focusIn(p.signUp.password);
  p.signIn.username.focus();
  const result = capture(p);
  assert.equal(result.source, "focus");
  assert.equal(result.signup, false);
});

test("a remembered field keeps the form-origin check", () => {
  const p = twoForms({ signupAction: "https://other.example/join" });
  p.focusIn(p.signUp.password);
  p.blur();
  assert.deepEqual(capture(p), { ok: false, reason: "form_origin", source: "remembered", focusAt: 1_000_000 });
});
