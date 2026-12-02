// Sign-up detection, the new-password rule for "create", the read-only account
// field, and the panel state that the field panel chooses. Synthetic DOM only:
// the Helium tests in CI (tests/login-suggestions.spec.mjs) cover real pages.
import assert from "node:assert/strict";
import { test } from "node:test";
import { el, input, form, page } from "./mini-dom.mjs";

// The pure functions of login-target.js, without a page.
const target = page([]);
target.run("login-target.js");
const { signup, passwordRule } = target.context.apassyLoginTarget;

const pw = (tokens = [], hint = "password") => ({ tokens, hint });
const facts = (over = {}) => ({ passwords: [pw()], submit: "", heading: "", form: "", title: "", path: "/", ...over });

const SIGNUPS = {
  "Backblaze-like: one plain password, heading says create your account": facts({ heading: "Create your account.", submit: "Create Account" }),
  "a sign-up heading beats a sign-in path": facts({ heading: "Create your account.", submit: "Continue", path: "/user_signin.htm" }),
  "heading alone, neutral submit": facts({ heading: "Create your Example account", submit: "Continue" }),
  "marked new-password, no words": facts({ passwords: [pw(["new-password"])] }),
  "password plus confirmation, no words": facts({ passwords: [pw(), pw([], "confirm_password Repeat password")] }),
  "sign up submit": facts({ submit: "Sign up" }),
  "register submit": facts({ submit: "Register" }),
  "join path": facts({ path: "/join" }),
  "get started submit": facts({ submit: "Get started" }),
  "new account title": facts({ title: "New account – Example" }),
  "signup form id": facts({ form: "signup" }),
  "sign_up path": facts({ path: "/users/sign_up" }),
  "free account heading": facts({ heading: "Create a free account" }),
  "Polish: załóż konto": facts({ submit: "Załóż konto" }),
  "Polish: zarejestruj się": facts({ heading: "Zarejestruj się" }),
  "Polish: utwórz konto": facts({ submit: "Utwórz konto" }),
  "German: registrieren": facts({ submit: "Jetzt registrieren" }),
  "German: Konto erstellen": facts({ heading: "Konto erstellen" }),
  "sign-up submit beats a sign-in title": facts({ submit: "Create account", title: "Sign in | Example" }),
  "new-password field, title says both": facts({ passwords: [pw(["new-password"])], title: "Sign up or log in" }),
  // Review cases and more languages.
  "a new-password heading with a Create account button": facts({ passwords: [pw(["new-password"])], heading: "Choose a new password", submit: "Create account" }),
  "Get started with a new-password field and no sign-in words": facts({ passwords: [pw(["new-password"])], submit: "Get started" }),
  "French: créer un compte": facts({ submit: "Créer un compte" }),
  "French: s'inscrire": facts({ heading: "S'inscrire" }),
  "French: /inscription": facts({ path: "/fr/inscription" }),
  "Spanish: crear cuenta": facts({ submit: "Crear cuenta" }),
  "Spanish: registrarse": facts({ heading: "Registrarse" }),
};
const NOT_SIGNUPS = {
  "plain sign-in": facts({ passwords: [pw(["current-password"])], submit: "Sign in" }),
  "sign-in without tokens": facts({ submit: "Log in" }),
  "sign-in that marks new-password against autofill": facts({ passwords: [pw(["new-password"])], submit: "Log in" }),
  "sign-in by heading": facts({ passwords: [pw(["new-password"])], heading: "Welcome back! Sign in", submit: "Continue" }),
  "sign-in by path": facts({ passwords: [pw(["new-password"])], path: "/u/login" }),
  "sign-in submit beats a sign-up title": facts({ submit: "Sign in", title: "Sign up for Example" }),
  "change password: current, new, confirm": facts({ passwords: [pw(["current-password"]), pw(["new-password"])], submit: "Change password" }),
  "change password: an unmarked old field": facts({ passwords: [pw([], "oldPassword Old password"), pw(["new-password"])] }),
  "three password fields": facts({ passwords: [pw(), pw(["new-password"]), pw([], "confirm")] }),
  "reset password heading": facts({ passwords: [pw(["new-password"]), pw(["new-password"])], heading: "Reset your password" }),
  "choose a new password": facts({ passwords: [pw(["new-password"]), pw([], "confirm")], heading: "Choose a new password", submit: "Save" }),
  "reset path": facts({ passwords: [pw(["new-password"])], path: "/password/reset/abc" }),
  "forgot password title on a create-like form": facts({ passwords: [pw(["new-password"])], title: "Forgot password?", submit: "Create account" }),
  "no password field": facts({ passwords: [], submit: "Sign up" }),
  "one plain password, no words": facts(),
  "two unmarked password fields that are not a confirmation": facts({ passwords: [pw(), pw([], "pin")] }),
  "Polish: zaloguj się": facts({ submit: "Zaloguj się" }),
  "Polish: zmień hasło": facts({ passwords: [pw(["new-password"])], heading: "Zmień hasło" }),
  "German: anmelden": facts({ submit: "Anmelden" }),
  "German: Passwort ändern": facts({ passwords: [pw(["new-password"])], heading: "Passwort ändern" }),
  "registered users sign in": facts({ heading: "Registered users", submit: "Sign in" }),
  // Review cases and more languages.
  "a sign-in heading beats a Get started button": facts({ passwords: [pw(["new-password"])], heading: "Sign in to Example", submit: "Get started" }),
  "a current-password field beats a Get started button": facts({ passwords: [pw(["current-password"])], submit: "Get started" }),
  "a sign-in path beats a Get started button": facts({ submit: "Get started", path: "/login" }),
  "Get started under a mixed sign-in or sign-up title": facts({ submit: "Get started", title: "Sign in or sign up" }),
  "French: se connecter": facts({ submit: "Se connecter" }),
  "French: mot de passe oublié": facts({ passwords: [pw(["new-password"])], heading: "Mot de passe oublié ?" }),
  "Spanish: iniciar sesión": facts({ submit: "Iniciar sesión" }),
  "Spanish: restablecer la contraseña": facts({ passwords: [pw(["new-password"])], heading: "Restablecer la contraseña" }),
};
for (const [name, value] of Object.entries(SIGNUPS)) test(`sign-up: ${name}`, () => assert.equal(signup(value), true));
for (const [name, value] of Object.entries(NOT_SIGNUPS)) test(`not a sign-up: ${name}`, () => assert.equal(signup(value), false));

test("password rule: the default, maxlength, minlength and the 12 to 64 range of the app", () => {
  assert.deepEqual({ ...passwordRule([{ maxLength: -1, minLength: -1, pattern: null }]) }, { ok: true, length: 20, symbols: true });
  assert.equal(passwordRule([{ maxLength: 16, minLength: -1 }]).length, 16);
  assert.equal(passwordRule([{ maxLength: -1, minLength: 32 }]).length, 32);
  assert.equal(passwordRule([{ maxLength: 40, minLength: 30 }]).length, 30);
  // The shortest maxlength of the password and its confirmation wins.
  assert.equal(passwordRule([{ maxLength: 24, minLength: -1 }, { maxLength: 18, minLength: -1 }]).length, 18);
  assert.equal(passwordRule([{ maxLength: 8, minLength: -1 }]).ok, false);
  assert.equal(passwordRule([{ maxLength: -1, minLength: 80 }]).ok, false);
  assert.equal(passwordRule([{ maxLength: 12, minLength: -1 }]).length, 12);
  assert.equal(passwordRule([{ maxLength: 64, minLength: 64 }]).length, 64);
});

test("password rule: a strictly simple pattern bounds the length and the alphabet", () => {
  const rule = (pattern, maxLength = -1) => ({ ...passwordRule([{ maxLength, minLength: -1, pattern }]) });
  assert.deepEqual(rule(".{8,}"), { ok: true, length: 20, symbols: true });
  assert.deepEqual(rule("^.{12,40}$"), { ok: true, length: 20, symbols: true });
  assert.deepEqual(rule(".+"), { ok: true, length: 20, symbols: true });
  // Exactly 16 letters and digits: the quantifier sets the length.
  assert.deepEqual(rule("[A-Za-z0-9]{16}"), { ok: true, length: 16, symbols: false });
  assert.deepEqual(rule("^[A-Za-z0-9]{16}$"), { ok: true, length: 16, symbols: false });
  assert.deepEqual(rule("[A-Za-z0-9]{8,32}"), { ok: true, length: 20, symbols: false });
  assert.deepEqual(rule("^[A-Za-z0-9]{8,14}$"), { ok: true, length: 14, symbols: false });
  assert.deepEqual(rule("[\\w]{12,}"), { ok: true, length: 20, symbols: false });
  // Refuses only some of the app's symbols (~ and ^): letters and digits only.
  assert.deepEqual(rule("[A-Za-z0-9!@#$%&*]+"), { ok: true, length: 20, symbols: false });
  assert.deepEqual(rule("[^\\s]{8,64}"), { ok: true, length: 20, symbols: true });
  assert.deepEqual(rule(".{12,14}", 14), { ok: true, length: 14, symbols: true });
});

test("password rule: no rule for any other pattern, or when a password of the app could fail the field", () => {
  for (const [pattern, maxLength = -1] of [
    [""], // an empty pattern: only an empty value matches
    ["(?=.*[A-Z])(?=.*[a-z])(?=.*\\d).{12,}"], // lookarounds
    ["(?!.*\\s).{12,40}"],
    ["(?:[A-Za-z0-9]){12,}"], // a group
    ["[a-z]+|[A-Z]+"], // alternation
    ["[[a-z][A-Z]]{12,}"], // a nested class
    ["[\\q{ab}a-z]{12,}"], // a v-flag string class
    ["[\\w--_]{12,}"], // a v-flag set operation
    ["\\S{12,}"], // an atom that is not a class or "."
    ["(unclosed"], // does not compile
    ["\\d{6}"], // digits only
    [".{20}", 14], // the pattern wants 20, maxlength allows 14
    ["[A-Za-z0-9]{8}"], // shorter than the app makes
    ["[A-Za-z0-9]{70}"], // longer than the app makes
    ["[a-z]{12,}"], // letters only: the app's password has digits
    ["x".repeat(300)], // too long to evaluate
  ]) assert.equal(passwordRule([{ maxLength, minLength: -1, pattern }]).ok, false, pattern);
});

// Pages for capture(): the facts come from the real DOM walk of login-target.js.
function backblaze() {
  const email = input({ type: "email", name: "email", id: "email", readonly: true, value: "owner@example.com" });
  const password = input({ type: "password", name: "password", id: "password" });
  const p = page([el("h1", {}, "Create your account."), form({ id: "signup-form" }, el("label", {}, "Email", email),
    el("label", {}, "Password", password), el("button", { type: "submit" }, "Create Account"))],
  { title: "Backblaze", path: "/" });
  p.run("login-target.js");
  return { ...p, email, password };
}
function signIn() {
  const username = input({ type: "email", name: "username", autocomplete: "username" });
  const password = input({ type: "password", name: "password", autocomplete: "current-password" });
  const p = page([el("h1", {}, "Welcome"), form({}, username, password, el("button", {}, "Sign in"))], { title: "Example", path: "/" });
  p.run("login-target.js");
  return { ...p, username, password };
}
function changePassword() {
  const current = input({ type: "password", name: "current", autocomplete: "current-password" });
  const fresh = input({ type: "password", name: "new", autocomplete: "new-password" });
  const confirm = input({ type: "password", name: "confirm", autocomplete: "new-password" });
  const p = page([el("h2", {}, "Security"), form({}, current, fresh, confirm, el("button", {}, "Save"))], { title: "Settings", path: "/settings" });
  p.run("login-target.js");
  return { ...p, fresh };
}

test("capture reads the DOM: a Backblaze-like page is a sign-up, and the read-only email is its account", async () => {
  const p = backblaze();
  const capture = p.context.apassyLoginTarget.capture(p.password);
  assert.equal(capture.ok, true);
  assert.equal(capture.signup, true);
  assert.equal(capture.username, "owner@example.com");
  const read = p.context.apassyLoginTarget.read(capture.token);
  assert.equal(read.username, "owner@example.com");
  assert.deepEqual({ ...p.context.apassyLoginTarget.newPassword(capture.token) }, { ok: true, length: 20, symbols: true });
  // The read-only field is shown, never filled.
  const fill = await p.context.apassyLoginTarget.fill(capture.token, p.location.origin, "other@example.com", "synthetic-new", "new");
  assert.equal(fill.password, true);
  assert.equal(fill.username, false);
  assert.equal(p.email.value, "owner@example.com");
  assert.equal(p.password.value, "synthetic-new");
});

test("capture reads the DOM: a sign-in form and a change-password form are not sign-ups", () => {
  const a = signIn();
  assert.equal(a.context.apassyLoginTarget.capture(a.password).signup, false);
  const b = changePassword();
  assert.equal(b.context.apassyLoginTarget.capture(b.fresh).signup, false);
});

test("a sign-up field that no password of the app surely fits is not offered Use Strong Password", () => {
  for (const pattern of ["\\d{6}", "(?=.*[!@#$]).{8,}"]) {
    const password = input({ type: "password", name: "password", autocomplete: "new-password", pattern });
    const p = page([form({}, input({ type: "email", name: "email", value: "new@example.com" }), password, el("button", {}, "Sign up"))]);
    p.run("login-target.js");
    assert.equal(p.context.apassyLoginTarget.capture(password).signup, false, pattern);
  }
});

test("the new-password rule reads maxlength, minlength and pattern of the bound fields", () => {
  const password = input({ type: "password", name: "password", autocomplete: "new-password", maxlength: "16", pattern: "[A-Za-z0-9]+" });
  const confirm = input({ type: "password", name: "confirm", autocomplete: "new-password", minlength: "14" });
  const user = input({ type: "email", name: "email", value: "new@example.com" });
  const p = page([form({}, user, password, confirm, el("button", {}, "Sign up"))]);
  p.run("login-target.js");
  const capture = p.context.apassyLoginTarget.capture(password);
  assert.equal(capture.signup, true);
  assert.deepEqual({ ...p.context.apassyLoginTarget.newPassword(capture.token) }, { ok: true, length: 16, symbols: false });
});

test("a filled password is never offered again by the save banner; a typed one still is", async () => {
  const p = backblaze();
  const api = p.context.apassyLoginTarget;
  const typed = api.typedTracker({ schedule: () => 0, cancel() {} });
  // login-save.js forgets the typed marker of each field that Apassy fills.
  p.context.apassyLoginSave = { filled: (field) => typed.clear(field) };
  const scope = api.group(p.password);
  p.password.value = "typed-by-owner";
  typed.input(p.password, true);
  // A typed password with a read-only email: the banner gets that email.
  assert.deepEqual({ ...api.submission(scope, (field) => typed.has(field)) }, { username: "owner@example.com", password: "typed-by-owner" });
  const capture = api.capture(p.password);
  await api.fill(capture.token, p.location.origin, "owner@example.com", "made-by-apassy", "new");
  assert.equal(p.password.value, "made-by-apassy");
  assert.equal(api.submission(scope, (field) => typed.has(field)), null);
});

// The panel's state for a captured form. login-suggestions.js runs against the
// same synthetic page; it opens nothing until a field has focus.
function panel(p) {
  p.run("login-suggestions.js");
  return p.context.apassyLoginPanelView;
}
const ok = (logins = [], emptyReason = null) => ({ ok: true, logins, emptyReason });
const LOGIN = { item: 7, title: "Example", username: "saved@example.com" };

// A menu model as the owner reads it: each row's visible texts, and "—" for a separator.
const read = (model) => [...model.rows].map((row) => (row.sep ? "—" : [row.title, row.sub].filter(Boolean).join(" / ")));
const words = (model) => read(model).filter((r) => r !== "—").join(" ").split(/\s+/).filter((w) => /[\w@]/.test(w)).length;

test("menu: a sign-up leads with Use Strong Password, then Other Accounts…", () => {
  const p = backblaze();
  const { view } = panel(p);
  const capture = p.context.apassyLoginTarget.capture(p.password);
  for (const reply of [ok(), ok([], "username"), ok([LOGIN])]) {
    const next = view(capture.signup, reply, { account: capture.username, page: "site.example" });
    assert.equal(next.state, "signup");
    assert.deepEqual(read(next), ["Use Strong Password / Saves owner@example.com", "—", "Other Accounts…"]);
    assert.deepEqual([next.rows[0].action, next.rows[0].sel, next.rows[2].action], ["strong", true, "accounts"]);
  }
  // Without an account on the page the row says so and does nothing.
  const none = view(true, ok(), { account: "" });
  assert.deepEqual([read(none)[0], none.rows[0].action], ["Use Strong Password / Enter an email first", null]);
});

test("menu: sign-in and change-password forms list the saved accounts; nothing saved means no menu", () => {
  for (const p of [signIn(), changePassword()]) {
    const { view } = panel(p);
    const capture = p.context.apassyLoginTarget.capture(p.password || p.fresh);
    const list = view(capture.signup, ok([LOGIN, { item: 8, title: "Work", username: "work@example.com" }]), { page: "site.example" });
    assert.equal(list.state, "list");
    assert.deepEqual(read(list), ["saved@example.com / site.example", "work@example.com / site.example", "—", "Other Accounts…"]);
    assert.deepEqual([...list.rows].map((r) => Boolean(r.sel)), [true, false, false, false]);
    assert.deepEqual(read(view(capture.signup, ok([], "username"))), ["Other Accounts…"]);
    const empty = view(capture.signup, ok());
    assert.deepEqual([empty.state, empty.rows.length], ["empty", 0]);
  }
});

test("menu: every state, with its exact rows", () => {
  const { view, waiting, outcome, TEXT } = panel(backblaze());
  const states = {
    waiting: [waiting(), ["Confirm in Apassy… / Nothing filled yet"]],
    "waiting, remote control": [waiting(TEXT.remote), ["Confirm in Apassy… / Asks each time: this browser allows remote control"]],
    saved: [outcome("create", { ok: true }), ["Saved in Apassy"]],
    filled: [outcome("fill", { ok: true }), ["Filled"]],
    "not saved": [outcome("create", { ok: false, code: "cancelled" }), ["Not saved / Declined in Apassy", "—", "Try Again"]],
    "partly filled": [outcome("create", { ok: false, code: "partial", item: 13 }), ["Confirmation not filled / Saved in Apassy", "—", "Fill Again"]],
    "rules changed": [outcome("create", { ok: false, code: "rules_changed", item: 13 }), ["Not filled / Field rules changed", "—", "Fill Again"]],
    "saved, account changed": [outcome("create", { ok: false, code: "account_changed", item: 13 }), ["Not filled / Account changed", "—", "Other Accounts…"]],
    "already saved": [outcome("create", { ok: false, code: "exists" }), ["Not saved / Already in Apassy", "—", "Other Accounts…"]],
    "answer lost": [outcome("create", { ok: false, code: "timeout" }), ["Not confirmed / Check Apassy", "—", "Open Apassy"]],
    "fill declined": [outcome("fill", { ok: false, code: "cancelled" }, 7), ["Not filled / Declined in Apassy", "—", "Try Again"]],
    "fill partly": [outcome("fill", { ok: false, code: "partial" }, 7), ["Confirmation not filled / Saved in Apassy", "—", "Fill Again"]],
    locked: [view(false, { ok: false, code: "vault_locked" }), ["Apassy is locked", "—", "Open Apassy"]],
    "not running": [view(true, { ok: false, code: "not_running" }), ["Apassy is not running", "—", "Open Apassy"]],
    "no answer": [view(false, { ok: false, code: "host_failed" }), ["Apassy did not answer", "—", "Try Again"]],
    "accounts, none": [view(false, ok(), { accounts: true }), ["No logins for this site", "—", "Open Apassy"]],
  };
  for (const [name, [model, rows]] of Object.entries(states)) assert.deepEqual(read(model), rows, name);
  // The way out is the highlighted, accent row; status rows are not actions.
  const notSaved = states["not saved"][0].rows;
  assert.deepEqual([notSaved[0].action, notSaved[2].action, notSaved[2].act, notSaved[2].sel], [undefined, "retry", true, true]);
  assert.equal(states["partly filled"][0].rows[2].item, 13);
  assert.equal(states["fill partly"][0].rows[2].item, 7);
  assert.deepEqual([states.locked[0].state, states["no answer"][0].state], ["recovery", "failure"]);
  assert.doesNotMatch(Object.values(TEXT).join(" "), /Already saved|missing Website|Dismiss|Show all accounts/);
});

test("menu: few words in each state", () => {
  const { view, waiting, outcome } = panel(backblaze());
  const counts = {
    signup: [view(true, ok(), { account: "owner@example.com" }), 7],
    waiting: [waiting(), 6],
    saved: [outcome("create", { ok: true }), 3],
    "not saved": [outcome("create", { ok: false, code: "cancelled" }), 7],
    "partly filled": [outcome("create", { ok: false, code: "partial", item: 13 }), 8],
    "sign-in, 2 accounts": [view(false, ok([LOGIN, { item: 8, title: "Work", username: "work@example.com" }]), { page: "example.com" }), 6],
    "sign-in, nothing saved": [view(false, ok()), 0],
    locked: [view(false, { ok: false, code: "vault_locked" }), 5],
  };
  for (const [name, [model, count]] of Object.entries(counts)) assert.equal(words(model), count, name);
});
