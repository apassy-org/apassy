// ISOLATED world only. Actual nodes stay here, never in page attributes or messages.
// A token names one document, URL, form, and exact set of input nodes for five minutes.
(() => {
  if (self.apassyLoginTarget) return;
  const targets = new Map();
  const TTL = 5 * 60 * 1000;
  const words = /user|e-?mail|login|account|identifier|sign-?in|\buid\b/i;
  const passwordWords = /pass|pwd|secret/i;
  const tokens = (el) => (el.autocomplete || "").toLowerCase().split(/\s+/);
  const usable = (el) => el instanceof HTMLInputElement && !el.disabled && !el.readOnly &&
    el.type !== "hidden" && el.getBoundingClientRect().width > 0 && el.getBoundingClientRect().height > 0 &&
    (typeof el.checkVisibility !== "function" || el.checkVisibility({ visibilityProperty: true }));
  const signals = (el) => [el.name, el.id, el.autocomplete, el.getAttribute("aria-label"), el.placeholder,
    ...Array.from(el.labels || [], (label) => label.textContent)].join(" ");
  const negative = /search|one-time|\botp\b|verification|newsletter|subscribe/i;
  const user = (el) => ["text", "email", "tel"].includes(el.type) &&
    !passwordWords.test(signals(el)) && !negative.test(signals(el));
  const eligible = (el) => {
    if (!usable(el)) return false;
    if (el.type === "password") return !tokens(el).includes("one-time-code");
    if (!user(el)) return false;
    const scope = el.form || el.closest("fieldset, [role=group]") || el.parentElement;
    if (scope && /newsletter|subscribe/i.test([scope.id, scope.getAttribute("aria-label"),
      ...Array.from(scope.querySelectorAll("button, input[type=submit]"), (b) => b.textContent || b.value)].join(" ")) &&
      !scope.querySelector('input[type=password]')) return false;
    return el.type === "email" || tokens(el).includes("username") || words.test(signals(el));
  };
  // A prefilled account field that the page shows but does not let the owner edit
  // (a sign-up step after "enter your email"). Read for its value only, never filled.
  const shownUser = (el) => el instanceof HTMLInputElement && (el.readOnly || el.disabled) &&
    ["text", "email", "tel"].includes(el.type) && Boolean(el.value.trim()) &&
    el.getBoundingClientRect().width > 0 && el.getBoundingClientRect().height > 0 &&
    (typeof el.checkVisibility !== "function" || el.checkVisibility({ visibilityProperty: true })) &&
    !passwordWords.test(signals(el)) && !negative.test(signals(el)) &&
    (el.type === "email" || tokens(el).includes("username") || tokens(el).includes("email") || words.test(signals(el)));
  const shownUsername = (scope) => [...(scope?.querySelectorAll?.("input") || [])].find(shownUser) || null;

  // Sign-up detection (pure: it reads only the facts below, so it is unit-tested).
  // Intent words in the submit button, the nearest heading, the form, the title, then
  // the URL path: the first source that says only one of sign-up or sign-in decides.
  // Without such words, a marked new-password field or a password-plus-confirmation
  // pair decides. A current-password field, a third password field, or change/reset
  // words mean "not a sign-up".
  const SIGNUP_WORDS = /\bsign[\s_-]?up\b|\bcreate\s+(?:\S+\s+){0,2}account\b|\bregist(?:er|ration)\b|\bjoin\b|\bget\s+started\b|\bnew\s+account\b|\bopen\s+(?:an?\s+)?account\b|za[łl][óo][żz]\s+(?:\S+\s+)?konto|\bzarejestruj|\brejestracja|utw[óo]rz\s+(?:\S+\s+)?konto|\bnowe\s+konto|\bregistrier(?:en|ung)\b|\bkonto\s+(?:erstellen|anlegen|er[öo]ffnen)|\bneues\s+konto/iu;
  const SIGNIN_WORDS = /\bsign[\s_-]?in\b|\blog[\s_-]?(?:in|on)\b|\banmeld(?:en|ung)\b|\beinloggen\b|\bzaloguj|\blogowanie/iu;
  const CHANGE_WORDS = /\b(?:change|reset|update|forgot(?:ten)?|recover|renew)\b[^.]{0,20}\bpassword|\bpassword\s+(?:reset|change|recovery)\b|\bnew\s+password\b|\bpasswort\s+(?:[äa]ndern|zur[üu]cksetzen|vergessen)|\bneues\s+passwort|(?:zmie[ńn]|zmiana|resetuj|odzyskaj|przypomnij|nie\s+pami[ęe]tasz)\s+has[łl]|\bnowe\s+has[łl]o/iu;
  const CHANGE_PATH = /reset|forgot|recover|change[-_]?password|password[-_/]?(?:reset|change)/i;
  const CURRENT_WORDS = /current|\bold|existing|aktuell|bisherig|obecne|\bstare\b|dotychczas/i;
  const CONFIRM_WORDS = /confirm|repeat|again|verify|retype|re-?enter|wiederhol|best[äa]tig|powt[óo]rz|potwierd/i;
  function signupIntent(text) {
    const up = SIGNUP_WORDS.test(text || ""), down = SIGNIN_WORDS.test(text || "");
    return up === down ? null : up ? "up" : "in";
  }
  function signup(facts) {
    const passwords = facts?.passwords || [];
    if (!passwords.length || passwords.length > 2) return false;
    if (passwords.some((p) => p.tokens.includes("current-password") || CURRENT_WORDS.test(p.hint || ""))) return false;
    const sources = [facts.submit, facts.heading, facts.form, facts.title];
    if (sources.some((text) => CHANGE_WORDS.test(text || "")) || CHANGE_PATH.test(facts.path || "")) return false;
    for (const text of [...sources, (facts.path || "").replace(/[/_.#-]+/g, " ")]) {
      const intent = signupIntent(text);
      if (intent) return intent === "up";
    }
    if (passwords.some((p) => p.tokens.includes("new-password"))) return true;
    return passwords.length === 2 && CONFIRM_WORDS.test(passwords[1].hint || "");
  }
  const SUBMIT = 'button[type=submit], button:not([type]), input[type=submit]';
  const shortText = (el) => el ? String(el.textContent || el.value || el.getAttribute?.("aria-label") || "").replace(/\s+/g, " ").trim().slice(0, 200) : "";
  function nearestHeading(field) {
    // In the field's own shadow root first, then in the document, compared with the
    // outermost shadow host (page order across shadow trees is not defined).
    let anchor = field;
    while (anchor.getRootNode?.() !== document && anchor.getRootNode?.()?.host) anchor = anchor.getRootNode().host;
    const roots = field.getRootNode?.() === document ? [[document, field]] : [[field.getRootNode?.(), field], [document, anchor]];
    for (const [root, node] of roots) {
      let best = null;
      for (const heading of root?.querySelectorAll?.("h1, h2, h3, [role=heading]") || []) {
        // A heading before the field in page order; the last one is the nearest.
        if (heading.compareDocumentPosition(node) & 4) best = heading;
      }
      if (best) return shortText(best);
    }
    return "";
  }
  function signupFacts(scope, field, passwords) {
    const buttons = [...(scope.querySelectorAll?.(SUBMIT) || [])];
    let form = "";
    if (scope.tagName === "FORM") {
      let action = "";
      try { action = scope.hasAttribute("action") ? new URL(scope.action, document.baseURI).pathname : ""; } catch (_) { /* no path */ }
      form = [scope.id, scope.getAttribute("name"), scope.getAttribute("aria-label"), action.replace(/[/_.-]+/g, " "),
        shortText(scope.querySelector?.("legend, h1, h2, h3, [role=heading]"))].filter(Boolean).join(" ");
    }
    return { passwords: passwords.map((el) => ({ tokens: tokens(el), hint: signals(el) })),
      submit: shortText(buttons[0]), heading: nearestHeading(field), form,
      title: String(document.title || ""), path: `${location.pathname || ""}${location.hash || ""}` };
  }

  // The length and the symbols of a password that Apassy makes for these fields
  // (wire: 12 to 64 characters, letters and digits, symbols when wanted). The field's
  // maxlength and minlength set the length. A pattern that refuses a password with
  // the app's symbols gets letters and digits only.
  const NEW = { min: 12, standard: 20, max: 64 };
  const SYMBOLS = "!#$%&*+-.:;=?@^_~";
  function compilePattern(pattern) {
    if (!pattern) return null;
    try { return new RegExp(`^(?:${pattern})$`, "v"); } catch (_) { return null; }
  }
  function passwordRule(fields) {
    let length = NEW.standard;
    for (const f of fields) if (f.minLength > 0) length = Math.max(length, f.minLength);
    for (const f of fields) if (f.maxLength > 0) length = Math.min(length, f.maxLength);
    if (length < NEW.min) return { ok: false, reason: "max_length" };
    if (length > NEW.max) return { ok: false, reason: "min_length" };
    const patterns = fields.map((f) => compilePattern(f.pattern)).filter(Boolean);
    // Each probe has a lowercase and an uppercase letter, a digit, and symbols; together
    // they hold every symbol, as the passwords of the app can.
    const probes = [];
    for (let at = 0; at < SYMBOLS.length; at += length - 3) {
      probes.push(`aB3${SYMBOLS.slice(at, at + length - 3)}cD4eF5gH6iJ7kL8mN9pQ2rS`.slice(0, length));
    }
    const symbols = patterns.every((re) => probes.every((probe) => re.test(probe)));
    return { ok: true, length, symbols };
  }

  function inputs(root = document) {
    const out = [];
    for (const el of root.querySelectorAll("*")) {
      if (usable(el)) out.push(el);
      if (el.shadowRoot) out.push(...inputs(el.shadowRoot));
    }
    return out;
  }
  function active() {
    let el = document.activeElement;
    while (el && el.shadowRoot && el.shadowRoot.activeElement) el = el.shadowRoot.activeElement;
    return el;
  }
  const signature = (el) => [el.type, el.name, el.id, el.autocomplete].join("\0");
  function group(el) {
    return el.form || el.closest("fieldset, [role=group]") || el.parentElement || el.getRootNode();
  }
  function members(scope) {
    return inputs().filter((el) => el.form ? el.form === scope : group(el) === scope);
  }
  // The login field of this document that last had a trusted focus. Opening the
  // toolbar popup can take the focus from the page (and a page may blur its field
  // then), so capture() falls back to it. Kept in this isolated world only.
  const REMEMBER = 5 * 60 * 1000;
  let last = null;
  document.addEventListener("focusin", (event) => {
    const field = event.composedPath()[0];
    if (event.isTrusted && eligible(field)) last = { field, href: location.href, at: Date.now() };
  }, true);
  self.addEventListener("pagehide", () => { last = null; });
  function remembered() {
    const age = last ? Date.now() - last.at : Infinity;
    if (last && (!last.field.isConnected || !eligible(last.field) || last.href !== location.href || age < 0 || age > REMEMBER)) last = null;
    return last;
  }
  // `source` says how the field was found ("focus", "remembered", or "single": the only
  // login form of the document), and `focusAt` when it last had a trusted focus (0 when
  // unknown), so the worker can choose among the frames of a tab.
  function capture(preferred) {
    for (const [key, t] of targets) if (Date.now() - t.at > TTL) targets.delete(key);
    while (targets.size >= 32) targets.delete(targets.keys().next().value);
    let field = eligible(preferred) ? preferred : active(), source = "focus";
    if (field && /^(IFRAME|FRAME)$/.test(field.tagName)) return { ok: false, reason: "frame", source };
    if (!eligible(field) && remembered()) { field = last.field; source = "remembered"; }
    if (!eligible(field)) {
      source = "single";
      const candidates = inputs().filter(eligible);
      const groups = [...new Set(candidates.map(group))];
      // Never infer one of two forms from document order. Prefer login over newsletter.
      const passwordGroups = groups.filter((scope) => members(scope).some((el) => el.type === "password"));
      const choices = passwordGroups.length ? passwordGroups : groups;
      if (choices.length !== 1) return { ok: false, reason: choices.length ? "ambiguous" : "no_fields", source };
      field = candidates.find((el) => group(el) === choices[0]);
    }
    const focusAt = source !== "single" && last?.field === field ? last.at : 0;
    const scope = group(field);
    const all = members(scope);
    const passwords = all.filter((el) => el.type === "password" && !tokens(el).includes("one-time-code"));
    const username = user(field) ? field : all.find((el) => user(el) && tokens(el).includes("username")) ||
      all.find((el) => user(el) && (el.type === "email" || words.test(signals(el)))) ||
      all.find(user) || null;
    const current = field.type === "password" ? field : passwords.find((el) => tokens(el).includes("current-password")) ||
      passwords.find((el) => !tokens(el).includes("new-password")) || passwords[0] || null;
    // Multiple password fields without a real form/group need an explicit focused password.
    if (!field.form && passwords.length > 1 && field.type !== "password") return { ok: false, reason: "ambiguous", source };
    const token = crypto.randomUUID();
    const form = field.form;
    if (form && form.hasAttribute("action") && new URL(form.action, document.baseURI).origin !== self.origin) return { ok: false, reason: "form_origin", source, focusAt };
    const shown = username ? null : shownUsername(scope);
    let isSignup = false;
    try { isSignup = signup(signupFacts(scope, field, passwords)); } catch (_) { /* unknown page shape: not a sign-up */ }
    targets.set(token, { at: Date.now(), href: location.href, scope, field, username, shown, current,
      passwords, all, signatures: all.map(signature), action: form ? form.action : null });
    return { ok: true, token, username: username ? username.value : shown ? shown.value.trim() : "", hasPassword: Boolean(current && current.value),
      passwordFields: passwords.length, newPasswordFields: passwords.filter((el) => !tokens(el).includes("current-password")).length,
      signup: isSignup, source, focusAt };
  }
  // The rule for a new password in the new-password fields of a captured form.
  function newPassword(token) {
    const t = valid(token);
    if (!t) return { ok: false, reason: "target" };
    const fields = t.passwords.filter((el) => !tokens(el).includes("current-password"));
    if (!fields.length) return { ok: false, reason: "no_fields" };
    return passwordRule(fields.map((el) => ({ maxLength: el.maxLength, minLength: el.minLength, pattern: el.getAttribute("pattern") || "" })));
  }
  function valid(token) {
    const t = targets.get(token);
    if (!t || Date.now() - t.at > TTL || location.href !== t.href || !t.field.isConnected) return null;
    if (t.action !== null && (!t.field.form || t.field.form !== t.scope || t.field.form.action !== t.action)) return null;
    const all = members(t.scope);
    if (all.length !== t.all.length || all.some((el, i) => el !== t.all[i] || signature(el) !== t.signatures[i])) return null;
    const focused = active();
    if (eligible(focused) && !t.all.includes(focused)) return null;
    return t;
  }
  function read(token, secret = false, purpose = "login") {
    const t = valid(token);
    if (!t) return { ok: false, reason: "target" };
    let source = t.current;
    if (purpose === "update") {
      const marked = t.passwords.filter((el) => tokens(el).includes("new-password"));
      if (marked.length) {
        const extra = t.passwords.filter((el) => !marked.includes(el) && !tokens(el).includes("current-password"));
        if (extra.some((el) => !/confirm|repeat|again|verify/i.test([el.name, el.id, el.getAttribute("aria-label")].join(" ")))) {
          return { ok: false, reason: "ambiguous_password" };
        }
        const confirmations = [...marked.slice(1), ...extra];
        if (confirmations.some((el) => el.value !== marked[0].value)) return { ok: false, reason: "password_confirmation" };
        source = marked[0];
      } else if (t.passwords.length !== 1) {
        return { ok: false, reason: "ambiguous_password" };
      } else source = t.passwords[0];
    }
    const shown = t.shown?.isConnected && shownUser(t.shown) ? t.shown.value.trim() : "";
    return { ok: true, username: t.username ? t.username.value : shown, hasPassword: Boolean(source && source.value),
      passwordFields: t.passwords.length, newPasswordFields: t.passwords.filter((el) => !tokens(el).includes("current-password")).length,
      ...(secret ? { password: source ? source.value : "" } : {}) };
  }

  function fill(token, origin, username, password, mode) {
    const t = self.origin === origin && valid(token);
    if (!t) return { ok: false, reason: "target" };
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
    const put = (el, value) => {
      // Input events may synchronously replace a React/SPA form. Stop before the next field.
      if (!valid(token)) return false;
      el.focus();
      if (!valid(token)) return false;
      setter.call(el, value);
      self.apassyLoginSave?.filled(el);
      el.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
      el.dispatchEvent(new Event("change", { bubbles: true, composed: true }));
      return true;
    };
    const result = { ok: false, reason: "no_fields", username: false, password: false, passwords: 0 };
    const passwords = mode === "new" ? t.passwords.filter((el) => !tokens(el).includes("current-password")) : [t.current].filter(Boolean);
    if (mode === "new" && !passwords.length) return result;
    if (t.username && username) result.username = put(t.username, username);
    for (const el of passwords) if (password && put(el, password)) { result.password = true; result.passwords++; }
    if (passwords.length && password && !result.password && !valid(token)) return { ...result, reason: "target" };
    result.ok = result.username || result.password;
    result.reason = result.ok ? "" : "target";
    return result;
  }
  function submissionAllowed(scope, submitter) {
    if (!scope || /search|one-time|\botp\b|verification|newsletter|subscribe/i.test([scope.id, scope.getAttribute("role"), scope.getAttribute("aria-label")].join(" "))) return null;
    if (scope.tagName === "FORM") {
      if (submitter?.form && submitter.form !== scope) return false;
      const action = submitter?.hasAttribute("formaction") ? submitter.formAction : scope.action;
      const target = submitter?.hasAttribute("formtarget") ? submitter.formTarget : scope.target || document.querySelector("base[target]")?.target;
      if (new URL(action, document.baseURI).origin !== self.origin || (target && target.toLowerCase() !== "_self")) return false;
    }
    return true;
  }
  function submission(scope, typed, submitter) {
    if (!submissionAllowed(scope, submitter)) return null;
    const all = members(scope);
    if (all.some((el) => el.type === "search" || negative.test(signals(el)))) return null;
    const username = all.find((el) => user(el) && eligible(el) && tokens(el).includes("username")) || all.find((el) => user(el) && eligible(el));
    const passwords = all.filter((el) => el.type === "password" && eligible(el));
    if (!passwords.length) return username?.value.trim() ? { username: username.value.trim(), password: "" } : null;
    const marked = passwords.filter((el) => tokens(el).includes("new-password"));
    const choices = marked.length ? marked : passwords;
    const source = choices[0];
    // Prefer a marked new password in change forms; refuse ambiguous old/new pairs.
    if (!source || !typed(source) || !source.value || (!marked.length && choices.length > 1 &&
        choices.slice(1).some((el) => !/confirm|repeat|again|verify/i.test(signals(el))))) return null;
    const confirmations = passwords.filter((el) => el !== source && !tokens(el).includes("current-password"));
    if (confirmations.some((el) => el.value !== source.value)) return null;
    return { username: username?.value.trim() || shownUsername(scope)?.value.trim() || "", password: source.value };
  }
  function placement(field, panel, viewport, submits = []) {
    const gap = 6, margin = 8;
    if (field.bottom < margin || field.top > viewport.height - margin || viewport.width <= margin * 2) return null;
    const width = Math.min(panel.width, viewport.width - margin * 2);
    const left = Math.max(margin, Math.min(field.left, viewport.width - width - margin));
    const below = Math.max(0, viewport.height - margin - field.bottom - gap);
    const above = Math.max(0, field.top - gap - margin);
    const coversSubmit = submits.some((r) => r.left < left + width && r.right > left &&
      r.top < field.bottom + gap + panel.height && r.bottom > field.bottom + gap);
    const flip = (coversSubmit && above >= panel.height) || (below < panel.height && above > below);
    const height = Math.min(panel.height, flip ? above : below);
    if (height < 80) return null;
    return { left, top: flip ? field.top - gap - height : field.bottom + gap, height, width };
  }
  function typedTracker({ now = () => Date.now(), schedule = setTimeout, cancel = clearTimeout } = {}) {
    const records = new Map();
    function clear(field) {
      const record = records.get(field);
      if (record) { record.value = ""; cancel(record.timer); records.delete(field); }
    }
    return Object.freeze({
      input(field, trusted) {
        if (!trusted || field.type !== "password" || !eligible(field)) return;
        clear(field);
        if (records.size >= 32) clear(records.keys().next().value);
        const record = { value: field.value, until: now() + 180000 };
        record.timer = schedule(() => clear(field), 180000);
        records.set(field, record);
      },
      has(field) { const r = records.get(field); return Boolean(r && r.until > now() && r.value === field.value); },
      clear,
      clearAll() { for (const field of records.keys()) clear(field); },
    });
  }
  self.apassyLoginTarget = Object.freeze({ capture, read, fill, eligible, active, submission, submissionAllowed, group, placement, typedTracker,
    signup, passwordRule, newPassword });
})();
