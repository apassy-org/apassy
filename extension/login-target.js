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
  // It must belong to the form (or, without a form, to the same group) and be really
  // visible: no zero size, no hidden or transparent field or ancestor.
  const shownUser = (el) => el instanceof HTMLInputElement && (el.readOnly || el.disabled) &&
    ["text", "email", "tel"].includes(el.type) && Boolean(el.value.trim()) &&
    el.getBoundingClientRect().width > 0 && el.getBoundingClientRect().height > 0 &&
    (typeof el.checkVisibility !== "function" || el.checkVisibility({ opacityProperty: true, checkOpacity: true,
      visibilityProperty: true, checkVisibilityCSS: true })) &&
    !passwordWords.test(signals(el)) && !negative.test(signals(el)) &&
    (el.type === "email" || tokens(el).includes("username") || tokens(el).includes("email") || words.test(signals(el)));
  function shownUsername(scope) {
    const list = scope?.tagName === "FORM" && scope.elements ? [...scope.elements] : [...(scope?.querySelectorAll?.("input") || [])];
    return list.find((el) => shownUser(el) && (el.form ? el.form === scope : group(el) === scope)) || null;
  }

  // Sign-up detection (pure: it reads only the facts below, so it is unit-tested).
  // A current-password field, a third password field, or reset/forgot/change-password
  // words mean "not a sign-up". Then intent words in the submit button, the nearest
  // heading, the form, the title and the URL path: the first source that says only one
  // of sign-up or sign-in decides. "Get started" is weak: it counts only when no source
  // says sign-in. "New password" without sign-up words is a reset page. Without words,
  // a marked new-password field or a password-plus-confirmation pair decides.
  const SIGNUP_WORDS = /\bsign[\s_-]?up\b|\bcreate\s+(?:\S+\s+){0,2}account\b|\bregist(?:er|ration)\b|\bjoin\b|\bnew\s+account\b|\bopen\s+(?:an?\s+)?account\b|za[łl][óo][żz]\s+(?:\S+\s+)?konto|\bzarejestruj|\brejestracja|utw[óo]rz\s+(?:\S+\s+)?konto|\bnowe\s+konto|\bregistrier(?:en|ung)\b|\bkonto\s+(?:erstellen|anlegen|er[öo]ffnen)|\bneues\s+konto|\bcr[ée]e[rz]\s+(?:\S+\s+){0,2}compte\b|\binscri(?:re|ption|vez)\b|\bcrear\s+(?:\S+\s+){0,2}cuenta\b|\breg[ií]str(?:arse|arte|ate)\b/iu;
  const WEAK_SIGNUP_WORDS = /\bget\s+started\b/i;
  const SIGNIN_WORDS = /\bsign[\s_-]?in\b|\blog[\s_-]?(?:in|on)\b|\banmeld(?:en|ung)\b|\beinloggen\b|\bzaloguj|\blogowanie|\bse\s+connecter\b|\bconnexion\b|\bidentifiez[\s-]vous\b|\binicia(?:r)?\s+sesi[óo]n\b/iu;
  const RESET_WORDS = /\b(?:change|reset|update|forgot(?:ten)?|recover|renew)\b[^.]{0,20}\bpassword|\bpassword\s+(?:reset|change|recovery)\b|\bpasswort\s+(?:[äa]ndern|zur[üu]cksetzen|vergessen)|(?:zmie[ńn]|zmiana|resetuj|odzyskaj|przypomnij|nie\s+pami[ęe]tasz)\s+has[łl]|\bmot\s+de\s+passe\s+oubli|\b(?:r[ée]initialiser|changer)\s+(?:\S+\s+){0,2}mot\s+de\s+passe|\bolvidaste\s+(?:\S+\s+)?contrase|\b(?:restablecer|cambiar)\s+(?:\S+\s+){0,2}contrase/iu;
  const NEW_PASSWORD_WORDS = /\bnew\s+password\b|\bneues\s+passwort|\bnowe\s+has[łl]o|\bnouveau\s+mot\s+de\s+passe|\bnueva\s+contrase/iu;
  const CHANGE_PATH = /reset|forgot|recover|change[-_]?password|password[-_/]?(?:reset|change)/i;
  const CURRENT_WORDS = /current|\bold|existing|aktuell|bisherig|obecne|\bstare\b|dotychczas/i;
  const CONFIRM_WORDS = /confirm|repeat|again|verify|retype|re-?enter|wiederhol|best[äa]tig|powt[óo]rz|potwierd/i;
  function signup(facts) {
    const passwords = facts?.passwords || [];
    if (!passwords.length || passwords.length > 2) return false;
    if (passwords.some((p) => p.tokens.includes("current-password") || CURRENT_WORDS.test(p.hint || ""))) return false;
    const sources = [facts.submit, facts.heading, facts.form, facts.title, (facts.path || "").replace(/[/_.#-]+/g, " ")].map((t) => t || "");
    if (sources.some((text) => RESET_WORDS.test(text)) || CHANGE_PATH.test(facts.path || "")) return false;
    let weak = false;
    for (const text of sources) {
      const up = SIGNUP_WORDS.test(text), down = SIGNIN_WORDS.test(text);
      if (up !== down) return up;
      if (!down && WEAK_SIGNUP_WORDS.test(text)) weak = true;
    }
    if (sources.some((text) => NEW_PASSWORD_WORDS.test(text))) return false;
    if (weak || passwords.some((p) => p.tokens.includes("new-password"))) return true;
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

  // The length and the symbols of a password that Apassy makes for these fields. The
  // app's generator (src/browser/password.rs) makes 12 to 64 characters from lowercase,
  // uppercase and digits, plus SYMBOLS when asked, with at least one of each class. A
  // rule is given only when every such password fits every field: its maxlength,
  // minlength and pattern. A pattern is used only in a shape whose answer is certain:
  // optional ^ and $, lookaheads (?=.*X) and (?!.*X), then one atom (., \d, \w, \S, or
  // a [class]) with +, *, {n}, {n,} or {n,m}. Its quantifier bounds the length. Any
  // other pattern gets no rule, so Use Strong Password is not offered for that field.
  const NEW = { min: 12, standard: 20, max: 64 };
  const LOWER = "abcdefghijklmnopqrstuvwxyz", UPPER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ", DIGITS = "0123456789";
  const SYMBOLS = "!#$%&*+-.:;=?@^_~";
  const MAX_PATTERN = 256;
  const regex = (source) => { try { return new RegExp(source, "v"); } catch (_) { return null; } };
  const ATOM = String.raw`\[(?:\\.|[^\]\\])*\]|\\[dDwWsS]|\.`;
  const LOOKAHEAD = new RegExp(String.raw`^\(\?([=!])\.\*\??(${ATOM}|[^\\()[\]{}|*+?.^$])\)`);
  const BODY = new RegExp(String.raw`^(${ATOM})(?:\{(\d{1,3})(?:(,)(\d{1,3})?)?\}|([+*]))$`);
  function patternShape(source) {
    let rest = source;
    if (rest.startsWith("^")) rest = rest.slice(1);
    if (rest.endsWith("$") && !rest.endsWith("\\$")) rest = rest.slice(0, -1);
    const needs = [], bans = [];
    for (let m = LOOKAHEAD.exec(rest); m; m = LOOKAHEAD.exec(rest)) {
      const re = regex(`^${m[2]}$`);
      if (!re) return null;
      (m[1] === "=" ? needs : bans).push(re);
      rest = rest.slice(m[0].length);
    }
    const body = BODY.exec(rest), atom = body && regex(`^${body[1]}$`);
    if (!atom) return null;
    const [, , n, comma, m, sign] = body;
    const min = sign ? (sign === "+" ? 1 : 0) : Number(n);
    const max = sign || (comma && m === undefined) ? Infinity : comma ? Number(m) : Number(n);
    return min <= max ? { atom, min, max, needs, bans } : null;
  }
  // Representative passwords of the generator, to check a pattern once more as a whole.
  function samples(length, classes) {
    const alphabet = classes.join(""), out = [];
    for (let seed = 1; out.length < 8; seed++) {
      let x = seed * 2654435761 >>> 0, text = "";
      for (let i = 0; i < length; i++) { x = (x * 1103515245 + 12345) >>> 0; text += alphabet[x % alphabet.length]; }
      const chars = [...text];
      classes.forEach((cls, i) => { chars[(seed + i * 3) % length] = cls[(seed * 7 + i) % cls.length]; });
      out.push(chars.join(""));
    }
    return out;
  }
  function passwordRule(fields) {
    let low = NEW.min, high = NEW.max;
    const shapes = [];
    for (const f of fields) {
      if (f.minLength > 0) low = Math.max(low, f.minLength);
      if (f.maxLength >= 0) high = Math.min(high, f.maxLength);
      if (!f.pattern) continue;
      if (String(f.pattern).length > MAX_PATTERN) return { ok: false, reason: "pattern" };
      // A pattern that does not compile is ignored by the browser, so it is here too.
      const whole = regex(`^(?:${f.pattern})$`);
      if (!whole) continue;
      const shape = patternShape(String(f.pattern));
      if (!shape) return { ok: false, reason: "pattern" };
      low = Math.max(low, shape.min);
      high = Math.min(high, shape.max);
      shapes.push({ ...shape, whole });
    }
    if (low > high) return { ok: false, reason: "length" };
    const length = Math.min(Math.max(NEW.standard, low), high);
    for (const symbols of [true, false]) {
      const classes = [LOWER, UPPER, DIGITS, ...(symbols ? [SYMBOLS] : [])], alphabet = [...classes.join("")];
      const fits = (s) => alphabet.every((c) => s.atom.test(c)) &&
        s.needs.every((re) => classes.some((cls) => [...cls].every((c) => re.test(c)))) &&
        s.bans.every((re) => !alphabet.some((c) => re.test(c)));
      if (shapes.every(fits) && samples(length, classes).every((text) => shapes.every((s) => s.whole.test(text)))) return { ok: true, length, symbols };
    }
    return { ok: false, reason: "pattern" };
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
  // A navigation inside the document (an SPA that leaves its URL and comes back, a
  // history step, a hash change) ends every target of the document: each token keeps
  // the count of them at its capture.
  let navigations = 0;
  const navigated = () => { navigations++; last = null; };
  self.navigation?.addEventListener?.("navigate", (event) => { if (event.destination?.url !== location.href) navigated(); });
  self.addEventListener("popstate", navigated);
  self.addEventListener("hashchange", navigated);
  const fieldRules = (list) => list.map((el) => ({ maxLength: el.maxLength, minLength: el.minLength, pattern: el.getAttribute("pattern") || "" }));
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
    // Use Strong Password is offered only where a password of the app surely fits.
    const fresh = passwords.filter((el) => !tokens(el).includes("current-password"));
    const offer = isSignup && passwordRule(fieldRules(fresh)).ok;
    targets.set(token, { at: Date.now(), href: location.href, nav: navigations, scope, field, username, shown, current,
      passwords, all, signatures: all.map(signature), action: form ? form.action : null, signup: isSignup });
    return { ok: true, token, username: username ? username.value : shown ? shown.value.trim() : "", hasPassword: Boolean(current && current.value),
      passwordFields: passwords.length, newPasswordFields: passwords.filter((el) => !tokens(el).includes("current-password")).length,
      signup: offer, source, focusAt };
  }
  // The rule for a new password in the new-password fields of a captured form.
  function newPassword(token) {
    const t = valid(token);
    if (!t) return { ok: false, reason: "target" };
    const fields = t.passwords.filter((el) => !tokens(el).includes("current-password"));
    if (!fields.length) return { ok: false, reason: "no_fields" };
    return passwordRule(fieldRules(fields));
  }
  function valid(token) {
    const t = targets.get(token);
    if (!t || Date.now() - t.at > TTL || location.href !== t.href || t.nav !== navigations || !t.field.isConnected) return null;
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

  // mode "new" fills each new-password field (a password and its confirmation); so does
  // a saved login on a sign-up form. With bindAccount, the page must still show the
  // account that the owner approved (the editable or the read-only username): else
  // nothing is filled. `fields` counts the password fields meant, `passwords` those filled.
  function fill(token, origin, username, password, mode, bindAccount = false) {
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
    const fresh = t.passwords.filter((el) => !tokens(el).includes("current-password"));
    const passwords = mode === "new" || (t.signup && fresh.length) ? fresh : [t.current].filter(Boolean);
    const result = { ok: false, reason: "no_fields", username: false, password: false, passwords: 0, fields: passwords.length };
    if (mode === "new" && !passwords.length) return result;
    if (bindAccount) {
      const shown = t.username ? t.username.value : t.shown?.isConnected && shownUser(t.shown) ? t.shown.value : "";
      if (!username || shown.trim().toLowerCase() !== String(username).trim().toLowerCase()) return { ...result, reason: "account_changed" };
    }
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
  // Typed password values, for the save offer. A value that Apassy itself filled in this
  // document never counts as typed, also after an edit that comes back to it.
  function typedTracker({ now = () => Date.now(), schedule = setTimeout, cancel = clearTimeout } = {}) {
    const records = new Map();
    const made = new Map();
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
      has(field) {
        const r = records.get(field);
        return Boolean(r && r.until > now() && r.value === field.value && ![...made.values()].includes(field.value));
      },
      filled(field) {
        clear(field);
        if (field.type !== "password" || !field.value) return;
        if (made.size >= 32) made.delete(made.keys().next().value);
        made.set(field, field.value);
      },
      clear,
      clearAll() { for (const field of records.keys()) clear(field); },
      forget() { made.clear(); },
    });
  }
  self.apassyLoginTarget = Object.freeze({ capture, read, fill, eligible, active, submission, submissionAllowed, group, placement, typedTracker,
    signup, passwordRule, newPassword });
})();
