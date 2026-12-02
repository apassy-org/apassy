// Isolated-world metadata chooser. A trusted choice is the only fill trigger.
// The UI is an autofill-style menu of rows under the field (no header, no footer); the
// Apassy mark lives only in the field. Esc, a click outside or leaving the field closes it.
(() => {
  self.apassyLoginSuggestionsEnabled = true;
  if (self.apassyLoginSuggestions) {
    self.apassyResumeLoginSuggestions?.();
    return;
  }
  if (!self.apassyLoginTarget) return;
  self.apassyLoginSuggestions = true;
  let host,
    root,
    launcher,
    launcherButton,
    focused,
    target,
    generation = 0,
    busy = false,
    suppressFocus = false,
    inputTimer,
    dim = false;
  const api = self.apassyLoginTarget;
  const site = () => location.hostname || new URL(document.baseURI).hostname;
  // What the menu says. Rows only: each action is a row; a state is a short title with
  // at most a two- or three-word secondary line.
  const TEXT = Object.freeze({
    strong: "Use Strong Password",
    noAccount: "Enter an email first",
    other: "Other Accounts…",
    open: "Open Apassy",
    waiting: "Confirm in Apassy…",
    nothingYet: "Nothing filled yet",
    remote: "Asks each time: this browser allows remote control",
    saved: "Saved in Apassy",
    filled: "Filled",
    notSaved: "Not saved",
    notFilled: "Not filled",
    notConfirmed: "Not confirmed",
    tryAgain: "Try Again",
    partial: "Confirmation not filled",
    fillAgain: "Fill Again",
    noLogins: "No logins for this site",
    locked: "Apassy is locked",
    notRunning: "Apassy is not running",
    noVault: "No vault open",
    notConnected: "Apassy is not connected",
    noAnswer: "Apassy did not answer",
    formOrigin: "Form sends login elsewhere",
    frame: "Sign-in is in a frame",
    ownTab: "Open it in its own tab",
  });
  // A two- or three-word reason for an action that saved or filled nothing.
  const REASONS = Object.freeze({
    cancelled: "Declined in Apassy",
    refused: "Refused in Apassy",
    owner_check_failed: "Check failed",
    exists: "Already in Apassy",
    busy: "Apassy is busy",
    page_changed: "Page changed",
    target: "Page changed",
    no_fields: "No password field",
    no_username: "Enter an email first",
    no_rule: "Field rules unsupported",
    account_changed: "Account changed",
    rules_changed: "Field rules changed",
    fill_failed: "Page did not keep it",
    timeout: "Check Apassy",
    host_failed: "Check Apassy",
  });
  const SEP = Object.freeze({ sep: true });
  const RECOVERY = ["vault_locked", "not_running", "none_open"];
  // Apassy itself cannot help: a short title and one way out.
  function problem(code) {
    const title = { vault_locked: TEXT.locked, not_running: TEXT.notRunning, none_open: TEXT.noVault,
      host_missing: TEXT.notConnected }[code] || TEXT.noAnswer;
    const recovery = RECOVERY.includes(code);
    return { state: recovery ? "recovery" : "failure", rows: [{ icon: "bang", tone: "err", title }, SEP,
      recovery ? { icon: "open", tone: "accent", title: TEXT.open, action: "show", act: true, sel: true }
        : { icon: "redo", tone: "accent", title: TEXT.tryAgain, action: "retry", act: true, sel: true }] };
  }
  // The menu for an answer to "login_suggestions". A detected sign-up leads with a new
  // password; a sign-in lists the saved accounts, the first one ready for Enter; with
  // nothing saved there is no menu at all, only the dimmed mark in the field.
  function view(signup, reply, { accounts = false, account = "", page = "" } = {}) {
    if (!reply?.ok) return problem(reply?.code);
    const logins = Array.isArray(reply.logins) ? reply.logins : [];
    const other = { icon: "people", title: TEXT.other, action: "accounts", quiet: true };
    if (signup && !accounts) {
      return { state: "signup", rows: [{ icon: "key", tone: "accent", title: TEXT.strong,
        sub: account ? `Saves ${account}` : TEXT.noAccount, action: account ? "strong" : null, sel: Boolean(account) }, SEP, other] };
    }
    if (logins.length) {
      return { state: "list", rows: [...logins.map((login, i) => ({ icon: "avatar", title: login.username || login.title || "Login",
        sub: page, action: "fill", login, sel: i === 0 })), SEP,
        accounts ? { icon: "open", title: TEXT.open, action: "show", quiet: true } : other] };
    }
    if (accounts) {
      return { state: "none", rows: [{ icon: "people", title: TEXT.noLogins }, SEP,
        { icon: "open", tone: "accent", title: TEXT.open, action: "show", act: true, sel: true }] };
    }
    if (reply.emptyReason === "username") return { state: "filtered", rows: [{ ...other, sel: true }] };
    return { state: "empty", rows: [] };
  }
  // While the owner check is open in Apassy. `note`: the worker's note when the app asks
  // each time (a browser with remote control); it replaces "Nothing filled yet".
  function waiting(note = "") {
    return { state: "waiting", rows: [{ icon: "spin", title: TEXT.waiting, sub: note || TEXT.nothingYet,
      wrap: Boolean(note), action: "show" }] };
  }
  // The menu after Use Strong Password ("create") or a fill. A login that is saved but
  // not (fully) filled can be filled again from Apassy.
  function outcome(kind, reply, item = reply?.item) {
    if (reply?.ok) return { state: "success", rows: [{ icon: "check", tone: "ok", title: kind === "create" ? TEXT.saved : TEXT.filled }] };
    const code = reply?.code;
    const saved = Number.isInteger(reply?.item);
    if (!saved && [...RECOVERY, "host_missing"].includes(code)) return problem(code);
    const again = { icon: "redo", tone: "accent", title: TEXT.fillAgain, action: "fillAgain", act: true, sel: true, item };
    if (code === "partial") return { state: "partial", rows: [{ icon: "bang", tone: "warn", title: TEXT.partial, sub: TEXT.saved }, SEP, again] };
    if (code === "rules_changed") {
      return { state: "partial", rows: [{ icon: "bang", tone: "warn", title: TEXT.notFilled, sub: REASONS.rules_changed }, SEP, again] };
    }
    if (["timeout", "host_failed"].includes(code)) {
      return { state: "failure", rows: [{ icon: "bang", tone: "err", title: TEXT.notConfirmed, sub: REASONS.timeout }, SEP,
        { icon: "open", tone: "accent", title: TEXT.open, action: "show", act: true, sel: true }] };
    }
    const other = { icon: "people", tone: "accent", title: TEXT.other, action: "accounts", act: true, sel: true };
    const retry = { icon: "redo", tone: "accent", title: TEXT.tryAgain, action: "retry", act: true, sel: true };
    const action = ["exists", "account_changed"].includes(code) ? other : saved && Number.isInteger(item) ? again : retry;
    return { state: "failure", rows: [{ icon: "bang", tone: "err", title: kind === "fill" || saved ? TEXT.notFilled : TEXT.notSaved,
      sub: REASONS[code] || REASONS.host_failed }, SEP, action] };
  }
  // Inline actions (Fill, Use Strong Password) carry the owner's trusted gesture, which
  // lets Apassy reuse a recent owner check, only for a mouse press: a trusted primary
  // pointerdown on a row at least STEADY ms after the menu became visible, unoccluded
  // (IntersectionObserver v2) and still in the top layer, then a click on the same row
  // near the same point within PRESS_LIMIT ms, with no change of visibility or position
  // between them, landing on the menu. A key press (Enter, Space) never reuses an
  // approval. Otherwise the action still runs, and Apassy asks the owner again.
  const STEADY = 500, NEAR = 8, PRESS_LIMIT = 2000;
  let watcher = null,
    seenAt = null,
    movedAt = 0,
    placed = "",
    press = null;
  function gestureConfirmed({ now, seenAt, movedAt, open, pageVisible, styleVisible, keyboard, press, click, hit }) {
    if (keyboard || !press || !click || seenAt === null) return false;
    if (press.seenAt !== seenAt || press.movedAt !== movedAt) return false;
    if (press.at - Math.max(seenAt, movedAt) < STEADY || now - press.at > PRESS_LIMIT) return false;
    if (press.target !== click.target || Math.hypot(press.x - click.x, press.y - click.y) > NEAR) return false;
    return Boolean(open && pageVisible && styleVisible && hit);
  }
  self.apassyLoginPanelView = Object.freeze({ view, waiting, outcome, problem, TEXT, REASONS, gestureConfirmed, STEADY, NEAR, PRESS_LIMIT });
  function seen(entries) {
    for (const entry of entries) {
      if (entry.isVisible && entry.intersectionRatio === 1) seenAt ??= performance.now();
      else seenAt = null;
    }
  }
  // The guard watches the menu as a whole: its visibility, and the presses on its rows.
  function watch(menu) {
    watcher?.disconnect();
    watcher = null;
    seenAt = null;
    movedAt = performance.now();
    placed = "";
    press = null;
    try {
      watcher = new IntersectionObserver(seen, { trackVisibility: true, delay: 100, threshold: [1] });
      watcher.observe(menu);
    } catch (_) {
      watcher = null; // Not measurable: every action asks the owner again.
    }
    menu.addEventListener("pointerdown", (event) => {
      if (watcher) seen(watcher.takeRecords());
      const target = event.composedPath().find((n) => n?.tagName === "BUTTON");
      press = event.isTrusted && event.button === 0 && target
        ? { at: performance.now(), x: event.clientX, y: event.clientY, target, seenAt, movedAt } : null;
    }, true);
  }
  function confirmed(event) {
    const menu = root?.querySelector(".menu");
    const pressed = press;
    press = null;
    if (!menu || !watcher || !event?.isTrusted) return false;
    seen(watcher.takeRecords());
    const keyboard = !(typeof MouseEvent === "function" && event instanceof MouseEvent && event.detail > 0);
    return gestureConfirmed({
      now: performance.now(),
      seenAt,
      movedAt,
      open: host.matches(":popover-open"),
      pageVisible: document.visibilityState === "visible",
      styleVisible: menu.checkVisibility({ opacityProperty: true, checkOpacity: true, visibilityProperty: true, checkVisibilityCSS: true }),
      keyboard,
      press: pressed,
      click: keyboard ? null : { target: event.currentTarget, x: event.clientX, y: event.clientY },
      hit: !keyboard && document.elementFromPoint(event.clientX, event.clientY) === host,
    });
  }
  const send = (message) =>
    chrome.runtime
      .sendMessage(message)
      .catch(() => ({
        ok: false,
        code: "host_failed",
        message: "Apassy did not answer. Try again from the toolbar.",
      }));
  const node = (tag, text, cls) => {
    const el = document.createElement(tag);
    if (text) el.textContent = text;
    if (cls) el.className = cls;
    return el;
  };
  function close() {
    clearTimeout(inputTimer);
    watcher?.disconnect();
    watcher = null;
    generation++;
    host?.remove();
    host = root = null;
  }
  function dismiss() {
    close();
    suppressFocus = true;
    focused?.focus();
    queueMicrotask(() => {
      suppressFocus = false;
    });
  }
  // The save banner (login-save.js) closes this menu and keeps it closed while it is
  // up: one in-page Apassy surface at a time, so neither covers the other.
  const saveBannerUp = () => self.apassySaveBannerUp?.() === true;
  self.apassyHideLoginSuggestions = () => {
    close();
    launcher?.remove();
    launcher = launcherButton = null;
  };
  self.apassyStopLoginSuggestions = () => {
    self.apassyLoginSuggestionsEnabled = false;
    close();
    launcher?.remove();
    launcher = launcherButton = null;
  };
  chrome.runtime.onMessage.addListener((message, sender) => {
    if (message?.type === "login_features_stop" && sender.id === chrome.runtime.id && !sender.tab) self.apassyStopLoginSuggestions();
  });
  // The page cannot style the menu: the host resets every property with !important (in a
  // shadow tree, important rules beat the page's important rules), the tokens live on the
  // menu itself, and its text and every row set their own font, size, colour and opacity.
  // Tokens (light / dark): surface, label, secondary, accent, hover, separator, ok, error,
  // warning. On a highlighted row the secondary and accent texts take a stronger tone, so
  // they keep 4.5:1 on the hover fill.
  const css = `:host{all:initial!important;position:fixed!important;z-index:2147483647!important;display:block!important;inset:auto!important;margin:0!important;padding:0!important;border:0!important;overflow:visible!important;color-scheme:light dark!important;font:13px/1.3 -apple-system,BlinkMacSystemFont,system-ui,sans-serif!important;color:light-dark(#1d1d1f,#f5f5f7)!important}:host([hidden]){display:none!important}*{box-sizing:border-box}.menu,.launcher{--surface:light-dark(#ffffff,#2b2b2e);--label:light-dark(#1d1d1f,#f5f5f7);--secondary:light-dark(#6e6e73,#a1a1a6);--secondary-sel:light-dark(#5c5c61,#c2c2c7);--accent:light-dark(#0066d6,#4f9dff);--accent-sel:light-dark(#0066d6,#8cc0ff);--hover:light-dark(#eaf2fd,#33425c);--sep:light-dark(rgba(0,0,0,.09),rgba(255,255,255,.1));--ok:light-dark(#1e7f38,#4cd471);--err:light-dark(#c0261c,#ff7066);--warn:light-dark(#9a5b00,#ffb340)}.menu,.menu *,.launcher{opacity:1!important;filter:none!important;letter-spacing:normal!important;word-spacing:normal!important;text-indent:0!important;text-transform:none!important;text-shadow:none!important;-webkit-text-fill-color:currentcolor!important;visibility:inherit!important}.menu{font:13px/1.3 -apple-system,BlinkMacSystemFont,system-ui,sans-serif!important;color:var(--label)!important;background:var(--surface)!important;display:flex;flex-direction:column;margin:0;padding:4px!important;width:248px;max-height:min(440px,70vh);overflow:auto;border-radius:10px;box-shadow:0 10px 28px light-dark(rgba(0,0,0,.16),rgba(0,0,0,.5)),0 0 0 .5px light-dark(rgba(0,0,0,.14),rgba(255,255,255,.14))}.row{display:flex;align-items:center;gap:9px;width:100%;min-height:32px;margin:0;padding:5px 8px;border:0;border-radius:6px;background:transparent;text-align:left;font-family:-apple-system,BlinkMacSystemFont,system-ui,sans-serif!important;font-size:13px!important;line-height:1.3!important;font-weight:400!important;color:var(--label)!important;cursor:default;flex-shrink:0}button.row{cursor:pointer}.row.two{min-height:42px}.row.sel,button.row:hover{background:var(--hover)!important}button.row:focus-visible{outline:2px solid var(--accent)!important;outline-offset:-2px!important}.ic{width:20px;height:20px;flex:0 0 20px;display:grid;place-items:center;color:var(--secondary)}.ic svg{width:18px;height:18px}.ic.accent{color:var(--accent)}.ic.ok{color:var(--ok)}.ic.err{color:var(--err)}.ic.warn{color:var(--warn)}.tx{min-width:0;flex:1;display:block}.t,.s{display:block;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.s{font-size:12px!important;color:var(--secondary)!important}.s.wrap{white-space:normal}.k{font-size:11px!important;line-height:16px!important;color:var(--secondary)!important;border:1px solid var(--sep);border-radius:4px;padding:0 4px}.row:not(.sel) .k{display:none}.row.act .t{color:var(--accent)!important}.row.quiet .t{color:var(--secondary)!important}.row.sel .s,.row.sel .k,.row.sel.quiet .t,button.row:hover .s,button.row.quiet:hover .t{color:var(--secondary-sel)!important}.row.sel.act .t,button.row.act:hover .t{color:var(--accent-sel)!important}.sep{height:1px;margin:4px 6px;background:var(--sep);flex-shrink:0}.av{width:20px;height:20px;border-radius:50%;display:grid;place-items:center;font:600 11px/1 -apple-system,BlinkMacSystemFont,system-ui,sans-serif!important;color:#fff!important}.spin{width:14px;height:14px;border-radius:50%;border:2px solid color-mix(in srgb,var(--label) 18%,transparent);border-top-color:var(--label);animation:spin .8s linear infinite}@keyframes spin{to{transform:rotate(360deg)}}@media(prefers-reduced-motion:reduce){.spin{animation:none}}.launcher{width:18px;height:18px;padding:0;border:0;border-radius:5px;background:transparent;display:grid;place-items:center;cursor:pointer}.launcher img{width:18px;height:18px;border-radius:5px}.launcher:focus-visible{outline:2px solid var(--accent)!important;outline-offset:2px!important}.launcher.dim{opacity:.55!important}@media(forced-colors:active){.menu,.launcher{border:1px solid CanvasText}button.row:focus-visible{outline:2px solid Highlight!important}}`;
  // A host's position lives in its own shadow root as important :host rules, which the
  // page cannot override (its inline or important styles lose to them).
  const places = new WeakMap();
  function shadowHost(attribute) {
    const el = node("div");
    el.setAttribute(attribute, "");
    const shadow = el.attachShadow({ mode: "closed" });
    const place = node("style");
    shadow.append(node("style", css), place);
    places.set(el, place);
    document.documentElement.append(el);
    return [el, shadow];
  }
  function place(el, values) {
    const style = places.get(el);
    if (style) style.textContent = `:host{${Object.entries(values).map(([key, value]) => `${key}:${value}!important`).join(";")}}`;
  }
  function brand() {
    const img = node("img");
    img.src = chrome.runtime.getURL("icons/32.png");
    img.alt = "";
    return img;
  }
  // The row icons, as SVG built here (never markup from the page).
  const SVG = "http://www.w3.org/2000/svg";
  const STROKE = { fill: "none", stroke: "currentColor", "stroke-width": "1.8", "stroke-linecap": "round", "stroke-linejoin": "round" };
  const ICONS = {
    key: [["circle", { cx: "7", cy: "10", r: "3.6", ...STROKE }], ["path", { d: "M10.6 10H17M14.5 10v2.6M16.6 10v1.8", ...STROKE }]],
    people: [["circle", { cx: "10", cy: "7", r: "3", ...STROKE, "stroke-width": "1.6" }],
      ["path", { d: "M4.5 16c.8-2.9 3-4.3 5.5-4.3s4.7 1.4 5.5 4.3", ...STROKE, "stroke-width": "1.6" }]],
    check: [["circle", { cx: "10", cy: "10", r: "8", fill: "currentColor" }],
      ["path", { d: "M6.4 10.2l2.4 2.4 4.8-5", ...STROKE, stroke: "#fff", "stroke-width": "1.9" }]],
    bang: [["circle", { cx: "10", cy: "10", r: "8", fill: "currentColor" }],
      ["path", { d: "M10 5.8v5.2", ...STROKE, stroke: "#fff", "stroke-width": "2" }], ["circle", { cx: "10", cy: "14", r: "1.2", fill: "#fff" }]],
    redo: [["path", { d: "M15 6.5A6 6 0 1 0 16 11", ...STROKE }], ["path", { d: "M15.6 3.5v3.6H12", ...STROKE }]],
    open: [["path", { d: "M8 5h7v7M15 5l-9 9", ...STROKE }]],
  };
  // Letter avatars: white on each of these keeps 4.5:1.
  const AVATARS = ["#5856d6", "#0066d6", "#1e7f38", "#b4235a", "#8e4ec6", "#9a5b00"];
  function icon(spec) {
    if (spec.icon === "spin") return node("span", "", "spin");
    if (spec.icon === "avatar") {
      const letter = (spec.title || "?").trim().slice(0, 1).toUpperCase() || "?";
      const avatar = node("span", letter, "av");
      avatar.style.background = AVATARS[[...(spec.title || "")].reduce((sum, c) => sum + c.charCodeAt(0), 0) % AVATARS.length];
      return avatar;
    }
    const svg = document.createElementNS(SVG, "svg");
    svg.setAttribute("viewBox", "0 0 20 20");
    for (const [tag, attrs] of ICONS[spec.icon] || []) {
      const shape = document.createElementNS(SVG, tag);
      for (const [key, value] of Object.entries(attrs)) shape.setAttribute(key, value);
      svg.append(shape);
    }
    return svg;
  }
  function highlight(row) {
    root?.querySelectorAll(".row.sel").forEach((other) => other.classList.remove("sel"));
    row.classList.add("sel");
  }
  // A row: a button for an action (a menu item with an accessible name), or a status line.
  function rowNode(spec) {
    const cls = ["row", spec.sub ? "two" : "", spec.act ? "act" : "", spec.quiet ? "quiet" : "", spec.sel ? "sel" : ""];
    const el = node(spec.action ? "button" : "div", "", cls.filter(Boolean).join(" "));
    el.setAttribute("role", "menuitem");
    el.setAttribute("aria-label", [spec.title, spec.sub].filter(Boolean).join(", "));
    if (spec.action) {
      el.type = "button";
      el.addEventListener("click", (event) => act(spec, event));
      el.addEventListener("focus", () => highlight(el));
      el.addEventListener("pointerenter", () => highlight(el));
    } else el.setAttribute("aria-disabled", "true");
    const ic = node("span", "", `ic${spec.tone ? ` ${spec.tone}` : ""}`);
    ic.setAttribute("aria-hidden", "true");
    ic.append(icon(spec));
    const tx = node("span", "", "tx");
    tx.append(node("span", spec.title, "t"));
    if (spec.sub) tx.append(node("span", spec.sub, spec.wrap ? "s wrap" : "s"));
    el.append(ic, tx);
    if (spec.action) {
      const key = node("span", "↵", "k");
      key.setAttribute("aria-hidden", "true");
      el.append(key);
    }
    return el;
  }
  function act(spec, event) {
    if (!event.isTrusted || busy) return;
    if (spec.action === "strong") createLogin(event);
    else if (spec.action === "fill") choose(event, spec.login);
    else if (spec.action === "fillAgain") fillAgain(event, spec.item);
    else if (spec.action === "accounts") load(true, true);
    else if (spec.action === "retry") load(true);
    else if (spec.action === "show") show();
  }
  async function show() {
    if (!target) return;
    const reply = await send({ type: "login_show", token: target.token });
    if (!reply.ok && !busy) draw(problem(reply.code));
  }
  // The mark in the field: 18 px at its right edge. With nothing saved for the site it is
  // dimmed and opens Apassy; otherwise it opens the menu with every account.
  function fieldButton() {
    if (saveBannerUp()) {
      launcher?.remove();
      launcher = launcherButton = null;
      return;
    }
    if (!launcher) {
      let shadow;
      [launcher, shadow] = shadowHost("data-apassy-login-button");
      launcherButton = node("button", "", "launcher");
      launcherButton.type = "button";
      launcherButton.addEventListener("click", (e) => {
        if (!e.isTrusted || busy) return;
        if (dim) show();
        else load(true);
      });
      launcherButton.append(brand());
      shadow.append(launcherButton);
    }
    launcherButton.classList.toggle("dim", dim);
    launcherButton.setAttribute("aria-label", dim ? TEXT.open : "Show Apassy accounts (Alt+Down)");
    const r = focused.getBoundingClientRect();
    const x = r.right - 24,
      y = r.top + (r.height - 18) / 2;
    const rect = { left: x, right: x + 18, top: y, bottom: y + 18 };
    place(launcher, { left: `${x}px`, top: `${y}px` });
    const style = getComputedStyle(focused);
    const measure = document.createElement("canvas").getContext("2d");
    if (measure) measure.font = style.font;
    // Do not cover typed text, placeholders, or a site's reveal/clear controls.
    // Password values never need measuring; hide the affordance once populated.
    const text = focused.type === "password" ? "" : focused.value || focused.placeholder;
    const textRight = r.left + (parseFloat(style.paddingLeft) || 0) +
      (measure ? measure.measureText(text).width : text.length * 12);
    const scope = focused.getRootNode();
    const hit = scope.elementsFromPoint(x + 9, y + 9)
      .find((el) => el !== launcher && el !== host);
    launcher.hidden =
      r.width < 96 || r.height < 22 || rect.left < 0 || rect.right > innerWidth ||
      rect.top < 0 || rect.bottom > innerHeight || hit !== focused ||
      textRight + 8 > x || focused.scrollLeft > 0 ||
      (focused.type === "password" && Boolean(focused.value)) ||
      obstacles().some((b) => overlaps(rect, b));
  }
  function panel() {
    if (host) return;
    [host, root] = shadowHost("data-apassy-login-suggestions");
    // The top layer: above the page's own stacking, clipping and transforms.
    host.setAttribute("popover", "manual");
    try {
      host.showPopover();
    } catch (_) {
      /* Not in the top layer: the actions ask the owner again. */
    }
  }
  const overlaps = (a, b) =>
    a.left < b.right + 4 &&
    a.right > b.left - 4 &&
    a.top < b.bottom + 4 &&
    a.bottom > b.top - 4;
  function obstacles() {
    const actions = [];
    function walk(scope) {
      actions.push(
        ...scope.querySelectorAll(
          "button, a[href], [role=button], input[type=submit], input[type=button]",
        ),
      );
      for (const el of scope.querySelectorAll("*"))
        if (el.shadowRoot) walk(el.shadowRoot);
    }
    walk(document);
    return actions
      .map((el) => el.getBoundingClientRect())
      .filter(
        (r) => r.width && r.height && r.bottom > 0 && r.top < innerHeight,
      );
  }
  // Under the field, as wide as the field up to 248 px (and the viewport less its margins).
  function position() {
    if (!focused?.isConnected) {
      close();
      launcher?.remove();
      launcher = launcherButton = null;
      return;
    }
    if (launcher) fieldButton();
    const menu = root?.querySelector(".menu");
    if (!menu) return;
    const box = focused.getBoundingClientRect();
    const width = Math.max(160, Math.min(248, box.width, innerWidth - 16));
    menu.style.width = `${width}px`;
    menu.style.maxHeight = `${Math.min(440, innerHeight - 16)}px`;
    const submits = [...(focused.form || focused.getRootNode()).querySelectorAll(
      'button:not([type="reset"]), input[type="submit"], input[type="button"], [role="button"]',
    )].map((el) => el.getBoundingClientRect()).filter((r) => r.width && r.height);
    const placement = api.placement(box, { width, height: menu.getBoundingClientRect().height },
      { width: innerWidth, height: innerHeight }, submits);
    if (!placement) {
      place(host, { visibility: "hidden" });
      placed = "";
      return;
    }
    menu.style.maxHeight = `${placement.height}px`;
    place(host, { left: `${placement.left}px`, top: `${placement.top}px`, visibility: "visible" });
    // A menu that moved is not steady: its rows wait STEADY ms again.
    const spot = `${placement.left},${placement.top},${width},${placement.height}`;
    if (spot !== placed) {
      placed = spot;
      movedAt = performance.now();
    }
  }
  function keys(e) {
    if (!e.isTrusted) return;
    if (e.key === "Escape") {
      e.preventDefault();
      dismiss();
      return;
    }
    if (!["ArrowDown", "ArrowUp", "Home", "End"].includes(e.key)) return;
    const rows = [...root.querySelectorAll("button.row:not(:disabled)")],
      at = rows.indexOf(root.activeElement);
    const next =
      e.key === "Home"
        ? 0
        : e.key === "End"
          ? rows.length - 1
          : (at + (e.key === "ArrowUp" ? -1 : 1) + rows.length) % rows.length;
    rows[next]?.focus();
    e.preventDefault();
  }
  // Draws a menu model ({ state, rows }); no rows: no menu.
  function draw(model) {
    dim = model.state === "empty";
    if (!model.rows.length) {
      close();
      if (focused?.isConnected) fieldButton();
      return;
    }
    panel();
    host.dataset.state = model.state;
    root.querySelector(".menu")?.remove();
    const menu = node("div", "", "menu");
    menu.setAttribute("role", "menu");
    menu.setAttribute("aria-label", "Apassy");
    for (const row of model.rows) {
      if (!row.sep) menu.append(rowNode(row));
      else {
        const sep = node("div", "", "sep");
        sep.setAttribute("role", "separator");
        menu.append(sep);
      }
    }
    menu.addEventListener("keydown", keys);
    root.append(menu);
    watch(menu);
    position();
    if (focused?.isConnected) fieldButton();
  }
  async function load(all = false, accounts = false) {
    if (!self.apassyLoginSuggestionsEnabled || busy || !focused?.isConnected || saveBannerUp())
      return;
    const capture = api.capture(focused);
    if (!capture.ok) {
      draw({ state: "refused", rows: [{ icon: "bang", tone: "err",
        title: capture.reason === "form_origin" ? TEXT.formOrigin : TEXT.frame, sub: TEXT.ownTab }] });
      return;
    }
    target = capture;
    const mine = ++generation;
    const reply = await send({
      type: "login_suggestions",
      token: target.token,
      username: all ? "" : capture.username,
    });
    if (mine !== generation || !focused?.isConnected) return;
    draw(view(capture.signup === true, reply, { accounts, account: capture.username || "", page: site() }));
  }
  // One action with the owner check in Apassy: the waiting row, then its outcome. A
  // success closes the menu by itself.
  async function run(kind, message, item) {
    busy = true;
    const mine = generation;
    draw(waiting());
    const pending = send(message);
    // A browser with remote control: the app asks each time (`asks_each_time` of its
    // bypass_status answer), and the waiting row's second line says so.
    send({ type: "login_wait_note" }).then((note) => {
      if (busy && mine === generation && root && typeof note?.note === "string" && note.note) draw(waiting(note.note));
    });
    const reply = await pending;
    busy = false;
    if (mine !== generation || !root) return;
    draw(outcome(kind, reply, item));
    if (reply.ok)
      setTimeout(() => {
        if (mine === generation) close();
      }, kind === "create" ? 2000 : 1400);
  }
  // "Use Strong Password": Apassy makes the password, saves the new login after the
  // owner check, and only then fills each new-password field (the existing "create"
  // of the popup's New password). Nothing is filled or kept when the owner declines.
  function createLogin(event) {
    if (!event.isTrusted || busy || !target) return;
    const gesture = confirmed(event);
    const page = api.read(target.token);
    const rule = api.newPassword(target.token);
    if (!page.ok || !rule.ok) {
      draw(outcome("create", { ok: false, code: page.ok && rule.reason !== "target" ? "no_rule" : "page_changed" }));
      return;
    }
    if (!String(page.username || "").trim()) {
      draw(outcome("create", { ok: false, code: "no_username" }));
      return;
    }
    // The worker reads the account and the password rule from the bound form again.
    run("create", { type: "login_create", trustedGesture: gesture, token: target.token });
  }
  // Keep all inline fill authority here for the owner-check-window branch.
  function choose(event, login) {
    if (!event.isTrusted || busy || !target) return;
    const gesture = confirmed(event);
    run("fill", { type: "login_fill", trustedGesture: gesture, token: target.token, item: login.item }, login.item);
  }
  // "Fill Again" after a partial fill: the saved login fills both new-password fields of
  // the form, bound anew (the page may have re-rendered it).
  async function fillAgain(event, item) {
    if (!event.isTrusted || busy || !focused?.isConnected || !Number.isInteger(item)) return;
    const gesture = confirmed(event);
    const capture = api.capture(focused);
    if (!capture.ok) {
      draw({ state: "refused", rows: [{ icon: "bang", tone: "err",
        title: capture.reason === "form_origin" ? TEXT.formOrigin : TEXT.frame, sub: TEXT.ownTab }] });
      return;
    }
    target = capture;
    // Metadata only: offers this form's saved logins again, so the fill can name one.
    await send({ type: "login_suggestions", token: target.token, username: "" });
    run("fill", { type: "login_fill", trustedGesture: gesture, token: target.token, item }, item);
  }
  function resume() {
    const field = api.active();
    if (
      !self.apassyLoginSuggestionsEnabled ||
      !api.eligible(field) ||
      busy ||
      suppressFocus
    )
      return;
    if (focused === field && root) return;
    focused = field;
    load();
  }
  self.apassyResumeLoginSuggestions = resume;
  document.addEventListener(
    "focusin",
    (e) => {
      const field = e.composedPath()[0];
      if (api.eligible(field)) resume();
      // Leaving the field for anything else (not the menu or the mark) closes the menu.
      else if (root && !busy && e.composedPath()[0] !== host && e.composedPath()[0] !== launcher) close();
    },
    true,
  );
  document.addEventListener(
    "input",
    (e) => {
      if (e.composedPath()[0] !== focused || busy) return;
      fieldButton();
      if (focused.type !== "password") {
        clearTimeout(inputTimer);
        inputTimer = setTimeout(() => load(), 120);
      }
    },
    true,
  );
  document.addEventListener(
    "keydown",
    (e) => {
      if (!e.isTrusted) return;
      if (e.key === "Escape" && root) {
        e.preventDefault();
        e.stopPropagation();
        dismiss();
        return;
      }
      if (
        e.key === "ArrowDown" &&
        (e.altKey || api.active() === focused) &&
        api.eligible(api.active())
      ) {
        e.preventDefault();
        if (root) (root.querySelector("button.row.sel") || root.querySelector("button.row"))?.focus();
        else {
          focused = api.active();
          load();
        }
      }
    },
    true,
  );
  document.addEventListener(
    "pointerdown",
    (e) => {
      if (!e.isTrusted) return;
      if (
        host &&
        !e.composedPath().includes(host) &&
        !e.composedPath().includes(launcher) &&
        e.composedPath()[0] !== focused
      )
        close();
    },
    true,
  );
  addEventListener("scroll", position, true);
  addEventListener("resize", position);
  addEventListener("pagehide", () => {
    close();
    launcher?.remove();
  });
  // Injection, re-enable and reload must query a field that already owns focus.
  resume();
})();
