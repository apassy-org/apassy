// Isolated-world metadata chooser. A trusted choice is the only fill trigger.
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
    focused,
    target,
    selected,
    generation = 0,
    busy = false,
    suppressFocus = false,
    inputTimer,
    account = "",
    lastLogins = [];
  const api = self.apassyLoginTarget;
  // What the panel says in each state. Few words: the buttons carry the actions.
  const TEXT = Object.freeze({
    finding: "Finding accounts…",
    list: "Choose an account, then approve in Apassy.",
    filtered: "No login matches this username. Show all accounts to choose another.",
    empty: "No logins for this site",
    emptyHint: "Saved already? Add this site in Apassy.",
    signup: "New account",
    strong: "Use Strong Password",
    noUsername: "Enter an email or username first.",
    noRule: "Apassy cannot make a password that this site takes.",
    saved: "Saved in Apassy",
    notSaved: "Not saved",
    partial: "Saved in Apassy. Confirmation not filled.",
    showSaved: "Show saved login",
  });
  // The state of the panel for an answer to "login_suggestions". A detected sign-up
  // leads with a new password, and keeps any saved logins of the site below it.
  function view(signup, reply) {
    if (!reply?.ok)
      return {
        state: "failure",
        message: reply?.code === "vault_locked" ? "Your vault is locked" : reply?.message || "Apassy did not answer. Try again from the toolbar.",
        logins: [],
        recovery: ["not_running", "none_open", "vault_locked"].includes(reply?.code),
      };
    const logins = Array.isArray(reply.logins) ? reply.logins : [];
    if (signup) return { state: "signup", message: TEXT.signup, logins };
    if (logins.length) return { state: "list", message: TEXT.list, logins };
    if (reply.emptyReason === "username") return { state: "filtered", message: TEXT.filtered, logins };
    return { state: "empty", message: TEXT.empty, logins };
  }
  // Inline actions (Fill, Use Strong Password) carry the owner's trusted gesture, which
  // lets Apassy reuse a recent owner check, only for a mouse press: a trusted primary
  // pointerdown on the button at least STEADY ms after the panel became visible,
  // unoccluded (IntersectionObserver v2) and still in the top layer, then a click on the
  // same button near the same point within PRESS_LIMIT ms, with no change of visibility
  // or position between them, landing on the panel. A key press (Enter, Space) never
  // reuses an approval. Otherwise the action still runs, and Apassy asks the owner again.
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
  self.apassyLoginPanelView = Object.freeze({ view, TEXT, gestureConfirmed, STEADY, NEAR, PRESS_LIMIT });
  function seen(entries) {
    for (const entry of entries) {
      if (entry.isVisible && entry.intersectionRatio === 1) seenAt ??= performance.now();
      else seenAt = null;
    }
  }
  function watch(section) {
    watcher?.disconnect();
    watcher = null;
    seenAt = null;
    movedAt = performance.now();
    placed = "";
    press = null;
    try {
      watcher = new IntersectionObserver(seen, { trackVisibility: true, delay: 100, threshold: [1] });
      watcher.observe(section);
    } catch (_) {
      watcher = null; // Not measurable: every action asks the owner again.
    }
    section.addEventListener("pointerdown", (event) => {
      if (watcher) seen(watcher.takeRecords());
      const target = event.composedPath().find((n) => n?.tagName === "BUTTON");
      press = event.isTrusted && event.button === 0 && target
        ? { at: performance.now(), x: event.clientX, y: event.clientY, target, seenAt, movedAt } : null;
    }, true);
  }
  function confirmed(event) {
    const section = root?.querySelector("section");
    const pressed = press;
    press = null;
    if (!section || !watcher || !event?.isTrusted) return false;
    seen(watcher.takeRecords());
    const keyboard = !(typeof MouseEvent === "function" && event instanceof MouseEvent && event.detail > 0);
    return gestureConfirmed({
      now: performance.now(),
      seenAt,
      movedAt,
      open: host.matches(":popover-open"),
      pageVisible: document.visibilityState === "visible",
      styleVisible: section.checkVisibility({ opacityProperty: true, checkOpacity: true, visibilityProperty: true, checkVisibilityCSS: true }),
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
  const button = (text, fn, cls) => {
    const el = node("button", text, cls);
    el.type = "button";
    el.addEventListener("click", fn);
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
  // The save banner (login-save.js) closes this panel and keeps it closed while it is
  // up: one in-page Apassy panel at a time, so neither covers the other.
  const saveBannerUp = () => self.apassySaveBannerUp?.() === true;
  self.apassyHideLoginSuggestions = () => {
    close();
    launcher?.remove();
    launcher = null;
  };
  self.apassyStopLoginSuggestions = () => {
    self.apassyLoginSuggestionsEnabled = false;
    close();
    launcher?.remove();
    launcher = null;
  };
  chrome.runtime.onMessage.addListener((message, sender) => {
    if (message?.type === "login_features_stop" && sender.id === chrome.runtime.id && !sender.tab) self.apassyStopLoginSuggestions();
  });
  // The page cannot style the panel: the host resets every property with !important
  // (in a shadow tree, important rules beat the page's important rules), and the text
  // of the section and of every button sets its own font, size, colour and opacity.
  const css = `:host{all:initial!important;position:fixed!important;z-index:2147483647!important;display:block!important;inset:auto!important;margin:0!important;padding:0!important;border:0!important;overflow:visible!important;color-scheme:light dark!important;font:13px/1.45 -apple-system,BlinkMacSystemFont,system-ui,sans-serif!important;color:light-dark(#1d1d1f,#f5f5f7)!important}:host([hidden]){display:none!important}*{box-sizing:border-box}section,section *,.launcher{opacity:1!important;filter:none!important;letter-spacing:normal!important;word-spacing:normal!important;text-indent:0!important;text-transform:none!important;text-shadow:none!important;-webkit-text-fill-color:currentcolor!important;visibility:inherit!important}section{font:13px/1.45 -apple-system,BlinkMacSystemFont,system-ui,sans-serif!important;color:light-dark(#1d1d1f,#f5f5f7)!important;margin:0;padding:0;width:min(328px,calc(100vw - 16px));max-height:min(440px,70vh);display:flex;flex-direction:column;border:1px solid #85858e;border-radius:12px;background:light-dark(#fff,#242426);box-shadow:0 4px 20px #0003;overflow:hidden}header,footer{display:flex;align-items:center;gap:8px;padding:10px 12px;flex-shrink:0}header{border-bottom:1px solid light-dark(#e1e1e5,#424246);font-weight:600}header small{margin-left:auto;max-width:190px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}img{width:20px;height:20px}small,.hint,footer{color:light-dark(#63636b,#b5b5bd)!important;font-size:12px!important}.body{padding:8px 12px;overflow:auto;min-height:0}.compact .body{display:none}.accounts{overflow:auto;min-height:0;padding:4px 8px}.account{display:flex;align-items:center;gap:10px;width:100%;min-height:58px;text-align:left}.mark{width:30px;height:30px;border-radius:8px;background:light-dark(#f0f0f2,#363639);display:grid;place-items:center;flex-shrink:0}.identity{flex:1;min-width:0}.identity strong,.identity small{display:block;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.fill{color:light-dark(#0066d6,#80b8ff)!important}button{font-family:-apple-system,BlinkMacSystemFont,system-ui,sans-serif!important;font-size:13px!important;line-height:1.45!important;font-weight:400!important;color:light-dark(#1d1d1f,#f5f5f7)!important;border:0;border-radius:7px;background:transparent;cursor:pointer;padding:7px 8px}button:hover:not(:disabled){background:light-dark(#edf3ff,#303c50)}button:focus-visible{outline:2px solid light-dark(#0066d6,#80b8ff);outline-offset:-2px}button:disabled{opacity:.6!important;cursor:default}footer{border-top:1px solid light-dark(#e1e1e5,#424246);justify-content:space-between;background:light-dark(#f6f6f7,#19191b)}footer button{font-size:12px!important;color:light-dark(#63636b,#b5b5bd)!important;padding:3px}.primary{background:#0066d6!important;color:#fff!important;font-weight:500!important;padding:7px 12px}.primary:hover:not(:disabled){background:#0052ad!important}.primary:focus-visible{outline:2px solid light-dark(#1d1d1f,#f5f5f7)!important;outline-offset:2px!important}h3{font-size:17px!important;line-height:1.25!important;margin:6px 0}p{margin:6px 0 10px}.context{border-radius:8px;padding:10px;background:light-dark(#f6f6f7,#19191b);margin:10px 0;overflow-wrap:anywhere}.context small{display:block}.line{margin:0 0 10px;overflow-wrap:anywhere}.lead{flex-shrink:0}.tools{display:flex;gap:8px;flex-wrap:wrap}.launcher{width:24px;height:24px;padding:2px;background:light-dark(#fff,#242426);border:1px solid #85858e;border-radius:6px;display:grid;place-items:center}@media(forced-colors:active){section,.launcher{border:1px solid CanvasText}button:focus-visible{outline:2px solid Highlight}}`;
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
  function fieldButton() {
    if (saveBannerUp()) {
      launcher?.remove();
      launcher = null;
      return;
    }
    if (!launcher) {
      let shadow;
      [launcher, shadow] = shadowHost("data-apassy-login-button");
      const b = button(
        "",
        (e) => {
          if (e.isTrusted && !busy) load(true);
        },
        "launcher",
      );
      b.setAttribute("aria-label", "Show Apassy accounts (Alt+Down)");
      b.append(brand());
      shadow.append(b);
    }
    const r = focused.getBoundingClientRect();
    const x = r.right - 30,
      y = r.top + (r.height - 24) / 2;
    const rect = { left: x, right: x + 24, top: y, bottom: y + 24 };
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
    const hit = scope.elementsFromPoint(x + 12, y + 12)
      .find((el) => el !== launcher && el !== host);
    launcher.hidden =
      r.width < 96 || r.height < 32 || rect.left < 0 || rect.right > innerWidth ||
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
  function position() {
    if (!focused?.isConnected) {
      close();
      launcher?.remove();
      launcher = null;
      return;
    }
    if (launcher) fieldButton();
    const section = root?.querySelector("section");
    if (!section) return;
    const box = focused.getBoundingClientRect();
    const preferredWidth = Math.max(280, Math.min(420, box.width));
    const width = Math.min(Math.max(box.width, preferredWidth), innerWidth - 16);
    section.style.width = `${width}px`;
    section.style.maxHeight = `${Math.min(440, innerHeight - 16)}px`;
    const submits = [...(focused.form || focused.getRootNode()).querySelectorAll(
      'button:not([type="reset"]), input[type="submit"], input[type="button"], [role="button"]',
    )].map((el) => el.getBoundingClientRect()).filter((r) => r.width && r.height);
    const placement = api.placement(box, { width, height: section.getBoundingClientRect().height },
      { width: innerWidth, height: innerHeight }, submits);
    if (!placement) {
      place(host, { visibility: "hidden" });
      placed = "";
      return;
    }
    section.style.maxHeight = `${placement.height}px`;
    place(host, { left: `${placement.left}px`, top: `${placement.top}px`, visibility: "visible" });
    // A panel that moved is not steady: its buttons wait STEADY ms again.
    const spot = `${placement.left},${placement.top},${width},${placement.height}`;
    if (spot !== placed) {
      placed = spot;
      movedAt = performance.now();
    }
  }

  function context(login) {
    const el = node("div", "", "context");
    el.append(
      node("strong", location.hostname || new URL(document.baseURI).hostname),
      node("small", `${login.title || "Login"} · ${login.username}`),
    );
    return el;
  }
  function draw(message, logins = [], state = "message", recovery = false, note = "") {
    if (!root) return;
    const signup = state === "signup";
    host.dataset.state = signup ? "signup" : logins.length ? "list" : recovery ? "recovery" : state;
    root.querySelector("section")?.remove();
    const section = node("section");
    section.setAttribute("role", "region");
    section.setAttribute("aria-label", "Apassy login suggestions");
    const header = node("header");
    header.append(
      brand(),
      node("span", "Apassy"),
      node("small", location.hostname || new URL(document.baseURI).hostname),
    );
    section.append(header);
    let menu = null;
    if (logins.length) {
      menu = node("div", "", "accounts");
      menu.setAttribute("role", "menu");
      menu.setAttribute("aria-label", "Choose an account to fill");
      for (const login of logins) {
        const row = button("", (event) => choose(event, login), "account");
        row.setAttribute("role", "menuitem");
        row.addEventListener("keydown", (event) => {
          if (event.key === "Enter") {
            event.preventDefault();
            choose(event, login);
          }
        });
        row.title = `${login.title || "Login"} · ${login.username}`;
        const identity = node("span", "", "identity");
        identity.append(
          node("strong", login.title || "Login"),
          node("small", login.username),
        );
        row.append(
          node("span", (login.title || "L").slice(0, 1).toUpperCase(), "mark"),
          identity,
          node("span", "Fill", "fill"),
        );
        menu.append(row);
      }
    }
    const body = node("div", "", signup ? "body lead" : "body"),
      status = node(
        logins.length && !signup ? "p" : "h3",
        message,
        logins.length && !signup ? "hint" : "",
      );
    status.setAttribute("role", "status");
    body.append(status);
    if (signup) {
      const site = location.hostname || new URL(document.baseURI).hostname;
      body.append(
        node("p", note || (account ? `${account} · ${site}` : site), note ? "line" : "hint line"),
        button(TEXT.strong, createLogin, "primary"),
      );
    } else if (note) body.append(node("p", note, "line"));
    if (selected && ["waiting", "failure", "success", "partial"].includes(state))
      body.append(context(selected));
    if (state === "waiting")
      body.append(
        node(
          "p",
          "Approve in Apassy, or use your vault passphrase if asked. Nothing has been filled yet.",
          "hint",
        ),
      );
    if (state === "empty") body.append(node("p", TEXT.emptyHint, "hint"));
    if (recovery || state === "waiting" || state === "empty")
      body.append(
        button(
          state === "waiting" ? "Show Apassy" : "Open Apassy",
          async (e) => {
            if (!e.isTrusted) return;
            const reply = await send({
              type: "login_show",
              token: target.token,
            });
            if (!reply.ok && !busy) draw(reply.message, [], "failure");
          },
          "primary",
        ),
      );
    if (state === "partial")
      body.append(
        button(TEXT.showSaved, (e) => {
          if (e.isTrusted && !busy) load(true);
        }, "primary"),
      );
    if (state === "failure")
      body.append(
        button("Try again", (e) => {
          if (e.isTrusted && !busy) load(true);
        }),
      );
    // A sign-up leads with the new password; otherwise the accounts come first.
    if (signup) section.append(body, ...(menu ? [menu] : []));
    else section.append(...(menu ? [menu] : []), body);
    const footer = node("footer");
    if (!busy)
      footer.append(
        button("Show all accounts", (e) => {
          if (e.isTrusted) load(true);
        }),
      );
    else footer.append(node("span", "Waiting in Apassy"));
    footer.append(button("Dismiss · Esc", dismiss));
    section.append(footer);
    section.addEventListener("keydown", (e) => {
      if (!e.isTrusted) return;
      if (e.key === "Escape") {
        e.preventDefault();
        dismiss();
        return;
      }
      if (!["ArrowDown", "ArrowUp", "Home", "End"].includes(e.key)) return;
      const buttons = [...section.querySelectorAll("button:not(:disabled)")],
        at = buttons.indexOf(root.activeElement);
      const next =
        e.key === "Home"
          ? 0
          : e.key === "End"
            ? buttons.length - 1
            : (at + (e.key === "ArrowUp" ? -1 : 1) + buttons.length) %
              buttons.length;
      buttons[next]?.focus();
      e.preventDefault();
    });
    root.append(section);
    watch(section);
    position();
  }
  async function load(all = false) {
    if (!self.apassyLoginSuggestionsEnabled || busy || !focused?.isConnected || saveBannerUp())
      return;
    const capture = api.capture(focused);
    panel();
    if (!capture.ok) {
      draw(
        capture.reason === "form_origin"
          ? "This form sends your login to another origin. Open the sign-in site in its own tab."
          : "Open this sign-in form in its own tab, then use Apassy.",
        [],
        "refused",
      );
      return;
    }
    target = capture;
    selected = null;
    account = capture.username || "";
    fieldButton();
    draw(TEXT.finding);
    const mine = ++generation;
    const reply = await send({
      type: "login_suggestions",
      token: target.token,
      username: all ? "" : capture.username,
    });
    if (mine !== generation || !root) return;
    const next = view(capture.signup === true, reply);
    lastLogins = next.logins;
    draw(next.message, next.logins, next.state, next.recovery);
  }
  // "Use Strong Password": Apassy makes the password, saves the new login after the
  // owner check, and only then fills each new-password field (the existing "create"
  // of the popup's New password). Nothing is filled or kept when the owner declines.
  async function createLogin(event) {
    if (!event.isTrusted || busy || !target) return;
    const gesture = confirmed(event);
    const page = api.read(target.token);
    const rule = api.newPassword(target.token);
    if (!page.ok || rule.reason === "target" || rule.reason === "no_fields") {
      draw("The page changed. Nothing was saved.", [], "failure");
      return;
    }
    const username = String(page.username || "").trim();
    if (!username || !rule.ok) {
      draw(TEXT.signup, lastLogins, "signup", false, username ? TEXT.noRule : TEXT.noUsername);
      return;
    }
    busy = true;
    selected = { title: TEXT.signup, username };
    const mine = generation;
    draw("Confirm in Apassy", [], "waiting");
    // The worker reads the account and the password rule from the bound form again.
    const reply = await send({ type: "login_create", trustedGesture: gesture, token: target.token });
    busy = false;
    if (mine !== generation || !root) return;
    // A lost answer may have saved the login, and a login can be saved but not filled:
    // the worker's message says which. Any other failure saved and filled nothing.
    if (reply.ok) draw(TEXT.saved, [], "success");
    // Saved, but a field lost the password or its rules changed: the saved login can fill it.
    else if (["partial", "rules_changed"].includes(reply.code)) draw(reply.message || TEXT.partial, [], "partial");
    else if (Number.isInteger(reply.item) || ["timeout", "host_failed"].includes(reply.code)) draw(reply.message, [], "failure");
    else draw(TEXT.notSaved, [], "failure", false, reply.message);
    if (reply.ok)
      setTimeout(() => {
        if (mine === generation) close();
      }, 2000);
  }
  // Keep all inline fill authority here for the owner-check-window branch.
  async function choose(event, login) {
    if (!event.isTrusted || busy || !target) return;
    const gesture = confirmed(event);
    busy = true;
    selected = login;
    const mine = generation;
    draw("Confirm in Apassy", [], "waiting");
    const reply = await send({
      type: "login_fill",
      trustedGesture: gesture,
      token: target.token,
      item: login.item,
    });
    busy = false;
    if (mine !== generation || !root) return;
    draw(
      reply.ok ? "Login filled. Continue on this page." : reply.message,
      [],
      reply.ok ? "success" : "failure",
    );
    if (reply.ok)
      setTimeout(() => {
        if (mine === generation) close();
      }, 1400);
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
        if (root) root.querySelector("button")?.focus();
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
