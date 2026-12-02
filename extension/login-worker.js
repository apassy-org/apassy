// Login target and optional site-suggestion helpers. Imported only by the worker.
const LOGIN_SCRIPT = "apassy-login-suggestions";
const LOGIN_RESULT_TTL = 5 * 60 * 1000;
const LOGIN_ORIGINS = ["https://*/*", "http://localhost/*"];
const loginOffers = new Map();
// The login that Use Strong Password saved in a document, which "Fill Again" may fill.
const createdLogins = new Map();
const loginBusy = new Set();
let loginFeatureGeneration = 0;
let loginAccessWrites = Promise.resolve();

function loginMatch(url) {
  try {
    const u = new URL(url);
    return (u.protocol === "https:" || (u.protocol === "http:" && u.hostname === "localhost")) ? `${u.protocol}//${u.hostname}/*` : null;
  } catch (_) { return null; }
}

async function loginPreferences() {
  const stored = await chrome.storage.local.get(["loginSuggestionsEnabled", "loginSuggestionsExcluded"]);
  return { enabled: stored.loginSuggestionsEnabled !== false,
    excluded: Array.isArray(stored.loginSuggestionsExcluded) ? stored.loginSuggestionsExcluded : [] };
}

async function loginAccess(url) {
  const match = loginMatch(url);
  const prefs = await loginPreferences();
  return Boolean(match && prefs.enabled && !prefs.excluded.includes(new URL(url).hostname) &&
    await chrome.permissions.contains({ origins: [match] }));
}

// One serialized registration replaces the legacy per-host script, including on update.
function reconcileLoginScripts() {
  const next = loginAccessWrites.then(writeLoginScripts);
  loginAccessWrites = next.catch(() => {});
  return next;
}
async function writeLoginScripts() {
  const prefs = await loginPreferences();
  const granted = (await chrome.permissions.getAll()).origins || [];
  const matches = prefs.enabled ? granted.filter((m) => /^https:\/\//.test(m) || m === "http://localhost/*") : [];
  const scripts = await chrome.scripting.getRegisteredContentScripts({ ids: [LOGIN_SCRIPT] });
  const excludeMatches = prefs.excluded.flatMap((host) => [ `https://${host}/*`, ...(host === "localhost" ? ["http://localhost/*"] : []) ]);
  const spec = { id: LOGIN_SCRIPT, matches, excludeMatches, js: ["login-target.js", "login-suggestions.js", "login-save.js"],
    runAt: "document_idle", allFrames: true, matchOriginAsFallback: true, persistAcrossSessions: true };
  const old = scripts[0];
  if (old && JSON.stringify([old.matches, old.excludeMatches || [], old.matchOriginAsFallback, old.js]) ===
      JSON.stringify([matches, excludeMatches, true, spec.js])) return;
  if (old) await chrome.scripting.unregisterContentScripts({ ids: [LOGIN_SCRIPT] });
  if (matches.length) await chrome.scripting.registerContentScripts([spec]);
  for (const tab of await chrome.tabs.query({})) {
    if (!loginMatch(tab.url)) continue;
    try {
      if (await loginAccess(tab.url)) {
        await chrome.scripting.executeScript({ target: { tabId: tab.id, allFrames: true }, files: spec.js });
      } else {
        await chrome.scripting.executeScript({ target: { tabId: tab.id, allFrames: true },
          func: () => { self.apassyStopLoginSuggestions?.(); self.apassyLoginSave?.stop(); } });
      }
    } catch (_) { /* Browser may refuse a frame or a tab that just navigated. */ }
  }
}
async function loginAccessChange(_url, on) {
  loginFeatureGeneration++; loginOffers.clear(); createdLogins.clear();
  self.apassyClearSaveOffers?.();
  await chrome.storage.local.set({ loginSuggestionsEnabled: on });
  await reconcileLoginScripts();
  return { ok: true, on };
}
async function loginSiteChange(url, on) {
  if (!loginMatch(url)) return failure("unsupported_page");
  loginFeatureGeneration++; loginOffers.clear(); createdLogins.clear();
  self.apassyClearSaveOffers?.();
  const prefs = await loginPreferences();
  const excluded = new Set(prefs.excluded);
  const host = new URL(url).hostname;
  if (on) excluded.delete(host); else excluded.add(host);
  await chrome.storage.local.set({ loginSuggestionsExcluded: [...excluded] });
  await reconcileLoginScripts();
  return { ok: true, on };
}

// The popup's page target: the login field that the owner was in, found in the top
// frame or in a frame of the same origin (a frame of another origin is refused, as the
// field panel refuses it). Each frame reports how it found its field; the latest
// trusted focus wins, the top frame wins a tie, and the only login form of the tab is
// the fallback. `page` carries the sign-up flag and account of the chosen form.
async function captureLoginTarget(tabId, url) {
  if (!(await tabOn(tabId, url))) return null;
  const origin = originOf(url);
  const run = async (target) => {
    await chrome.scripting.executeScript({ target, files: ["login-target.js"] });
    return chrome.scripting.executeScript({ target, args: [origin],
      func: (origin) => self.origin === origin && self.apassyLoginTarget ? self.apassyLoginTarget.capture() : null });
  };
  let results;
  try { results = await run({ tabId, allFrames: true }); } catch (_) {
    // A frame the browser does not let the extension read must not hide the top frame.
    try { results = await run({ tabId, frameIds: [0] }); } catch (_) { return null; }
  }
  return chooseLoginFrame(results, tabId, url, origin);
}

// The count of top-document URL changes of each tab. A target keeps the count at its
// capture, so a route change of the page also ends a target in one of its frames.
const tabNavigations = new Map();
const tabNavigation = (tabId) => tabNavigations.get(tabId) || 0;
chrome.tabs.onUpdated?.addListener((tabId, change) => { if (change.url) tabNavigations.set(tabId, tabNavigation(tabId) + 1); });
chrome.tabs.onRemoved?.addListener((tabId) => { tabNavigations.delete(tabId); });

function chooseLoginFrame(results, tabId, url, origin) {
  const frames = (Array.isArray(results) ? results : []).filter((r) => r && Number.isInteger(r.frameId) && r.frameId >= 0 &&
    typeof r.documentId === "string" && r.documentId && r.result && typeof r.result === "object");
  const top = frames.find((r) => r.frameId === 0);
  if (!top) return null;
  const usable = (r) => r.result.ok || r.result.reason === "form_origin";
  // The focus is inside a child frame: only a same-origin frame on the focus path with a
  // focused login field counts. A frame of another origin has the focus otherwise: the
  // frame refusal, never a remembered field or a form elsewhere.
  if (top.result.reason === "frame") {
    const inside = frames.filter((r) => r.frameId !== 0 && r.result.focusPath === true && r.result.source === "focus" && usable(r));
    return inside.length === 1 ? frameTarget(inside[0], tabId, url, origin) : { failure: "frame" };
  }
  const at = (r) => (Number.isFinite(r.result.focusAt) ? r.result.focusAt : 0);
  // An owner's choice: the top frame's focused field, or any frame's remembered one.
  const explicit = frames.filter((r) => usable(r) && (r.result.source === "remembered" || (r.result.source === "focus" && r.frameId === 0)))
    .sort((a, b) => at(b) - at(a) || (a.frameId === 0 ? -1 : b.frameId === 0 ? 1 : 0));
  let chosen = explicit[0];
  // Two frames that both claim the latest focus: never guess.
  if (chosen && explicit[1] && at(explicit[1]) === at(chosen) && chosen.frameId !== 0) return { failure: "ambiguous" };
  if (!chosen) {
    if (["frame", "ambiguous"].includes(top.result.reason)) return { failure: top.result.reason };
    const singles = frames.filter((r) => r.result.ok);
    if (singles.length > 1) return { failure: "ambiguous" };
    chosen = singles[0];
    if (!chosen) return { failure: ["no_fields", "form_origin"].includes(top.result.reason) ? top.result.reason : "page_changed" };
  }
  return frameTarget(chosen, tabId, url, origin);
}
function frameTarget(chosen, tabId, url, origin) {
  if (!chosen.result.ok) return { failure: chosen.result.reason === "form_origin" ? "form_origin" : "page_changed" };
  if (typeof chosen.result.token !== "string") return null;
  return { tabId, url, origin, frameId: chosen.frameId, documentId: chosen.documentId, token: chosen.result.token, topNav: tabNavigation(tabId),
    page: { signup: chosen.result.signup === true, account: typeof chosen.result.username === "string" ? chosen.result.username.trim() : "" } };
}

function validLoginTarget(target, tabId, url) {
  return target && target.tabId === tabId && target.url === url && target.origin === originOf(url) &&
    Number.isInteger(target.frameId) && typeof target.documentId === "string" && target.documentId.length > 0 &&
    typeof target.token === "string" && /^[0-9a-f-]{36}$/.test(target.token);
}

async function targetCall(target, method, args = []) {
  if (!target || (target.topNav ?? 0) !== tabNavigation(target.tabId) || !(await tabOn(target.tabId, target.url))) return null;
  if (method === "fill") {
    const active = await targetTab();
    if (!active || active.id !== target.tabId) return null;
    if (target.inline && (target.generation !== loginFeatureGeneration || !(await loginAccess(target.url)))) return null;
    if (target.inline && target.generation !== loginFeatureGeneration) return null;
  }
  try {
    const [result] = await chrome.scripting.executeScript({
      target: { tabId: target.tabId, documentIds: [target.documentId] },
      func: (origin, token, op, values, inline) => self.origin === origin && self.apassyLoginTarget && (!inline || self.apassyLoginSuggestionsEnabled === true)
        ? self.apassyLoginTarget[op](token, ...values) : { ok: false, reason: "target" },
      args: [target.origin, target.token, method, args, target.inline === true],
    });
    return result && result.documentId === target.documentId ? result.result : null;
  } catch (_) { return null; }
}

async function resolveLoginTarget(tabId, url, target) {
  const resolved = target === undefined ? await captureLoginTarget(tabId, url) : target;
  if (resolved?.failure) return resolved;
  return validLoginTarget(resolved, tabId, url) && (await targetCall(resolved, "read"))?.ok ? resolved : null;
}

async function rememberLoginResult(target, result) {
  // Session storage is extension-only; never include credentials, account labels, or native data.
  if (!target || target.failure || !chrome.storage?.session) return;
  const key = `login-result-${target.tabId}`;
  const code = Object.hasOwn(MESSAGES, result.code) || ["ok", "cancelled", "busy", "exists", "owner_check_failed", "refused"].includes(result.code)
    ? result.code : "host_failed";
  await chrome.storage.session.set({ [key]: { at: Date.now(), origin: target.origin, documentId: target.documentId,
    token: target.token, url: target.origin, frameId: target.frameId, tabId: target.tabId, topNav: target.topNav ?? 0,
    ok: result.ok === true, code, message: result.ok ? result.message : MESSAGES[result.code] || "Apassy did not confirm the action. Check the login in Apassy before trying again." } });
}

async function recentLoginResult(tab) {
  if (!tab || !chrome.storage?.session) return null;
  const key = `login-result-${tab.id}`;
  const stored = (await chrome.storage.session.get(key))[key];
  if (!stored) return null;
  if (Date.now() - stored.at > LOGIN_RESULT_TTL || stored.origin !== originOf(tab.url) ||
      !(await targetCall(stored, "read"))?.ok) {
    await chrome.storage.session.remove(key);
    return null;
  }
  return { ok: stored.ok, code: stored.code, message: stored.message };
}

async function boundLoginAction(target, action) {
  if (!target || target.failure) return targetFailure(target);
  const key = `${target.tabId}:${target.documentId}`;
  if (loginBusy.has(key)) return failure("busy", "Finish the current Apassy check before trying again.");
  loginBusy.add(key);
  try {
    const result = await action();
    await rememberLoginResult(target, result);
    return result;
  } finally { loginBusy.delete(key); }
}

async function updateLogin(tabId, url, item, username, target, trustedGesture = false) {
  return boundLoginAction(target, async () => {
    const page = await targetCall(target, "read", [true, "update"]);
    if (!page?.ok) return failure(["ambiguous_password", "password_confirmation"].includes(page?.reason) ? page.reason : "page_changed");
    let password = typeof page.password === "string" ? page.password : "";
    page.password = "";
    let request;
    try {
      if (!password) return failure("no_password");
      // Exact selected metadata identity, never the editable page username.
      const metadata = await ask({ cmd: "suggestions", url });
      if (!metadata?.ok) return failure(metadata?.code || "host_failed", messageOf(metadata));
      if (metadata.data?.type !== "logins" || metadata.data.origin !== target.origin ||
          !metadata.data.logins?.some((login) => login.item === item && login.username === username)) return failure("no_match");
      if (!(await targetCall(target, "read"))?.ok) return failure("page_changed");
      request = { cmd: "update", url, item, username, password, ...(trustedGesture ? { trusted_gesture: true } : {}) };
      const answer = await ask(request);
      if (!answer?.ok) return failure(answer?.code || "host_failed", ["timeout", "host_failed"].includes(answer?.code)
        ? "Apassy did not confirm the update. Check this login in Apassy before trying again." : messageOf(answer));
      if (answer.data?.type !== "updated" || answer.data.item !== item || answer.data.origin !== target.origin || answer.data.username !== username) return failure("host_failed", "Check the login in Apassy before trying again.");
      return { ok: true, code: "ok", message: "Login updated in Apassy. Nothing was submitted on the website.", item };
    } finally { password = ""; if (request) request.password = ""; }
  });
}

async function handleLoginField(message, sender) {
  // Separate from the extension-page route. All authority comes from browser sender metadata.
  if (sender?.id !== chrome.runtime.id || !Number.isInteger(sender.tab?.id) || sender.tab.id < 0 ||
      !Number.isInteger(sender.frameId) || sender.frameId < 0 || sender.documentLifecycle !== "active" ||
      typeof sender.documentId !== "string" || !sender.documentId ||
      !(loginMatch(sender.url) || ["about:blank", "about:srcdoc"].includes(sender.url)) ||
      (loginMatch(sender.url) && originOf(sender.url) !== sender.origin) || originOf(sender.tab.url) !== sender.origin) return failure("unsupported_frame", "Open this sign-in page in its own tab, then use Apassy.");
  if (!(await loginAccess(sender.tab.url))) return failure("site_access", "Enable login suggestions for this site from the Apassy toolbar.");
  const active = await targetTab();
  if (!active || active.id !== sender.tab.id || originOf(active.url) !== sender.origin) return failure("page_changed");
  if (!message || !["login_suggestions", "login_fill", "login_show", "login_create", "login_remote"].includes(message.type) ||
      Object.keys(message).some((key) => !["type", "token", "username", "item", "trustedGesture"].includes(key))) return failure("bad_request");
  const target = { tabId: sender.tab.id, frameId: sender.frameId, documentId: sender.documentId,
    origin: sender.origin, url: sender.tab.url, token: message.token, inline: true, generation: loginFeatureGeneration,
    topNav: tabNavigation(sender.tab.id) };
  if (!validLoginTarget(target, sender.tab.id, sender.tab.url) || !(await targetCall(target, "read"))?.ok) return failure("page_changed");
  const key = `${target.tabId}:${target.documentId}:${target.token}`;
  if (message.type === "login_show") {
    const answer = await ask({ cmd: "show" });
    return { ok: answer?.ok === true, code: answer?.code || "host_failed", message: messageOf(answer) };
  }
  // Metadata only: whether this browser allows remote control, so Apassy asks each time.
  if (message.type === "login_remote") {
    const answer = await ask({ cmd: "bypass_status" });
    return { ok: true, remote: Boolean(answer?.ok && answer.data?.type === "bypass" && answer.data.identity) };
  }
  if (message.type === "login_suggestions") {
    if (typeof message.username !== "string" || bytes(message.username) > 1024) return failure("bad_request");
    const answer = await ask({ cmd: "suggestions", url: sender.tab.url, username: message.username });
    if (!answer?.ok) { loginOffers.clear(); createdLogins.clear(); return failure(answer?.code || "host_failed", messageOf(answer)); }
    if (answer.data?.type !== "logins" || answer.data.origin !== sender.origin || !(await targetCall(target, "read"))?.ok) return failure("page_changed");
    const logins = (answer.data.logins || []).filter((l) => Number.isInteger(l.item) && typeof l.title === "string" && typeof l.username === "string")
      .map(({ item, title, username }) => ({ item, title, username }));
    for (const [offerKey, offer] of loginOffers) if (Date.now() - offer.at > LOGIN_RESULT_TTL) loginOffers.delete(offerKey);
    while (loginOffers.size >= 128) loginOffers.delete(loginOffers.keys().next().value);
    loginOffers.set(key, { at: Date.now(), items: logins.map((l) => l.item) });
    let emptyReason = logins.length ? null : "no_logins";
    if (!logins.length && message.username.trim()) {
      const all = await ask({ cmd: "suggestions", url: sender.tab.url, username: "" });
      if (!all?.ok) return failure(all?.code || "host_failed", messageOf(all));
      if (all.data?.type !== "logins" || all.data.origin !== sender.origin || !(await targetCall(target, "read"))?.ok) return failure("page_changed");
      if (all.data.logins?.length) emptyReason = "username";
    }
    return { ok: true, logins, emptyReason };
  }
  if (message.type === "login_create") {
    const result = await createFromField(message, target);
    // A login that Use Strong Password saved here may be filled again in this document
    // ("Fill Again"), also with a new token after the page re-rendered its form.
    if (Number.isInteger(result?.item)) createdLogins.set(`${target.tabId}:${target.documentId}`, { at: Date.now(), item: result.item });
    return result;
  }
  const offer = loginOffers.get(key);
  const created = createdLogins.get(`${target.tabId}:${target.documentId}`);
  const offered = Number.isInteger(message.item) && ((offer && Date.now() - offer.at <= LOGIN_RESULT_TTL && offer.items.includes(message.item)) ||
    (created && Date.now() - created.at <= LOGIN_RESULT_TTL && created.item === message.item));
  if (!offered) return failure("bad_request");
  loginOffers.delete(key);
  return withBadge(() => fill(target.tabId, target.url, message.item, target, message.trustedGesture === true));
}

// "Use Strong Password" in the field panel and in the popup on a sign-up form: the
// existing "create" (ADR 0021 section 7). The app makes the password, adds the login
// after its owner check, and only then does the extension fill the new-password fields
// of this form. The username, and the length and symbols that the fields allow, come
// from the bound form, never from a message.
// `trustedGesture` is false when the panel could not confirm that the owner saw it
// (hidden, covered, moved or new): Apassy then asks the owner again.
async function createFromField(message, target) {
  if (Object.keys(message).some((key) => !["type", "token", "trustedGesture"].includes(key)) ||
      typeof message.trustedGesture !== "boolean") return failure("bad_request");
  return createStrong(target, message.trustedGesture);
}
// `shown`: the account that the popup showed, which the page must still show.
async function createStrong(target, trustedGesture, shown) {
  const changed = () => failure("page_changed", "The page changed. Nothing was saved.");
  const page = await targetCall(target, "read");
  if (!page?.ok) return changed();
  if (!count(page.newPasswordFields)) return failure("no_fields", "Apassy found no field for a new password.");
  const username = field(page.username, 1024);
  if (!username) return failure("no_username", "Enter an email or username first.");
  if (shown !== undefined && sameAccount(username, shown) === false) return failure("account_changed", ACCOUNT_CHANGED);
  const rule = await targetCall(target, "newPassword");
  if (!rule || rule.reason === "target") return changed();
  if (rule.ok !== true || !Number.isInteger(rule.length) || rule.length < NEW_LENGTH.min || rule.length > NEW_LENGTH.max ||
      typeof rule.symbols !== "boolean") return failure("no_rule", "Apassy cannot make a password that this site takes.");
  const fields = { title: new URL(target.origin).hostname, username, length: rule.length, symbols: rule.symbols };
  return withBadge(() => create(target.tabId, target.url, fields, target, trustedGesture, true));
}

chrome.permissions.onAdded.addListener(() => { reconcileLoginScripts().catch(() => {}); });
chrome.permissions.onRemoved.addListener(() => {
  loginFeatureGeneration++; loginOffers.clear(); createdLogins.clear();
  self.apassyClearSaveOffers?.();
  // No host grant is needed to stop content scripts already injected in a tab.
  chrome.tabs.query({}).then(async (tabs) => {
    await Promise.allSettled(tabs.map((tab) => chrome.tabs.sendMessage(tab.id, { type: "login_features_stop" })));
    await reconcileLoginScripts();
  }).catch(() => {});
});
// Runs when the worker starts, including the first start after an extension update.
reconcileLoginScripts().catch(() => {});
