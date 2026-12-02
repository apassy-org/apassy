// The service worker of the Apassy extension. It is the only part that talks
// to the native messaging host (wire: docs/contracts/browser-v1.md).
//
// A fill answer holds a password. It goes from the host straight into the
// fill function in the page. It is never logged, stored, or sent to the popup.
// "Save this login" reads the password that the owner typed on the page and
// sends it straight to the host, the same way. The extension never makes a
// password: for "New password" and the field panel's "Use Strong Password",
// Apassy makes it and answers with a fill.
// A one-time code goes the same way: from the host straight into the page.
//
// Passkeys (the second half of this file): passkey-page.js and
// passkey-bridge.js run in the top frame of https pages after the owner turned
// them on in the popup. This worker is the authority: it takes the origin from
// the browser (the port of the bridge), builds clientDataJSON, asks the app
// over one native port per request, and answers only the same port.

importScripts("fill.js");

// Agent delivery is separate from owner gestures. Native caller guards authenticate
// each poll; no value travels over MCP.
const agentInstance = Array.from(crypto.getRandomValues(new Uint8Array(16)), b => b.toString(16).padStart(2, "0")).join("");
let agentLoopRunning = false;
const agentReceipts = new Map();
const agentGenerations = new Map();
let agentLastTab;
function invalidateAgentTab(tabId) {
  agentGenerations.set(tabId, crypto.randomUUID());
}
chrome.tabs.onUpdated?.addListener((tabId, change) => {
  if (change.status === "loading" || change.url) invalidateAgentTab(tabId);
});
chrome.tabs.onActivated?.addListener(({ tabId }) => invalidateAgentTab(tabId));
chrome.tabs.onRemoved?.addListener(tabId => {
  invalidateAgentTab(tabId);
  agentGenerations.delete(tabId);
  for (const [id, entry] of agentReceipts) if (entry.tab_id === tabId) agentReceipts.delete(id);
});
async function agentDocument(tab) {
  if (!tab) return null;
  // Chrome 120+ returns the browser-owned document ID without a history permission.
  // This probe carries no credentials; delivery below targets only this document.
  const results = await chrome.scripting.executeScript({
    target: { tabId: tab.id, frameIds: [0] },
    func: () => location.href,
  });
  const frame = results?.[0];
  if (results?.length !== 1 || frame?.frameId !== 0 ||
      typeof frame.documentId !== "string" || !frame.documentId || frame.result !== tab.url) return null;
  if (!agentGenerations.has(tab.id)) agentGenerations.set(tab.id, crypto.randomUUID());
  return { window_id: tab.windowId, tab_id: tab.id, frame_id: 0,
    document_id: frame.documentId, generation: agentGenerations.get(tab.id) };
}
function sameAgentDocument(a, b) {
  return a && b && ["window_id", "tab_id", "frame_id", "document_id", "generation"].every(key => a[key] === b[key]);
}
async function agentDocumentActive(document) {
  const window = await chrome.windows.getLastFocused();
  if (!window.focused || window.id !== document.window_id) return false;
  const [tab] = await chrome.tabs.query({ active: true, windowId: window.id });
  return tab?.id === document.tab_id && sameAgentDocument(document, await agentDocument(tab));
}
async function pollAgentFill(receipt = null, filled = [], exposed = false) {
  let url = "";
  let tab;
  try {
    const window = await chrome.windows.getLastFocused();
    if (window.focused) [tab] = await chrome.tabs.query({ active: true, windowId: window.id });
    if (tab) agentLastTab = tab;
    else if (agentLastTab) {
      try { tab = await chrome.tabs.get(agentLastTab.id); } catch (_) { tab = agentLastTab; }
    }
    url = tab && tab.url || "";
    let document = null;
    try { document = await agentDocument(tab); } catch (_) { /* closed document */ }
    const focused = Boolean(window.focused && tab?.active && tab.windowId === window.id);
    const answer = await ask({ cmd: "agent_poll", instance: agentInstance, url, document, focused, receipt, filled, exposed });
    if (answer && !answer.ok && answer.code === "unsupported" && /remote debugging/.test(answer.message || "")) {
      await ask({ cmd: "agent_blocked", instance: agentInstance, url });
    }
    const data = answer && answer.data;
    if (!answer?.ok || (data?.type === "agent_wait" && !data.pending)) return true;
    if (!data || data.type !== "agent_fill") return;
    answer.data = null;
    let actual = [];
    try {
      if (!sameAgentDocument(document, data.document) || !await agentDocumentActive(data.document) || !await tabOn(data.document.tab_id, data.origin)) return;
      agentReceipts.set(data.receipt, { ...data.document, origin: data.origin });
      const target = { tabId: data.document.tab_id, documentIds: [data.document.document_id] };
      const results = await chrome.scripting.executeScript({ target, func: fillLogin, args: [data.origin, data.username, data.password, "login", data.receipt] });
      const result = results && results[0] && results[0].result;
      if (result && result.username) actual.push("username");
      if (result && result.password) actual.push("password");
      if (data.code && await agentDocumentActive(data.document)) {
        const codes = await chrome.scripting.executeScript({ target, func: fillOneTimeCode, args: [data.origin, data.code, true] });
        if (codes && codes[0] && codes[0].result && codes[0].result.ok) actual.push("code");
      }
    } finally {
      data.username = ""; data.password = ""; data.code = "";
      await ask({ cmd: "agent_poll", instance: agentInstance, url: "", document: null, focused: false, receipt: data.receipt, filled: actual });
      return true;
    }
  } catch (_) { /* Unavailable or untrusted browser: no delivery. */ }
}
chrome.runtime.onMessage.addListener((message, sender) => {
  if (!message || message.type !== "apassy_agent_visibility" || sender.id !== chrome.runtime.id || !sender.tab || sender.frameId !== 0) return false;
  const saved = agentReceipts.get(message.receipt);
  if (saved && saved.tab_id === sender.tab.id && saved.document_id === sender.documentId && originOf(sender.url) === saved.origin) {
    void pollAgentFill(message.receipt, [], true);
  }
  return false;
});
const agentDelay = ms => new Promise(resolve => setTimeout(resolve, ms));
async function runAgentWaitLoop() {
  if (agentLoopRunning || !chrome.windows) return;
  agentLoopRunning = true;
  let backoff = 5000;
  try {
    for (;;) {
      const answer = await ask({ cmd: "agent_wait", instance: agentInstance });
      if (!answer?.ok || answer.data?.type !== "agent_wait" || typeof answer.data.pending !== "boolean") {
        await agentDelay(backoff);
        backoff = backoff === 5000 ? 10000 : backoff === 10000 ? 30000 : 60000;
        continue;
      }
      backoff = 5000;
      if (!answer.data.pending) continue;
      const end = Date.now() + 60000;
      do {
        if (await pollAgentFill() === true) break;
        await agentDelay(1000);
      } while (Date.now() < end);
    }
  } finally { agentLoopRunning = false; }
}
chrome.runtime.onStartup?.addListener(() => { void runAgentWaitLoop(); });
chrome.runtime.onInstalled?.addListener(() => { void runAgentWaitLoop(); });
// Start after this worker has initialized its wire constants and request state.
setTimeout(() => { void runAgentWaitLoop(); }, 0);
self.apassyAgentFillTest = { pollAgentFill };

const HOST = "com.wydrox.apassy";
const WIRE_VERSION = 1;
// The host waits up to 240 s for the app (an owner check waits up to 180 s).
const ANSWER_TIMEOUT_MS = 250 * 1000;
const BADGE_CLEAR_MS = 10 * 1000;

const MESSAGES = {
  host_missing: "Apassy is not connected to this browser.",
  host_failed: "Apassy did not answer. Try again.",
  timeout: "Apassy did not answer in time. Nothing was filled.",
  not_running: "Open Apassy to fill logins.",
  none_open: "Open a vault in Apassy to use logins.",
  vault_locked: "Unlock Apassy to fill logins.",
  unsupported_page: "Apassy fills logins on https pages only.",
  no_page: "Open a login page, then click Apassy.",
  page_changed: "The page changed. Nothing was filled.",
  no_fields: "Apassy found no login fields on this page.",
  form_origin: "This form sends the login to another origin. Open the sign-in site in its own tab before filling.",
  frame: "This sign-in form is in another frame. Open it in its own tab, then use Apassy.",
  fill_failed: "Apassy could not fill this page.",
  no_password: "Type your password on the page first.",
  ambiguous_password: "Apassy cannot identify the new password in this form. Open the login in Apassy to update it.",
  password_confirmation: "The new password and confirmation do not match. Enter matching values, then update the login.",
  no_match: "This login no longer matches this site or username. Refresh the list in Apassy.",
  stale_item: "This login changed during the check. Review it in Apassy, then choose it again.",
  bad_request: "Apassy did not understand the request.",
  no_code_field: "Apassy found no field for a one-time code on this page.",
};

const CODE_PAGE_CHANGED = "The page changed. No code was filled.";

// Why the popup found no form to act on: one short message for each reason of a
// page target (captureLoginTarget). The field panel says the same for form_origin.
const TARGET_FAILURES = {
  ambiguous: "Click the password field you want, then open Apassy.",
  no_fields: "No login form on this page.",
  frame: MESSAGES.frame,
  form_origin: "This form sends your login to another origin. Open the sign-in site in its own tab.",
  page_changed: "The page changed. Open Apassy again.",
};
function targetFailure(target) {
  const code = Object.hasOwn(TARGET_FAILURES, target?.failure) ? target.failure : "page_changed";
  return failure(code, TARGET_FAILURES[code]);
}

// After "create", the new login is in Apassy even when the page did not get
// the password. The owner must know that.
const CREATED_BUT = {
  page_changed: "The page changed. Nothing was filled. The new login is in Apassy.",
  no_fields: "Apassy found no field for a new password. The new login is in Apassy.",
  fill_failed: "Apassy could not fill this page. The new login is in Apassy.",
  host_failed: "Apassy did not answer as expected. Check the new login in Apassy.",
  account_changed: "The account on the page changed. Nothing was filled. The new login is in Apassy.",
  partial: "Saved in Apassy. Confirmation not filled.",
  rules_changed: "Saved in Apassy. Not filled: this field's rules changed.",
};

// The popup acts only for the account that it showed; the page must still show it.
const ACCOUNT_CHANGED = "The account on the page changed. Open Apassy again.";
const sameAccount = (a, b) => String(a || "").trim().toLowerCase() === String(b || "").trim().toLowerCase();
async function pageShows(target, account) {
  if (account === undefined) return true;
  const page = await targetCall(target, "read");
  return Boolean(page?.ok) && sameAccount(page.username, account);
}

// The answer of a create was lost: the app may have added the login before.
const MAYBE_CREATED = "Apassy did not answer in time. The new login may be in Apassy: look for it before you try again.";

const READ_FAILED = "Apassy could not read this page.";
// The waiting state of a fill, save, create or update when the app asks each time in
// this browser (docs/contracts/browser-v1.md, bypass_status).
const REMOTE_CONTROL = "Asks each time: this browser allows remote control";
const CREATED = "Filled. The new login is in Apassy. Submit the form on the page.";
const NEW_LENGTH = { min: 12, max: 64 };

// Refused operations retain their own native port and exact packet until retry,
// cancellation, navigation or deadline. Never move a grant to another request.
const refusedOwnerRequests = new Map();
async function requestDebuggingBypass(scope) {
  const pending = [...refusedOwnerRequests.values()].at(-1);
  if (!pending) return { ok: false, message: "Start the passkey or code request first, then request permission here." };
  // Codes have no request ID: bind their refused packet on this connection
  // only after the owner clicks Allow once (before requesting approval).
  if (pending.needsBinding) {
    pending.port.postMessage({ v: WIRE_VERSION, ...pending.wire });
    pending.needsBinding = false;
  }
  pending.approving = true;
  if (!(await postHeld(pending, { v: WIRE_VERSION, cmd: "bypass_request", scope, bypass_nonce: pending.wire.bypass_nonce }))) {
    return { ok: false, message: "The passkey request ended. Start it again on the page." };
  }
  return { ok: true, message: "Confirm this exact request in Apassy. It will retry on its original connection." };
}

// `session`: the passkey request that owns `port` (null for a code fill).
function holdRefusedOwnerRequest(port, wire, answer, session = null) {
  const pending = refusedOwnerRequests.get(wire.bypass_nonce);
  if (pending?.approving) {
    if (answer?.code === "unsafe_browser") return true;
    if (answer?.data?.type === "bypass" && answer.data.remaining != null) {
      pending.approving = false;
      postHeld(pending, { v: WIRE_VERSION, ...wire });
    } else {
      pending.timer = setTimeout(() => {
        if (refusedOwnerRequests.get(wire.bypass_nonce) === pending)
          postHeld(pending, { v: WIRE_VERSION, cmd: "bypass_status" });
      }, 500);
    }
    return true;
  }
  if (answer?.code !== "unsafe_browser") return false;
  if (pending) return true;
  const needsBinding = wire.cmd === "fill_code" && !wire.bypass_nonce;
  wire.bypass_nonce ??= wire.rid || crypto.randomUUID();
  refusedOwnerRequests.set(wire.bypass_nonce, { port, wire, approving: false, needsBinding, session });
  showFailure(messageOf(answer));
  return true;
}

// Sends `message` on the original port of a held request; resolves to true
// when it was sent. A code fill sends at once, as before. A held passkey
// request sends only while its session is open on that same native port and
// the switch allows it at the generation of its port: the switch is read last,
// and passkeySwitchSteady is checked with nothing awaited before the send. A
// turn off or a new generation that began meanwhile ends the request with a
// fallback, so neither the retry, the status poll, nor the approval request
// reaches the app.
function postHeld(pending, message) {
  const { session, port } = pending;
  if (!session) {
    port.postMessage(message);
    return Promise.resolve(true);
  }
  const current = () => refusedOwnerRequests.get(pending.wire.bypass_nonce) === pending &&
    !session.done && session.native === port;
  if (!current()) return Promise.resolve(false);
  return passkeyRequestAllowed(session).then((allowed) => {
    if (!current()) return false;
    if (!allowed || !passkeySwitchSteady(session)) {
      endPasskey(session, FALLBACK);
      return false;
    }
    port.postMessage(message);
    return true;
  }, () => {
    endPasskey(session, FALLBACK);
    return false;
  });
}

function forgetRefused(wire) {
  const pending = refusedOwnerRequests.get(wire?.bypass_nonce);
  if (pending) clearTimeout(pending.timer);
  refusedOwnerRequests.delete(wire?.bypass_nonce);
}

// One native port per request. The open port keeps this service worker alive
// while the app waits for Touch ID.
// Probe each trusted action rather than caching across an app downgrade/reconnect.
// Unknown/legacy versions omit the new field and receive a fresh owner check.
function supportsTrustedGesture(answer) {
  if (answer?.ok !== true || answer.data?.type !== "status") return false;
  const match = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/.exec(answer.data.version);
  if (!match) return false;
  const [major, minor, patch] = match.slice(1).map(Number);
  return major > 0 || minor > 5 || (minor === 5 && patch >= 8);
}

async function compatibleGestureRequest(request) {
  if (!Object.hasOwn(request, "trusted_gesture")) return request;
  const status = await askNative({ cmd: "status" });
  if (supportsTrustedGesture(status)) return request;
  const { trusted_gesture: _gesture, ...legacy } = request;
  return legacy;
}

async function ask(request) {
  return askNative(await compatibleGestureRequest(request));
}

function askNative(request) {
  const ownerRequest = ["fill_code", "passkey_get", "passkey_create"].includes(request.cmd);

  return new Promise((resolve) => {
    let done = false;
    let port;
    let timer;
    const finish = (answer) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      forgetRefused(request);
      try { port.disconnect(); } catch (_) { /* already closed */ }
      resolve(answer);
    };
    try {
      port = chrome.runtime.connectNative(HOST);
    } catch (_) {
      resolve(localError("host_missing"));
      return;
    }
    port.onMessage.addListener((answer) => {
      if (ownerRequest && holdRefusedOwnerRequest(port, request, answer)) return;
      finish(answer);
    });
    port.onDisconnect.addListener(() => {
      const error = chrome.runtime.lastError;
      const text = error && error.message ? error.message : "";
      finish(localError(/not found|forbidden/i.test(text) ? "host_missing" : "host_failed"));
    });
    timer = setTimeout(() => finish(localError("timeout")), ANSWER_TIMEOUT_MS);
    port.postMessage({ v: WIRE_VERSION, ...request });
  });
}

// The note for a waiting state: the app sets `asks_each_time` in its bypass_status
// answer for a verified unsafe instance. An older app sends nothing, and the note is empty.
async function remoteControlNote() {
  const answer = await askNative({ cmd: "bypass_status" });
  return answer?.ok === true && answer.data?.type === "bypass" && answer.data.asks_each_time === true
    ? REMOTE_CONTROL : "";
}

function localError(code) {
  return { ok: false, code, message: MESSAGES[code] || MESSAGES.host_failed, data: { type: "none" } };
}

function messageOf(answer) {
  if (answer?.code === "unsafe_browser") return "Other programs can control this browser. Open the Apassy popup and choose Allow once…; confirm in Apassy.";
  return (answer && typeof answer.message === "string" && answer.message) ||
    MESSAGES[answer && answer.code] || MESSAGES.host_failed;
}

// The text of a failed answer in the popup. For not_running the host names the
// cause it saw (an app that needs a restart after an update, a user that the
// system does not know); other codes keep the text of this extension.
function stateMessage(code, answer) {
  if (code === "not_running" && typeof answer?.message === "string" && answer.message) return answer.message;
  return MESSAGES[code] || messageOf(answer);
}

function originOf(url) {
  try {
    return new URL(url).origin;
  } catch (_) {
    return "";
  }
}

function isWebPage(url) {
  return /^https?:\/\//i.test(url || "");
}

// The page that the owner looks at: the active tab of the last focused window.
// When the popup itself runs in a tab (not in the toolbar), that tab is
// skipped and the tab used last before it is taken.
async function targetTab() {
  const own = chrome.runtime.getURL("");
  const isOwn = (tab) => Boolean(tab.url && tab.url.startsWith(own));
  const [active] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  if (active && !isOwn(active)) return active;
  const others = (await chrome.tabs.query({ windowType: "normal" }))
    .filter((tab) => !isOwn(tab))
    .sort((a, b) => (b.lastAccessed || 0) - (a.lastAccessed || 0));
  return others[0] || null;
}

function hostOf(url) {
  try {
    return new URL(url).host;
  } catch (_) {
    return "";
  }
}

// Everything the popup needs to draw itself. No secret value is in it.
async function state() {
  const tab = await targetTab();
  const url = tab && tab.url ? tab.url : "";
  const captured = tab && isWebPage(url) ? await captureLoginTarget(tab.id, url) : null;
  // The sign-up flag and the account of the form go to the popup beside the target.
  const { page: form = null, ...target } = captured || {};
  const recent = await recentLoginResult(tab);
  const base = { tabId: tab ? tab.id : null, url, host: hostOf(url), logins: [], target: captured ? target : null, recent };
  const reply = (fields) => ({ ...base, ...fields, message: fields.message || MESSAGES[fields.state] || "" });

  const status = await ask({ cmd: "status" });
  if (!status || !status.ok) {
    const code = (status && status.code) || "host_failed";
    return reply({ state: code, message: stateMessage(code, status) });
  }
  const vault = status.data && status.data.vault;
  if (vault === "locked") {
    loginOffers.clear(); createdLogins.clear();
    if (tab && chrome.storage?.session) await chrome.storage.session.remove(`login-result-${tab.id}`);
    return reply({ state: "vault_locked", recent: null });
  }
  if (vault !== "unlocked") {
    loginOffers.clear(); createdLogins.clear();
    if (tab && chrome.storage?.session) await chrome.storage.session.remove(`login-result-${tab.id}`);
    return reply({ state: "none_open", recent: null });
  }

  if (!tab || !url) return reply({ state: "no_page" });
  if (!isWebPage(url)) return reply({ state: "unsupported_page" });

  const answer = await ask({ cmd: "logins", url });
  if (!answer || !answer.ok || !answer.data || answer.data.type !== "logins") {
    const code = (answer && answer.code) || "host_failed";
    return reply({ state: code, message: stateMessage(code, answer) });
  }
  const logins = (answer.data.logins || []).map((login) => ({
    item: login.item,
    title: String(login.title || ""),
    username: String(login.username || ""),
    // Only a flag: the popup never gets a code or a seed.
    ...(login.has_totp === true ? { hasTotp: true } : {}),
  }));
  return reply({
    state: logins.length ? "list" : "empty",
    host: answer.data.host || base.host,
    origin: answer.data.origin || originOf(url),
    logins,
    signup: form?.signup === true,
    account: form?.account || "",
  });
}

async function pageOrigin(tabId) {
  try {
    const tab = await chrome.tabs.get(tabId);
    return tab && tab.url ? originOf(tab.url) : "";
  } catch (_) {
    return "";
  }
}

// Asks the app for one login, then fills it into the top frame of the tab.
// The reply has a code and a message, never a value.
async function fill(tabId, url, item, suppliedTarget, trustedGesture = false) {
  const target = await resolveLoginTarget(tabId, url, suppliedTarget);
  return boundLoginAction(target, async () => {
    const startOrigin = await pageOrigin(tabId);
    if (!startOrigin || startOrigin !== originOf(url)) {
      return { ok: false, code: "page_changed", message: MESSAGES.page_changed };
    }
    let tab;
    try {
      tab = await chrome.tabs.get(tabId);
    } catch (_) {
      return { ok: false, code: "page_changed", message: MESSAGES.page_changed };
    }

    const answer = await ask({ cmd: "fill", url: tab.url, item, ...(trustedGesture ? { trusted_gesture: true } : {}) });
    if (!answer || !answer.ok) {
      return { ok: false, code: (answer && answer.code) || "host_failed", message: messageOf(answer) };
    }
    const data = answer.data || {};
    let origin = typeof data.origin === "string" ? data.origin : "";
    let username = typeof data.username === "string" ? data.username : "";
    let password = typeof data.password === "string" ? data.password : "";
    answer.data = null;
    try {
      if (data.type !== "fill" || data.item !== item || !origin) {
        return { ok: false, code: "host_failed", message: MESSAGES.host_failed };
      }
      // The tab may have gone to another site while the owner check waited.
      if ((await pageOrigin(tabId)) !== origin) {
        return { ok: false, code: "page_changed", message: MESSAGES.page_changed };
      }
      const result = await targetCall(target, "fill", [origin, username, password]) || { ok: false, reason: "target" };
      if (result.reason === "target") return failure("page_changed", "The page or form changed. The password was not filled. Choose the account again.");
      if (result.reason === "origin") {
        return { ok: false, code: "page_changed", message: MESSAGES.page_changed };
      }
      if (!result.ok) {
        return { ok: false, code: "no_fields", message: MESSAGES.no_fields };
      }
      // Read back after the page's events: a password field that lost it is not filled.
      if (result.password && Number.isInteger(result.fields) && count(result.passwords) < result.fields) {
        return count(result.passwords)
          ? failure("partial", "Password filled. Confirmation not filled.")
          : failure("fill_failed", "The page did not keep the password. Check the form.");
      }
      return {
        ok: true,
        code: "ok",
        message: result.password
          ? (result.username ? "Username and password filled. Submit the form on the page." : "Password filled. Submit the form on the page.")
          : "Username filled. Continue on the page, then choose this account again for the password.",
        filled: { username: result.username === true, password: result.password === true },
      };
    } finally {
      data.username = "";
      data.password = "";
      username = "";
      password = "";
      origin = "";
    }

  });
}

function failure(code, message) {
  return { ok: false, code, message: message || MESSAGES[code] || MESSAGES.host_failed };
}

// The tab, when it is still on the origin of url.
async function tabOn(tabId, url) {
  const origin = originOf(url);
  if (!origin) return null;
  try {
    const tab = await chrome.tabs.get(tabId);
    return tab && tab.url && originOf(tab.url) === origin ? tab : null;
  } catch (_) {
    return null;
  }
}

// Runs readLogin in the top frame of the tab. null when the browser refused.
async function readPage(tabId, origin, includePassword) {
  try {
    const results = await chrome.scripting.executeScript({
      target: { tabId, frameIds: [0] },
      func: readLogin,
      args: [origin, includePassword],
    });
    return (results && results[0] && results[0].result) || null;
  } catch (_) {
    return null;
  }
}

const count = (value) => (Number.isInteger(value) && value > 0 ? value : 0);

// What the popup needs for "Save this login" and "New password": the typed
// username and whether a password was typed. Never the password.
async function peek(tabId, url, suppliedTarget, purpose = "login") {
  const target = await resolveLoginTarget(tabId, url, suppliedTarget);
  if (!target || target.failure) return targetFailure(target);
  const changed = "The page changed. Open Apassy again.";
  const tab = await tabOn(tabId, url);
  if (!tab) return failure("page_changed", changed);
  const page = await targetCall(target, "read", [false, purpose]);
  if (!page) return failure("fill_failed", READ_FAILED);
  if (!page.ok) return failure(["ambiguous_password", "password_confirmation"].includes(page.reason) ? page.reason : "page_changed");
  return {
    ok: true,
    code: "ok",
    message: "",
    username: typeof page.username === "string" ? page.username : "",
    hasPassword: page.hasPassword === true,
    passwordFields: count(page.passwordFields),
    newPasswordFields: count(page.newPasswordFields),
  };
}

// Reads the login that the owner typed on the page and asks Apassy to save
// it. The password goes from the page to the host only. The reply has a code
// and a message, never a value.
async function save(tabId, url, title, username, suppliedTarget, trustedGesture = false, pageAccount = undefined) {
  const target = await resolveLoginTarget(tabId, url, suppliedTarget);
  return boundLoginAction(target, async () => {
    const changed = "The page changed. Nothing was saved.";
    const tab = await tabOn(tabId, url);
    if (!tab) return failure("page_changed", changed);
    const page = await targetCall(target, "read", [true]);
    if (!page) return failure("fill_failed", READ_FAILED);
    let password = typeof page.password === "string" ? page.password : "";
    page.password = "";
    let request = null;
    try {
      if (!page.ok) return failure("page_changed", changed);
      if (pageAccount !== undefined && !sameAccount(page.username, pageAccount)) return failure("account_changed", ACCOUNT_CHANGED);
      if (!password) return failure("no_password");
      // The tab may have gone to another site while the page was read. The
      // password must not be saved for another site.
      const fresh = await tabOn(tabId, tab.url);
      if (!fresh || !(await targetCall(target, "read"))?.ok) return failure("page_changed", changed);
      request = { cmd: "save", url: fresh.url, title, username, password, ...(trustedGesture ? { trusted_gesture: true } : {}) };
      const answer = await ask(request);
      if (!answer || !answer.ok) {
        return failure((answer && answer.code) || "host_failed", ["timeout", "host_failed"].includes(answer?.code)
          ? "Apassy did not confirm the save. Check for this login in Apassy before trying again." : messageOf(answer));
      }
      const data = answer.data || {};
      if (data.type !== "saved" || !Number.isInteger(data.item)) return failure("host_failed");
      return { ok: true, code: "ok", message: "Saved.", item: data.item };
    } finally {
      password = "";
      if (request) request.password = "";
    }

  });
}

// Asks Apassy to make a new password and add the login, then fills it into
// each new password field of the page, as fill() does. The reply has a code
// and a message, never a value.
// With bindAccount (Use Strong Password), the page must still show the approved
// account when the password arrives. Every new-password field must be filled for a
// plain success; otherwise the reply says that the confirmation was not filled.
async function create(tabId, url, fields, suppliedTarget, trustedGesture = false, bindAccount = false, pageAccount = undefined) {
  const target = await resolveLoginTarget(tabId, url, suppliedTarget);
  return boundLoginAction(target, async () => {
    const tab = await tabOn(tabId, url);
    if (!tab) return failure("page_changed");
    if (!(await pageShows(target, pageAccount))) return failure("account_changed", ACCOUNT_CHANGED);
    const startOrigin = originOf(tab.url);

    const answer = await ask({ cmd: "create", url: tab.url, ...fields, ...(trustedGesture ? { trusted_gesture: true } : {}) });
    if (!answer || !answer.ok) {
      const code = (answer && answer.code) || "host_failed";
      if (code === "host_failed" || code === "timeout") return failure(code, MAYBE_CREATED);
      return failure(code, messageOf(answer));
    }
    const data = answer.data || {};
    let origin = typeof data.origin === "string" ? data.origin : "";
    let username = typeof data.username === "string" ? data.username : "";
    let password = typeof data.password === "string" ? data.password : "";
    answer.data = null;
    try {
      if (data.type !== "fill" || !Number.isInteger(data.item) || !origin || !password) {
        return failure("host_failed", CREATED_BUT.host_failed);
      }
      const item = data.item;
      const failed = (code) => ({ ...failure(code, CREATED_BUT[code]), item });
      // The tab may have gone to another site while the owner check waited.
      if (origin !== startOrigin || (await pageOrigin(tabId)) !== origin) return failed("page_changed");
      const result = await targetCall(target, "fill", [origin, username, password, "new", bindAccount]) || { ok: false, reason: "target" };
      if (result.reason === "target") return failed("page_changed");
      if (result.reason === "origin") return failed("page_changed");
      if (result.reason === "account_changed") return failed("account_changed");
      if (result.reason === "rules_changed") return failed("rules_changed");
      if (!result.ok || !result.password) return failed("no_fields");
      // Read back after the page's events: every new-password field must hold it.
      if (Number.isInteger(result.fields) && count(result.passwords) < result.fields) return failed(count(result.passwords) ? "partial" : "fill_failed");
      return {
        ok: true,
        code: "ok",
        message: CREATED,
        item,
        filled: { username: result.username === true, passwords: count(result.passwords) },
      };
    } finally {
      data.username = "";
      data.password = "";
      username = "";
      password = "";
      origin = "";
    }

  });
}

// Asks Apassy for the one-time code of a login, then fills it into the
// one-time-code field of the top frame, as fill() does with a password. The
// reply has a code and a message, never the one-time code.
async function fillCode(tabId, url, item, trustedGesture = false) {
  const tab = await tabOn(tabId, url);
  if (!tab) return failure("page_changed", CODE_PAGE_CHANGED);
  const startOrigin = originOf(tab.url);

  const answer = await ask({ cmd: "fill_code", url: tab.url, item, ...(trustedGesture ? { trusted_gesture: true } : {}) });
  if (!answer || !answer.ok) {
    return failure((answer && answer.code) || "host_failed", messageOf(answer));
  }
  const data = answer.data || {};
  let code = typeof data.code === "string" ? data.code : "";
  answer.data = null;
  try {
    if (data.type !== "code" || data.item !== item || data.origin !== startOrigin || !/^[0-9]{6,8}$/.test(code)) {
      return failure("host_failed");
    }
    // The tab may have gone to another site while the owner check waited.
    if ((await pageOrigin(tabId)) !== startOrigin) return failure("page_changed", CODE_PAGE_CHANGED);
    let results;
    try {
      results = await chrome.scripting.executeScript({
        target: { tabId, frameIds: [0] },
        func: fillOneTimeCode,
        args: [startOrigin, code],
      });
    } catch (_) {
      return failure("fill_failed");
    }
    const result = (results && results[0] && results[0].result) || {};
    if (result.reason === "origin") return failure("page_changed", CODE_PAGE_CHANGED);
    if (!result.ok) return failure("no_code_field");
    return { ok: true, code: "ok", message: "Code filled.", filled: { fields: count(result.fields) } };
  } finally {
    data.code = "";
    code = "";
  }
}

// Runs in the top frame (chrome.scripting.executeScript sends only the source
// of this function, so it uses nothing from outside its body). It fills a
// one-time code into visible text fields marked autocomplete="one-time-code":
// the first one that takes the whole code, or else a row of one-character
// fields that starts at the marked field (a code split into digits). Nothing
// else: no password field, no guess, no pasteboard. It returns a count, never
// the code.
function fillOneTimeCode(origin, code, agentFill = false) {
  const result = { ok: false, reason: "no_fields", fields: 0 };
  if (location.origin !== origin || (agentFill && !document.hasFocus())) {
    result.reason = "origin";
    return result;
  }
  if (typeof code !== "string" || !/^[0-9]{6,8}$/.test(code)) {
    result.reason = "code";
    return result;
  }
  const TYPES = ["text", "tel", "number"];
  const valueSetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;

  function allInputs(root, out) {
    for (const el of root.querySelectorAll("*")) {
      if (el instanceof HTMLInputElement) out.push(el);
      if (el.shadowRoot) allInputs(el.shadowRoot, out);
    }
    return out;
  }

  function usable(el) {
    if (el.disabled || el.readOnly || !TYPES.includes(el.type)) return false;
    if (typeof el.checkVisibility === "function" &&
        !el.checkVisibility({ visibilityProperty: true })) return false;
    const box = el.getBoundingClientRect();
    return box.width > 0 && box.height > 0;
  }

  const marked = (el) => (el.getAttribute("autocomplete") || "").toLowerCase().split(/\s+/).includes("one-time-code");

  function put(el, value) {
    el.focus();
    valueSetter.call(el, value);
    el.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
    el.dispatchEvent(new Event("change", { bubbles: true, composed: true }));
  }

  const inputs = allInputs(document, []).filter(usable);
  const otp = inputs.filter(marked);
  let targets = [];
  const whole = otp.find((el) => el.maxLength < 0 || el.maxLength >= code.length);
  if (whole) {
    targets = [whole];
  } else if (otp.length) {
    // The split fields: one character each, in the same form (or the same
    // group of fields), one after the other from the first marked field.
    const first = otp[0];
    const group = first.form || first.closest("fieldset, [role=group]") || first.parentElement;
    const row = [];
    for (const el of inputs.slice(inputs.indexOf(first))) {
      if (el.maxLength !== 1) break;
      if (first.form ? el.form !== first.form : !(group && group.contains(el))) break;
      row.push(el);
      if (row.length === code.length) break;
    }
    if (row.length === code.length) targets = row;
  }
  if (targets.length === 1) {
    put(targets[0], code);
  } else {
    targets.forEach((el, i) => put(el, code[i]));
  }
  code = "";
  if (targets.length) {
    result.ok = true;
    result.reason = "";
    result.fields = targets.length;
  }
  return result;
}

const bytes = (text) => new TextEncoder().encode(text).length;

// A title or a username for a new login: 1 to max bytes after trim.
function field(value, max) {
  if (typeof value !== "string") return null;
  const text = value.trim();
  return text && bytes(text) <= max ? text : null;
}

async function popupIsOpen() {
  try {
    const contexts = await chrome.runtime.getContexts({
      documentUrls: [chrome.runtime.getURL("popup.html")],
    });
    return contexts.length > 0;
  } catch (_) {
    return false;
  }
}

let badgeTimer = null;

// The popup closes when the owner check takes the focus. A failure then shows
// on the toolbar button for a short time.
async function showFailure(message) {
  clearTimeout(badgeTimer);
  await chrome.action.setBadgeBackgroundColor({ color: "#d93025" });
  await chrome.action.setBadgeText({ text: "!" });
  await chrome.action.setTitle({ title: `Apassy: ${message}` });
  badgeTimer = setTimeout(clearFailure, BADGE_CLEAR_MS);
}

async function clearFailure() {
  clearTimeout(badgeTimer);
  badgeTimer = null;
  await chrome.action.setBadgeText({ text: "" });
  await chrome.action.setTitle({ title: "Apassy" });
}

// Runs an action that waits for the owner check. When it fails while the
// popup is closed, the toolbar button shows it.
async function withBadge(action) {
  await clearFailure();
  const result = await action();
  if (!result.ok && !(await popupIsOpen())) await showFailure(result.message);
  return result;
}

// The account that the popup showed for the page: absent, or a string of at most 1 KiB.
const shownAccount = (message) => message.pageAccount === undefined ||
  (typeof message.pageAccount === "string" && bytes(message.pageAccount) <= 1024);

// The one entry point for the popup.
async function handleMessage(message) {
  const bad = () => ({ ok: false, code: "bad_request", message: MESSAGES.bad_request });
  const onPage = message && Number.isInteger(message.tabId) && typeof message.url === "string";
  switch (message && message.type) {
    case "bypass_status":
    case "bypass_end":
      return ask({ cmd: message.type });
    case "bypass_request":
      if (!["once", "five_minutes"].includes(message.scope)) return bad();
      return requestDebuggingBypass(message.scope);
    case "state":
      return state();
    case "fill": {
      if (!onPage || !Number.isInteger(message.item)) return bad();
      return withBadge(() => fill(message.tabId, message.url, message.item, message.target, message.trustedGesture === true));
    }
    case "peek": {
      if (!onPage || (message.purpose !== undefined && !["login", "update"].includes(message.purpose))) return bad();
      return peek(message.tabId, message.url, message.target, message.purpose);
    }
    case "save": {
      const title = field(message && message.title, 128);
      const username = field(message && message.username, 1024);
      if (!onPage || !title || !username || !shownAccount(message)) return bad();
      return withBadge(() => save(message.tabId, message.url, title, username, message.target, message.trustedGesture === true, message.pageAccount));
    }
    case "create": {
      const title = field(message && message.title, 128);
      const username = field(message && message.username, 1024);
      const { length, symbols } = message || {};
      if (!onPage || !title || !username || typeof symbols !== "boolean" || !shownAccount(message) ||
          !Number.isInteger(length) || length < NEW_LENGTH.min || length > NEW_LENGTH.max) {
        return bad();
      }
      return withBadge(() => create(message.tabId, message.url, { title, username, length, symbols }, message.target,
        message.trustedGesture === true, false, message.pageAccount));
    }
    case "create_strong": {
      // "Use Strong Password" on a sign-up form: the same create as the field panel, for
      // the account that the popup showed.
      if (!onPage || typeof message.pageAccount !== "string" || !shownAccount(message)) return bad();
      const target = await resolveLoginTarget(message.tabId, message.url, message.target);
      if (!target || target.failure) return targetFailure(target);
      return createStrong(target, message.trustedGesture === true, message.pageAccount);
    }
    case "fill_code": {
      if (!onPage || !Number.isInteger(message.item)) return bad();
      return withBadge(() => fillCode(message.tabId, message.url, message.item, message.trustedGesture === true));
    }
    case "update": {
      if (!onPage || !Number.isInteger(message.item) || typeof message.username !== "string" || bytes(message.username) > 1024) return bad();
      const target = await resolveLoginTarget(message.tabId, message.url, message.target);
      return withBadge(() => updateLogin(message.tabId, message.url, message.item, message.username, target, message.trustedGesture === true));
    }
    case "login_access_state": {
      await loginAccessWrites;
      const tab = await targetTab();
      const prefs = await loginPreferences();
      return { ok: true, url: tab?.url || "", on: prefs.enabled,
        broad: await chrome.permissions.contains({ origins: LOGIN_ORIGINS }),
        siteOff: Boolean(tab && loginMatch(tab.url) && prefs.excluded.includes(new URL(tab.url).hostname)) };
    }
    case "login_access":
      if (typeof message.on !== "boolean") return bad();
      return loginAccessChange(message.url, message.on);
    case "login_site": {
      const tab = await targetTab();
      if (typeof message.on !== "boolean" || !tab || originOf(tab.url) !== originOf(message.url)) return bad();
      return loginSiteChange(tab.url, message.on);
    }
    case "passkeys_state":
      return passkeyState();
    case "passkey_notice":
      return lastPasskeyNotice();
    case "passkeys": {
      if (typeof message.on !== "boolean") return bad();
      return message.on ? turnOnPasskeys() : turnOffPasskeys();
    }
    case "show": {
      const answer = await ask({ cmd: "show" });
      return { ok: Boolean(answer && answer.ok), code: (answer && answer.code) || "host_failed", message: messageOf(answer) };
    }
    default:
      return { ok: false, code: "bad_request", message: MESSAGES.bad_request };
  }
}

// --- Passkeys ----------------------------------------------------------------
//
// Flow: passkey-page.js (MAIN) -> passkey-bridge.js (ISOLATED) -> a runtime
// port "apassy-passkey" -> this worker -> one native port per request -> the
// host -> the app, which asks the owner (Touch ID or passphrase) and signs.
//
// What the page sends is untrusted. The origin comes from port.sender.origin
// (the browser fills it in), bound to the tab, frame 0, and the document of
// that same port. The answer goes back only through that port, after a check
// that it is still open and the tab still shows the origin.
//
// Before the app shows its owner check, a request that Apassy cannot serve goes
// back to the browser ("fallback"): an option that Apassy does not support, no
// app, a locked vault, no passkey for the site. After that, a failure is a
// DOMException for the page, never a second try. Nothing here logs a request,
// an answer, a signature, or a key; a request lives in memory only.

const PASSKEY_PORT = "apassy-passkey";
// https sites, and localhost for a local test site: optional_host_permissions
// of the manifest, granted only from the popup.
const PASSKEY_ORIGINS = chrome.runtime.getManifest().optional_host_permissions || [];
const PASSKEY_SCRIPTS = [
  { id: "apassy-passkey-page", js: ["passkey-page.js"], world: "MAIN" },
  { id: "apassy-passkey-bridge", js: ["passkey-bridge.js"], world: "ISOLATED" },
];
// The page script waits 1.5 s for the bridge; the bridge sends the request at once.
const PASSKEY_FIRST_MESSAGE_MS = 10 * 1000;
const PASSKEY_TIMEOUT = { min: 30 * 1000, max: 180 * 1000, standard: 120 * 1000 };
// A request of the page: a large blob write of 64 KiB is about 86 KiB of
// base64url.
const PASSKEY_MAX_MESSAGE = 128 * 1024;
// The host takes a request of at most 64 KiB (browser-v1 section 1), less room
// for the fields that this worker adds later (bypass_nonce). A larger request,
// a large blob write of more than about 46 KiB, stays with the browser.
const PASSKEY_MAX_WIRE = 63 * 1024;
// The sign-in extensions that Apassy serves: prf (WebAuthn level 3) and
// largeBlob.
const PASSKEY_MAX_PRF_INPUT = 1024;
const PASSKEY_MAX_PRF_CREDENTIALS = 256;
const PASSKEY_PRF_OUTPUT = 32;
const PASSKEY_MAX_BLOB = 64 * 1024;
// Answers of the app that come before any owner check.
// Protocol errors occur before owner approval. Older apps return these for the
// new commands, so their native browser passkeys must remain usable.
const PASSKEY_FALLBACK_CODES = ["not_running", "none_open", "vault_locked", "no_match", "unsupported", "bad_request", "bad_version"];
const PASSKEY_NOT_DELIVERED = "The passkey is in Apassy, but the page did not get it. Look for it in Apassy before you try again.";
// How long a "turn on" waits for the permission prompt of the popup.
const PASSKEY_INTENT_MS = 2 * 60 * 1000;

// Why a request went back to the browser, for the owner. Not for no_match: a
// site without an Apassy passkey uses the passkeys of the browser, as it should.
// Not for a request that Apassy cannot serve (bad_request, an option it lacks).
const PASSKEY_NOTICES = {
  host_missing: "Apassy isn't connected, so the browser handled this passkey.",
  not_running: "Apassy wasn't open, so the browser handled this passkey.",
  none_open: "No vault was open, so the browser handled this passkey.",
  vault_locked: "Apassy was locked, so the browser handled this passkey.",
  bad_version: "Apassy needs an update, so the browser handled this passkey.",
};
// The popup shows the last notice for this long.
const PASSKEY_NOTICE_MS = 5 * 60 * 1000;
const PASSKEY_NOTICE_KEY = "passkeyNotices";

const FALLBACK = Object.freeze({ kind: "fallback" });
const NOT_ALLOWED = Object.freeze({ kind: "error", name: "NotAllowedError" });
const INVALID_STATE = Object.freeze({ kind: "error", name: "InvalidStateError" });

// --- telling the owner about a fallback ---

// Session storage outlives a restart of this worker, not of the browser. The
// notices are reasons only: no site, no request.
let passkeyNoticeMemory = {};

async function readPasskeyNotices() {
  try {
    if (chrome.storage?.session) {
      const stored = (await chrome.storage.session.get(PASSKEY_NOTICE_KEY))[PASSKEY_NOTICE_KEY];
      return isRecord(stored) ? stored : {};
    }
  } catch (_) { /* memory below */ }
  return passkeyNoticeMemory;
}

async function writePasskeyNotices(notices) {
  try {
    if (chrome.storage?.session) {
      await chrome.storage.session.set({ [PASSKEY_NOTICE_KEY]: notices });
      return;
    }
  } catch (_) { /* memory below */ }
  passkeyNoticeMemory = notices;
}

// The toolbar button tells it once per reason in a browser session; the popup
// shows the last one.
async function noticePasskeyFallback(reason, text) {
  if (!reason || !text) return;
  const notices = await readPasskeyNotices();
  const shown = Array.isArray(notices.shown) ? notices.shown : [];
  const first = !shown.includes(reason);
  await writePasskeyNotices({
    shown: first ? [...shown, reason].slice(-16) : shown,
    last: { text, at: Date.now() },
  });
  if (first && !(await popupIsOpen())) await showFailure(text);
}

// The notice of an app answer that sent the request to the browser, or "".
function passkeyNoticeOf(answer) {
  if (!answer || answer.ok !== false) return "";
  if (answer.code === "unsupported") return answer.message ? messageOf(answer) : "";
  return PASSKEY_NOTICES[answer.code] || "";
}

async function lastPasskeyNotice() {
  const last = (await readPasskeyNotices()).last;
  const fresh = isRecord(last) && typeof last.text === "string" && Number.isFinite(last.at) &&
    Date.now() - last.at < PASSKEY_NOTICE_MS;
  return { ok: true, code: "ok", message: fresh ? last.text : "" };
}

// --- turning passkeys on and off ---
//
// The authority is the switch in chrome.storage.local: { on, generation }. Each
// turn on or off writes a new generation before anything else changes, so a
// bridge that a page kept from before (content scripts stay in open tabs after
// they are unregistered) is refused when it asks: a request needs the switch on,
// at the generation that its port saw, with the scripts still registered and the
// origin still granted. The switch survives restarts of this worker. A missing
// switch (an install from before it) follows the registered scripts once; a
// switch that cannot be read refuses.

let passkeyIntent = 0;
const PASSKEY_SWITCH = "passkeySwitch";
// Every open passkey request, started or not, so that turning off ends each one.
const passkeySessions = new Set();
// Writes of the switch, one after the other.
let passkeySwitchWrite = Promise.resolve();
// In this worker: a count of turns on and off (taken when a write begins, before
// anything is awaited), and of those not yet stored. A request goes to the app
// only when no write was pending at its last read of the switch and none began
// since (passkeySwitchSteady).
let passkeySwitchEpoch = 0;
let passkeySwitchPending = 0;

function validPasskeySwitch(value) {
  return Boolean(value) && typeof value.on === "boolean" &&
    Number.isSafeInteger(value.generation) && value.generation >= 0;
}

async function readPasskeySwitch() {
  let stored;
  try {
    stored = (await chrome.storage.local.get(PASSKEY_SWITCH))[PASSKEY_SWITCH];
  } catch (_) {
    return { on: false, generation: -1 };
  }
  if (validPasskeySwitch(stored)) return stored;
  if (stored !== undefined) return { on: false, generation: -1 };
  const on = await migratedPasskeySwitch();
  // A read that kept failing stores nothing: this request is refused, and the
  // next read tries the migration again.
  if (on === null) return { on: false, generation: -1 };
  return writePasskeySwitch(on, true);
}

// The switch of an install from before it: on when both scripts are registered
// and an origin is granted. Only answers of the browser count: a failed read is
// tried again a few times, and null when it still fails, never "off".
const PASSKEY_MIGRATION_TRIES = 3;
const PASSKEY_MIGRATION_RETRY_MS = 200;

async function migratedPasskeySwitch() {
  for (let attempt = 1; ; attempt += 1) {
    try {
      const scripts = await chrome.scripting.getRegisteredContentScripts({ ids: PASSKEY_SCRIPTS.map((script) => script.id) });
      if (!Array.isArray(scripts)) throw new Error("no list of scripts");
      let granted = false;
      for (const origin of PASSKEY_ORIGINS) {
        if (await chrome.permissions.contains({ origins: [origin] })) granted = true;
      }
      return scripts.length === PASSKEY_SCRIPTS.length && granted;
    } catch (_) {
      if (attempt >= PASSKEY_MIGRATION_TRIES) return null;
      await new Promise((resolve) => setTimeout(resolve, PASSKEY_MIGRATION_RETRY_MS * attempt));
    }
  }
}

// A new generation of the switch. `ifMissing`: only when no switch is stored yet
// (the first read after an update). A failed write refuses, also for "on".
function writePasskeySwitch(on, ifMissing = false) {
  if (!ifMissing) {
    passkeySwitchEpoch += 1;
    passkeySwitchPending += 1;
  }
  const write = passkeySwitchWrite.then(async () => {
    const stored = (await chrome.storage.local.get(PASSKEY_SWITCH))[PASSKEY_SWITCH];
    if (ifMissing && stored !== undefined) {
      return validPasskeySwitch(stored) ? stored : { on: false, generation: -1 };
    }
    const generation = validPasskeySwitch(stored) ? stored.generation + 1 : 1;
    const next = { on, generation };
    await chrome.storage.local.set({ [PASSKEY_SWITCH]: next });
    return next;
  });
  passkeySwitchWrite = write.catch(() => {});
  if (!ifMissing) passkeySwitchWrite.then(() => { passkeySwitchPending -= 1; });
  return write.catch(() => ({ on: false, generation: -1 }));
}

// True while the request of `session` may go on: both scripts are registered,
// the browser still grants the origin of the page, and the switch is on at the
// generation that its port saw. The switch is read last, after the other
// checks have awaited, so a turn off during them is seen. A caller that sends
// to the app must also check passkeySwitchSteady(session) with nothing awaited
// between that check and the send.
async function passkeyRequestAllowed(session) {
  session.switchEpoch = null;
  if ((await registeredPasskeyScripts()).length !== PASSKEY_SCRIPTS.length) return false;
  // passkeyOrigin allows secure origins and the local development origin: each has its
  // own optional host permission.
  const origin = session.peer && session.peer.origin;
  if (typeof origin !== "string") return false;
  const needed = origin.startsWith("https:" + "//") ? "https://*/*" : "http://localhost/*";
  if (!(await grantedPasskeyOrigins()).includes(needed)) return false;
  // A write that began before this read may not be stored yet: refuse.
  if (passkeySwitchPending !== 0) return false;
  const epoch = passkeySwitchEpoch;
  const state = await readPasskeySwitch();
  if (!state.on || state.generation !== session.generation) return false;
  if (passkeySwitchPending !== 0 || passkeySwitchEpoch !== epoch) return false;
  session.switchEpoch = epoch;
  return true;
}

// Synchronous: no turn on or off began since the last passkeyRequestAllowed of
// `session` said yes.
function passkeySwitchSteady(session) {
  return session.switchEpoch !== null && session.switchEpoch !== undefined &&
    passkeySwitchPending === 0 && passkeySwitchEpoch === session.switchEpoch;
}

async function grantedPasskeyOrigins() {
  const granted = [];
  for (const origin of PASSKEY_ORIGINS) {
    try {
      if (await chrome.permissions.contains({ origins: [origin] })) granted.push(origin);
    } catch (_) { /* not granted */ }
  }
  return granted;
}

async function registeredPasskeyScripts() {
  try {
    return await chrome.scripting.getRegisteredContentScripts({ ids: PASSKEY_SCRIPTS.map((script) => script.id) });
  } catch (_) {
    return [];
  }
}

// True only when the browser answers that neither passkey script is
// registered. A failed read is not taken as absent.
async function passkeyScriptsAbsent() {
  try {
    const left = await chrome.scripting.getRegisteredContentScripts({ ids: PASSKEY_SCRIPTS.map((script) => script.id) });
    return Array.isArray(left) && left.length === 0;
  } catch (_) {
    return false;
  }
}

async function unregisterPasskeyScripts() {
  const ids = (await registeredPasskeyScripts()).map((script) => script.id);
  if (ids.length) await chrome.scripting.unregisterContentScripts({ ids });
}

// Both scripts run at document_start in the top frame only, for the granted
// origins only.
async function registerPasskeyScripts(matches) {
  await unregisterPasskeyScripts();
  await chrome.scripting.registerContentScripts(PASSKEY_SCRIPTS.map((script) => ({
    ...script,
    matches,
    runAt: "document_start",
    allFrames: false,
    matchOriginAsFallback: false,
    persistAcrossSessions: true,
  })));
}

async function passkeyState() {
  const state = await readPasskeySwitch();
  const scripts = await registeredPasskeyScripts();
  const granted = await grantedPasskeyOrigins();
  return { ok: true, code: "ok", message: "", on: state.on && scripts.length === PASSKEY_SCRIPTS.length && granted.length > 0 };
}

// The popup asks the browser for the permission (a click of the owner), and
// sends this before and after. Before, it only notes the wish, so that the
// grant turns passkeys on even when the prompt closed the popup.
async function turnOnPasskeys() {
  const granted = await grantedPasskeyOrigins();
  if (!granted.length) {
    passkeyIntent = Date.now();
    return { ok: true, code: "ok", message: "", on: false };
  }
  passkeyIntent = 0;
  // A failed turn on turns off again; `on` says whether that turn off landed.
  try {
    await registerPasskeyScripts(granted);
  } catch (_) {
    const off = await turnOffPasskeys();
    return { ok: false, code: "fill_failed", message: "Apassy could not turn on passkeys in this browser.", on: off.on };
  }
  // The scripts first, then the switch: a request between the two is refused.
  if (!(await writePasskeySwitch(true)).on) {
    const off = await turnOffPasskeys();
    return { ok: false, code: "fill_failed", message: "Apassy could not turn on passkeys in this browser.", on: off.on };
  }
  return passkeyState();
}

// The switch goes off first, so a request that comes while the scripts are
// unregistered, or when unregistering fails, is already refused. Either one
// is enough: a stored off (a valid new generation) refuses every request, and
// so do absent scripts. When neither landed, passkeys may still serve pages:
// the answer says so (ok false, on true). The open requests end either way.
async function turnOffPasskeys() {
  passkeyIntent = 0;
  const stored = validPasskeySwitch(await writePasskeySwitch(false));
  try {
    await unregisterPasskeyScripts();
  } catch (_) { /* checked below */ }
  const scriptsGone = await passkeyScriptsAbsent();
  for (const session of [...passkeySessions]) endPasskey(session, NOT_ALLOWED);
  if (!stored && !scriptsGone) {
    return { ok: false, code: "fill_failed", message: "Apassy could not turn off passkeys in this browser.", on: true };
  }
  return { ok: true, code: "ok", message: "", on: false };
}

chrome.permissions.onAdded.addListener(() => {
  if (passkeyIntent && Date.now() - passkeyIntent < PASSKEY_INTENT_MS) turnOnPasskeys().catch(() => {});
});

// The granted passkey origins, or null when the browser could not answer.
async function grantedPasskeyOriginsOrNull() {
  const granted = [];
  for (const origin of PASSKEY_ORIGINS) {
    try {
      if (await chrome.permissions.contains({ origins: [origin] })) granted.push(origin);
    } catch (_) {
      return null;
    }
  }
  return granted;
}

// The owner removed the site access in the browser: follow it. A failed read
// changes nothing: the browser runs no script on a site without access anyway,
// and "off" is stored only from an answer of the browser.
chrome.permissions.onRemoved.addListener(async () => {
  if (!(await registeredPasskeyScripts()).length) return;
  const granted = await grantedPasskeyOriginsOrNull();
  if (granted === null) return;
  if (granted.length) await registerPasskeyScripts(granted).catch(() => {});
  else await turnOffPasskeys();
});

// --- bytes ---

function standardBase64(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  }
  return btoa(binary);
}

const base64url = (bytes) => standardBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

function decodeBinary(binary) {
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

// Canonical base64url (no padding) of min..max bytes, else null.
function fromBase64url(text, min, max) {
  if (typeof text !== "string" || text.length > 2 * PASSKEY_MAX_MESSAGE ||
      !/^[A-Za-z0-9_-]*$/.test(text) || text.length % 4 === 1) return null;
  let bytes;
  try {
    bytes = decodeBinary(atob(text.replace(/-/g, "+").replace(/_/g, "/")));
  } catch (_) {
    return null;
  }
  if (bytes.length < min || bytes.length > max || base64url(bytes) !== text) return null;
  return bytes;
}

// Canonical standard base64 with padding (the wire) of min..max bytes, else null.
function fromStandardBase64(text, min, max) {
  if (typeof text !== "string" || text.length > 4 * 1024 * 1024 || text.length % 4 !== 0 ||
      !/^[A-Za-z0-9+/]*={0,2}$/.test(text)) return null;
  let bytes;
  try {
    bytes = decodeBinary(atob(text));
  } catch (_) {
    return null;
  }
  if (bytes.length < min || bytes.length > max || standardBase64(bytes) !== text) return null;
  return bytes;
}

const sameBytes = (a, b) => a.length === b.length && a.every((byte, i) => byte === b[i]);

function containsBytes(haystack, needle) {
  outer: for (let i = 0; i + needle.length <= haystack.length; i += 1) {
    for (let j = 0; j < needle.length; j += 1) {
      if (haystack[i + j] !== needle[j]) continue outer;
    }
    return true;
  }
  return false;
}

async function sha256(text) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));
}

// --- the sender ---

// An https origin, or an http origin of the host localhost (a local test
// site), with any port. Never
// an opaque origin, never from the page.
function passkeyOrigin(value) {
  if (typeof value !== "string" || value === "null") return null;
  let url;
  try {
    url = new URL(value);
  } catch (_) {
    return null;
  }
  if (url.origin !== value) return null;
  if (url.protocol === "https:") return url;
  if (url.protocol === "http:" && url.hostname === "localhost") return url;
  return null;
}

// What the browser says about the bridge that opened the port. null when it
// is not the active top-level document of a tab of a secure origin.
function passkeyPeer(sender) {
  if (!sender || sender.id !== chrome.runtime.id) return null;
  const tab = sender.tab;
  if (!tab || !Number.isInteger(tab.id) || tab.id < 0) return null;
  if (sender.frameId !== 0 || typeof sender.documentId !== "string" || !sender.documentId) return null;
  if (sender.documentLifecycle !== "active") return null;
  const url = passkeyOrigin(sender.origin);
  if (!url) return null;
  const origin = url.origin;
  if (typeof sender.url !== "string" || originOf(sender.url) !== origin) return null;
  if (typeof tab.url === "string" && tab.url && originOf(tab.url) !== origin) return null;
  return { tabId: tab.id, documentId: sender.documentId, origin, hostname: url.hostname };
}

// The quick RP ID check: lower-case ASCII host name, not an IP address, not
// one label (but localhost for a local test site), and the host of the origin
// is the RP ID or under it. The app checks it again with the public suffix
// list. Fails here go to the browser, which does its own checks.
function passkeyRpId(hostname, claimed) {
  const rpId = claimed === undefined ? hostname : claimed;
  if (typeof rpId !== "string" || rpId.length < 1 || rpId.length > 253) return null;
  if (rpId === "localhost") return hostname === "localhost" ? rpId : null;
  const labels = rpId.split(".");
  if (labels.length < 2) return null;
  if (!labels.every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) return null;
  if (/^[0-9]+$/.test(labels[labels.length - 1])) return null;
  if (hostname !== rpId && !hostname.endsWith(`.${rpId}`)) return null;
  return rpId;
}

// --- the request ---

const isRecord = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
const onlyKeys = (object, allowed) => Object.keys(object).every((key) => allowed.includes(key));
const textOf = (value, max) => (typeof value === "string" && bytes(value) <= max ? value : null);

// Text from the page for the owner check of the app: no control, format
// (bidirectional, zero-width), or lone surrogate character, one line, bounded.
// The app shows it as untrusted text and filters it again.
function cleanText(value, maxChars) {
  const text = value.normalize("NFC")
    .replace(/[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}ᅟᅠㅤﾠ]/gu, " ")
    .replace(/\s+/g, " ")
    .trim();
  return [...text].slice(0, maxChars).join("");
}

function credentialIds(list) {
  if (list === undefined) return [];
  if (!Array.isArray(list) || list.length > 64) return null;
  const ids = [];
  for (const item of list) {
    if (!isRecord(item) || !onlyKeys(item, ["type", "id"]) || typeof item.type !== "string") return null;
    const id = fromBase64url(item.id, 1, 1023);
    if (!id) return null;
    // Another credential type is skipped, as WebAuthn says.
    if (item.type === "public-key") ids.push(id);
  }
  return ids;
}

function timeoutOf(value) {
  if (value === undefined) return PASSKEY_TIMEOUT.standard;
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0) return null;
  return Math.min(PASSKEY_TIMEOUT.max, Math.max(PASSKEY_TIMEOUT.min, Math.round(value)));
}

// Hints that ask for a security key or another phone go to the browser.
function hintsOk(hints) {
  if (hints === undefined) return true;
  if (!Array.isArray(hints) || hints.length > 8 || !hints.every((hint) => textOf(hint, 64) !== null)) return false;
  return hints.length === 0 || hints[0] === "client-device";
}

function extensionsOk(extensions, allowed) {
  if (extensions === undefined) return true;
  return isRecord(extensions) && onlyKeys(extensions, allowed) &&
    Object.values(extensions).every((value) => typeof value === "boolean");
}

// PRF inputs {first, second?}: base64url of 0 to 1024 bytes each (WebAuthn sets
// no minimum).
function prfValues(value) {
  if (!isRecord(value) || !onlyKeys(value, ["first", "second"])) return null;
  const first = fromBase64url(value.first, 0, PASSKEY_MAX_PRF_INPUT);
  if (!first) return null;
  if (value.second === undefined) return { first };
  const second = fromBase64url(value.second, 0, PASSKEY_MAX_PRF_INPUT);
  return second ? { first, second } : null;
}

// The prf and largeBlob inputs of a get, as passkey-page.js sends them
// (WebAuthn level 3 JSON). { prf, largeBlob } (each null when absent), or null
// when Apassy does not serve them: the browser then does the request, with its
// own errors for a malformed one.
//   prf: { eval: {first, second?} | null, byCredential: Map(base64url id -> {first, second?}) }
//   largeBlob: { read: true } | { write: bytes }
function getExtensions(extensions, allowed) {
  const out = { prf: null, largeBlob: null };
  if (extensions === undefined) return out;
  if (!isRecord(extensions) || !onlyKeys(extensions, ["prf", "largeBlob"])) return null;
  if (extensions.prf !== undefined) {
    const prf = extensions.prf;
    if (!isRecord(prf) || !onlyKeys(prf, ["eval", "evalByCredential"])) return null;
    const inputs = { eval: null, byCredential: new Map() };
    if (prf.eval !== undefined) {
      inputs.eval = prfValues(prf.eval);
      if (!inputs.eval) return null;
    }
    if (prf.evalByCredential !== undefined) {
      if (!isRecord(prf.evalByCredential)) return null;
      const keys = Object.keys(prf.evalByCredential);
      if (keys.length > PASSKEY_MAX_PRF_CREDENTIALS) return null;
      for (const key of keys) {
        // WebAuthn: each key is the canonical base64url ID of a credential of
        // the allow list (an entry without an allow list is an error).
        const id = fromBase64url(key, 1, 1023);
        const values = prfValues(prf.evalByCredential[key]);
        if (!id || !values || !allowed.some((item) => sameBytes(item, id))) return null;
        inputs.byCredential.set(key, values);
      }
    }
    if (inputs.eval || inputs.byCredential.size) out.prf = inputs;
  }
  if (extensions.largeBlob !== undefined) {
    const largeBlob = extensions.largeBlob;
    if (!isRecord(largeBlob)) return null;
    if (onlyKeys(largeBlob, ["read"]) && largeBlob.read === true) {
      out.largeBlob = { read: true };
    } else if (onlyKeys(largeBlob, ["write"]) && Object.hasOwn(largeBlob, "write") && allowed.length === 1) {
      // WebAuthn: a write names exactly one credential in the allow list. An
      // empty write goes to the app, which answers written: false.
      const blob = fromBase64url(largeBlob.write, 0, PASSKEY_MAX_BLOB);
      if (!blob) return null;
      out.largeBlob = { write: blob };
    } else {
      return null;
    }
  }
  return out;
}

const USER_VERIFICATION = ["required", "preferred", "discouraged"];

// The request of the bridge: { op, options, mediation? }, options as JSON with
// base64url bytes (passkey-page.js). The parsed request, or null when Apassy
// does not serve it (the browser then does).
function parsePasskeyRequest(message, peer) {
  if (!isRecord(message) || !onlyKeys(message, ["op", "options", "mediation", "trustedGesture"])) return null;
  let size;
  try {
    size = JSON.stringify(message).length;
  } catch (_) {
    return null;
  }
  if (size > PASSKEY_MAX_MESSAGE) return null;
  const { op, options: o, mediation } = message;
  if (mediation !== undefined && mediation !== "optional" && mediation !== "required") return null;
  if (!isRecord(o)) return null;
  const challenge = fromBase64url(o.challenge, 16, 1024);
  const timeout = timeoutOf(o.timeout);
  if (!challenge || timeout === null || !hintsOk(o.hints)) return null;

  if (op === "get") {
    if (!onlyKeys(o, ["challenge", "timeout", "rpId", "allowCredentials", "userVerification", "hints", "extensions"])) return null;
    if (o.userVerification !== undefined && !USER_VERIFICATION.includes(o.userVerification)) return null;
    const rpId = passkeyRpId(peer.hostname, o.rpId);
    const allowed = credentialIds(o.allowCredentials);
    if (!rpId || !allowed) return null;
    const extensions = getExtensions(o.extensions, allowed);
    if (!extensions) return null;
    return { op, rpId, challenge, timeout, allowed, prf: extensions.prf, largeBlob: extensions.largeBlob };
  }

  if (op === "create") {
    if (!onlyKeys(o, ["rp", "user", "challenge", "pubKeyCredParams", "timeout", "excludeCredentials",
      "authenticatorSelection", "attestation", "hints", "extensions"])) return null;
    const { rp, user } = o;
    if (!isRecord(rp) || !onlyKeys(rp, ["id", "name"]) || textOf(rp.name, 256) === null) return null;
    if (!isRecord(user) || !onlyKeys(user, ["id", "name", "displayName"]) ||
        textOf(user.name, 256) === null || textOf(user.displayName, 256) === null) return null;
    const userHandle = fromBase64url(user.id, 1, 64);
    const rpId = passkeyRpId(peer.hostname, rp.id);
    const excluded = credentialIds(o.excludeCredentials);
    if (!userHandle || !rpId || !excluded) return null;

    if (!Array.isArray(o.pubKeyCredParams) || o.pubKeyCredParams.length > 32) return null;
    const algorithms = [];
    for (const param of o.pubKeyCredParams) {
      if (!isRecord(param) || !onlyKeys(param, ["type", "alg"]) || typeof param.type !== "string" ||
          !Number.isInteger(param.alg) || Math.abs(param.alg) > 0x7fffffff) return null;
      if (param.type === "public-key" && !algorithms.includes(param.alg)) algorithms.push(param.alg);
    }
    // An empty list means ES256 and RS256 (WebAuthn). Apassy makes ES256 only.
    if (o.pubKeyCredParams.length === 0) algorithms.push(-7, -257);
    if (!algorithms.includes(-7)) return null;

    const selection = o.authenticatorSelection;
    if (selection !== undefined) {
      if (!isRecord(selection) || !onlyKeys(selection, ["authenticatorAttachment", "residentKey", "requireResidentKey", "userVerification"])) return null;
      if (selection.authenticatorAttachment !== undefined && selection.authenticatorAttachment !== "platform") return null;
      if (selection.userVerification !== undefined && !USER_VERIFICATION.includes(selection.userVerification)) return null;
      if (selection.residentKey !== undefined && typeof selection.residentKey !== "string") return null;
      if (selection.requireResidentKey !== undefined && typeof selection.requireResidentKey !== "boolean") return null;
    }
    // Apassy makes "none" attestation, which WebAuthn allows for every value but
    // enterprise.
    if (o.attestation !== undefined && (typeof o.attestation !== "string" || o.attestation === "enterprise")) return null;
    if (!extensionsOk(o.extensions, ["credProps"])) return null;

    const userName = cleanText(user.name, 128);
    if (!userName) return null;
    return {
      op,
      rpId,
      challenge,
      timeout,
      excluded,
      algorithms,
      userHandle,
      userName,
      userDisplayName: cleanText(user.displayName, 128),
      title: cleanText(rp.name, 64) || rpId,
      // Every Apassy passkey is discoverable.
      credProps: Boolean(o.extensions && o.extensions.credProps),
    };
  }
  return null;
}

// The exact bytes that the app hashes and signs. Fixed key order; no
// topOrigin, because only a top-level document gets here.
function clientDataFor(op, challenge, origin) {
  return JSON.stringify({
    type: op === "get" ? "webauthn.get" : "webauthn.create",
    challenge: base64url(challenge),
    origin,
    crossOrigin: false,
  });
}

function wireRequest(request, origin, clientData, rid) {
  const common = {
    v: WIRE_VERSION,
    origin,
    rp_id: request.rpId,
    client_data_json: standardBase64(new TextEncoder().encode(clientData)),
    rid,
  };
  if (request.op === "get") {
    const wire = { ...common, cmd: "passkey_get", allowed: request.allowed.map(standardBase64) };
    const prfWire = (values) => (values.second !== undefined
      ? { first: standardBase64(values.first), second: standardBase64(values.second) }
      : { first: standardBase64(values.first) });
    if (request.prf) {
      wire.prf = {};
      if (request.prf.eval) wire.prf.eval = prfWire(request.prf.eval);
      if (request.prf.byCredential.size) {
        // Keys: base64url credential IDs without padding (the WebAuthn form).
        wire.prf.eval_by_credential = Object.fromEntries(
          [...request.prf.byCredential].map(([id, values]) => [id, prfWire(values)]));
      }
    }
    if (request.largeBlob) {
      wire.large_blob = request.largeBlob.read ? { read: true } : { write: standardBase64(request.largeBlob.write) };
    }
    return wire;
  }
  return {
    ...common,
    cmd: "passkey_create",
    user_handle: standardBase64(request.userHandle),
    user_name: request.userName,
    user_display_name: request.userDisplayName,
    algorithms: request.algorithms,
    excluded: request.excluded.map(standardBase64),
    title: request.title,
  };
}

// --- the answer ---

const FLAG_UP = 0x01;
const FLAG_UV = 0x04;
const FLAG_AT = 0x40;

// The client extension results of a get, checked against the inputs that this
// worker sent, or null for an unexpected output. prf: 32-byte outputs, only
// for a credential that had inputs, a second only for a second input.
// largeBlob: {blob} or {} after a read, {written} after a write. The app leaves
// out the output of a read of a passkey without a blob: that is {} too (an app
// without the extension refuses the request with bad_request, so this never
// claims support that is not there). No output after a write: the member is
// absent, as for a client without the extension.
function getExtensionResults(expect, data, credentialId) {
  const results = {};
  if (data.prf !== undefined && data.prf !== null) {
    const inputs = expect.prf && (expect.prf.byCredential.get(base64url(credentialId)) || expect.prf.eval);
    if (!inputs || !isRecord(data.prf) || !onlyKeys(data.prf, ["first", "second"])) return null;
    const first = fromStandardBase64(data.prf.first, PASSKEY_PRF_OUTPUT, PASSKEY_PRF_OUTPUT);
    if (!first) return null;
    const outputs = { first: base64url(first) };
    if (data.prf.second !== undefined) {
      const second = inputs.second && fromStandardBase64(data.prf.second, PASSKEY_PRF_OUTPUT, PASSKEY_PRF_OUTPUT);
      if (!second) return null;
      outputs.second = base64url(second);
    }
    results.prf = { results: outputs };
  }
  if ((data.large_blob === undefined || data.large_blob === null) && expect.largeBlob && expect.largeBlob.read) {
    results.largeBlob = {};
  } else if (data.large_blob !== undefined && data.large_blob !== null) {
    const output = data.large_blob;
    const asked = expect.largeBlob;
    if (!asked || !isRecord(output)) return null;
    if (asked.read) {
      if (!onlyKeys(output, ["data"])) return null;
      if (output.data === undefined || output.data === null || output.data === "") {
        results.largeBlob = {};
      } else {
        const blob = fromStandardBase64(output.data, 1, PASSKEY_MAX_BLOB);
        if (!blob) return null;
        results.largeBlob = { blob: base64url(blob) };
      }
    } else {
      if (!onlyKeys(output, ["written"]) || typeof output.written !== "boolean") return null;
      results.largeBlob = { written: output.written };
    }
  }
  return results;
}

// Checks the answer of the app against what this worker asked. The reply for
// the page, or NOT_ALLOWED for anything unexpected (fail closed).
async function checkPasskeyAnswer(expect, answer) {
  if (!isRecord(answer) || typeof answer.ok !== "boolean") return NOT_ALLOWED;
  if (!answer.ok) {
    if (PASSKEY_FALLBACK_CODES.includes(answer.code)) return FALLBACK;
    if (expect.op === "create" && answer.code === "excluded") return INVALID_STATE;
    return NOT_ALLOWED;
  }
  const data = answer.data;
  if (!isRecord(data) || data.rid !== expect.rid) return NOT_ALLOWED;
  if (data.client_data_json !== expect.clientDataBase64) return NOT_ALLOWED;
  const credentialId = fromStandardBase64(data.credential_id, 1, 1023);
  const authData = fromStandardBase64(data.authenticator_data, 37, 16384);
  if (!credentialId || !authData) return NOT_ALLOWED;
  // The RP ID hash, user presence, and user verification (the owner check).
  if (!sameBytes(authData.subarray(0, 32), await sha256(expect.rpId))) return NOT_ALLOWED;
  if ((authData[32] & (FLAG_UP | FLAG_UV)) !== (FLAG_UP | FLAG_UV)) return NOT_ALLOWED;

  if (expect.op === "get") {
    if (data.type !== "passkey") return NOT_ALLOWED;
    if (expect.allowed.length && !expect.allowed.some((id) => sameBytes(id, credentialId))) return NOT_ALLOWED;
    // The signature is of the algorithm of the passkey (ES256, EdDSA, ES384,
    // RS256); the relying party checks it with its stored public key.
    const signature = fromStandardBase64(data.signature, 8, 1024);
    const userHandle = fromStandardBase64(data.user_handle, 0, 64);
    if (!signature || !userHandle) return NOT_ALLOWED;
    if (data.algorithm !== undefined && (!Number.isInteger(data.algorithm) || Math.abs(data.algorithm) > 0x7fffffff)) {
      return NOT_ALLOWED;
    }
    const clientExtensionResults = getExtensionResults(expect, data, credentialId);
    if (!clientExtensionResults) return NOT_ALLOWED;
    return {
      kind: "result",
      op: "get",
      credential: {
        id: base64url(credentialId),
        clientDataJSON: base64url(expect.clientData),
        authenticatorData: base64url(authData),
        signature: base64url(signature),
        userHandle: userHandle.length ? base64url(userHandle) : null,
        clientExtensionResults,
      },
    };
  }

  if (data.type !== "passkey_created") return NOT_ALLOWED;
  if (!Number.isSafeInteger(data.item) || data.item < 0) return NOT_ALLOWED;
  if (data.algorithm !== -7 || !expect.algorithms.includes(-7)) return NOT_ALLOWED;
  if (expect.excluded.some((id) => sameBytes(id, credentialId))) return NOT_ALLOWED;
  const attestation = fromStandardBase64(data.attestation_object, 1, 16384);
  const publicKey = fromStandardBase64(data.public_key_spki, 1, 1024);
  if (!attestation || !publicKey) return NOT_ALLOWED;
  // Attested credential data: AAGUID (16), length (2), then the credential ID.
  if (!(authData[32] & FLAG_AT) || authData.length < 55) return NOT_ALLOWED;
  const idLength = (authData[53] << 8) | authData[54];
  if (idLength !== credentialId.length || !sameBytes(authData.subarray(55, 55 + idLength), credentialId)) return NOT_ALLOWED;
  if (!containsBytes(attestation, authData)) return NOT_ALLOWED;
  return {
    kind: "result",
    op: "create",
    item: data.item,
    credential: {
      id: base64url(credentialId),
      clientDataJSON: base64url(expect.clientData),
      attestationObject: base64url(attestation),
      authenticatorData: base64url(authData),
      publicKey: base64url(publicKey),
      publicKeyAlgorithm: -7,
      transports: ["internal"],
      clientExtensionResults: expect.credProps ? { credProps: { rk: true } } : {},
    },
  };
}

// --- one request ---

// The open request of each tab. A new one ends the old one.
const passkeyByTab = new Map();

// Ends a request once: stops the timers, closes the native port (the host sees
// the end of its input and the app closes its owner check), and answers the
// page when its port is still open.
function endPasskey(session, reply) {
  if (session.done) return;
  session.done = true;
  passkeySessions.delete(session);
  for (const timer of session.timers) clearTimeout(timer);
  session.timers = [];
  closeNative(session);
  if (session.peer && passkeyByTab.get(session.peer.tabId) === session) passkeyByTab.delete(session.peer.tabId);
  if (session.open) {
    session.open = false;
    if (reply) {
      try { session.port.postMessage(reply); } catch (_) { /* the page is gone */ }
    }
    try { session.port.disconnect(); } catch (_) { /* already closed */ }
  }
  session.expect = null;
}

function closeNative(session) {
  forgetRefused(session.bypassWire);
  const native = session.native;
  session.native = null;
  if (native) {
    try { native.disconnect(); } catch (_) { /* already closed */ }
  }
}

// The tab still shows the origin, and the document that opened the port is
// still there and on that origin (the browser refuses a documentId that is
// gone).
async function tabStillOn(peer) {
  try {
    const tab = await chrome.tabs.get(peer.tabId);
    if (!tab || !tab.url || originOf(tab.url) !== peer.origin) return false;
    const results = await chrome.scripting.executeScript({
      target: { tabId: peer.tabId, documentIds: [peer.documentId] },
      func: () => location.origin,
    });
    return Boolean(results && results[0] && results[0].result === peer.origin);
  } catch (_) {
    return false;
  }
}

function acceptPasskeyPort(port) {
  const session = {
    port, peer: passkeyPeer(port.sender), open: true, done: false, started: false,
    native: null, timers: [], expect: null, generation: null,
  };
  passkeySessions.add(session);
  // The generation of the switch when the bridge opened the port. A bridge from
  // before a turn off gets no other one later.
  session.ready = readPasskeySwitch().then(
    (state) => { session.generation = state.on ? state.generation : null; },
    () => { session.generation = null; });
  port.onDisconnect.addListener(() => {
    // The page cancelled, navigated, or closed: end the request in the app too.
    session.open = false;
    endPasskey(session, null);
  });
  if (!session.peer) {
    endPasskey(session, FALLBACK);
    return;
  }
  session.timers.push(setTimeout(() => endPasskey(session, FALLBACK), PASSKEY_FIRST_MESSAGE_MS));
  port.onMessage.addListener((message) => {
    // One request per port.
    if (session.started) {
      endPasskey(session, NOT_ALLOWED);
      return;
    }
    session.started = true;
    startPasskey(session, message).catch(() => endPasskey(session, NOT_ALLOWED));
  });
}

async function startPasskey(session, message) {
  for (const timer of session.timers) clearTimeout(timer);
  session.timers = [];
  const { peer } = session;
  await session.ready;
  // Passkeys are off (or were turned off and on since this port opened): the
  // browser handles the request, and the app never sees it.
  if (session.done || session.generation === null || !(await passkeyRequestAllowed(session))) {
    endPasskey(session, FALLBACK);
    return;
  }
  const request = parsePasskeyRequest(message, peer);
  if (!request) {
    endPasskey(session, FALLBACK);
    return;
  }
  const old = passkeyByTab.get(peer.tabId);
  if (old && old !== session) endPasskey(old, NOT_ALLOWED);
  passkeyByTab.set(peer.tabId, session);

  if (!(await tabStillOn(peer)) || session.done) {
    endPasskey(session, null);
    return;
  }

  const clientData = clientDataFor(request.op, request.challenge, peer.origin);
  const rid = crypto.randomUUID();
  const wire = wireRequest(request, peer.origin, clientData, rid);
  // Only the isolated bridge can attest a browser user activation. Page data
  // never carries a window, deadline, secret, or reusable approval.
  if (message.trustedGesture === true) wire.trusted_gesture = true;
  if (new TextEncoder().encode(JSON.stringify(wire)).length > PASSKEY_MAX_WIRE) {
    endPasskey(session, FALLBACK);
    return;
  }
  session.expect = {
    op: request.op,
    rid,
    rpId: request.rpId,
    clientData: new TextEncoder().encode(clientData),
    clientDataBase64: wire.client_data_json,
    allowed: request.allowed || [],
    excluded: request.excluded || [],
    algorithms: request.algorithms || [],
    credProps: request.credProps === true,
    prf: request.prf || null,
    largeBlob: request.largeBlob || null,
  };

  // The checks above awaited: look at the scripts, the grant and the switch
  // once more. From here to the first message nothing is awaited, so a turn
  // off or a new generation never reaches the app, not even as a connection.
  if (!(await passkeyRequestAllowed(session)) || !passkeySwitchSteady(session)) {
    endPasskey(session, FALLBACK);
    return;
  }
  if (session.done) return;

  let native;
  try {
    native = chrome.runtime.connectNative(HOST);
  } catch (_) {
    endPasskey(session, FALLBACK);
    await noticePasskeyFallback("host_missing", PASSKEY_NOTICES.host_missing);
    return;
  }
  session.native = native;
  session.bypassWire = wire;
  // Negotiate on this session's port: cancellation and the request deadline
  // cover status as well as the owner check. Never cache across app reconnects.
  let awaitingStatus = Object.hasOwn(wire, "trusted_gesture");
  native.onMessage.addListener((answer) => {
    if (session.done || session.native !== native) return;
    if (awaitingStatus) {
      awaitingStatus = false;
      if (!supportsTrustedGesture(answer)) delete wire.trusted_gesture;
      // Navigation, or a turn off, may have happened while the app answered
      // status. The switch is read last, and the request is sent with nothing
      // awaited after that read.
      tabStillOn(peer).then(async (current) => {
        if (session.done || session.native !== native) return;
        if (!current) {
          endPasskey(session, null);
          return;
        }
        const allowed = await passkeyRequestAllowed(session);
        if (session.done || session.native !== native) return;
        if (!allowed || !passkeySwitchSteady(session)) endPasskey(session, FALLBACK);
        else native.postMessage(wire);
      }).catch(() => endPasskey(session, NOT_ALLOWED));
      return;
    }
    if (holdRefusedOwnerRequest(native, wire, answer, session)) return;
    // One answer per passkey request: the host is done.
    closeNative(session);
    for (const timer of session.timers) clearTimeout(timer);
    session.timers = [];
    deliverPasskey(session, answer).catch(() => endPasskey(session, NOT_ALLOWED));
  });
  native.onDisconnect.addListener(() => {
    if (session.done || session.native !== native) return;
    const error = chrome.runtime.lastError;
    const text = error && error.message ? error.message : "";
    session.native = null;
    // No host: nothing reached the app. Any other end may come after the
    // owner check.
    const missing = /not found|forbidden/i.test(text);
    const told = missing && session.open;
    endPasskey(session, missing ? FALLBACK : NOT_ALLOWED);
    if (told) noticePasskeyFallback("host_missing", PASSKEY_NOTICES.host_missing).catch(() => {});
  });
  // The deadline of the page (30 to 180 s). Ending closes the native port.
  session.timers.push(setTimeout(() => endPasskey(session, NOT_ALLOWED), request.timeout));
  native.postMessage(awaitingStatus ? { v: WIRE_VERSION, cmd: "status" } : wire);
}

async function deliverPasskey(session, answer) {
  const expect = session.expect;
  if (!expect) return;
  const reply = await checkPasskeyAnswer(expect, answer);
  if (reply.kind !== "result") {
    const notice = reply.kind === "fallback" ? passkeyNoticeOf(answer) : "";
    const unsafe = answer && answer.ok === false && answer.code === "unsafe_browser" && answer.message;
    const shown = (notice || unsafe) && !session.done && session.open && await tabStillOn(session.peer);
    if (shown && unsafe) await showFailure(messageOf(answer));
    endPasskey(session, reply);
    // A notice comes after the answer, so the browser starts its own sheet at once.
    if (shown && notice) await noticePasskeyFallback(answer.code === "unsupported" ? `unsupported:${notice}` : answer.code, notice);
    return;
  }
  const delivered = !session.done && session.open && (await tabStillOn(session.peer)) &&
    !session.done && session.open;
  if (delivered) {
    const { item: _item, ...forPage } = reply;
    endPasskey(session, forPage);
    return;
  }
  endPasskey(session, null);
  // The app saved a new passkey that the page never got. The owner must know.
  if (expect.op === "create") await showFailure(PASSKEY_NOT_DELIVERED);
}

chrome.runtime.onConnect.addListener((port) => {
  if (port.name !== PASSKEY_PORT) {
    try { port.disconnect(); } catch (_) { /* already closed */ }
    return;
  }
  acceptPasskeyPort(port);
});

importScripts("login-worker.js");
importScripts("login-save-worker.js");

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message && ["login_save_capture", "login_save_ready", "login_save_offer", "login_save_action", "login_save_cancel"].includes(message.type)) {
    handleLoginSave(message, sender).then(sendResponse, () => sendResponse(localError("host_failed")));
    return true;
  }
  if (message && ["login_suggestions", "login_fill", "login_show", "login_create"].includes(message.type)) {
    handleLoginField(message, sender).then(sendResponse, () => sendResponse(localError("host_failed")));
    return true;
  }
  if (message?.type === "login_wait_note") {
    if (sender.id !== chrome.runtime.id || !sender.tab) return false;
    remoteControlNote().then((note) => sendResponse({ ok: true, note }), () => sendResponse({ ok: true, note: "" }));
    return true;
  }
  if (sender.id !== chrome.runtime.id || !sender.url || sender.url !== chrome.runtime.getURL("popup.html")) {
    return false;
  }
  handleMessage(message).then(sendResponse, () => sendResponse(localError("host_failed")));
  return true;
});

// The tests drive the same handler that the popup uses.
self.apassyHandle = handleMessage;
// The unit checks reach the passkey parts the same way. Nothing secret is in them.
self.apassyPasskeyTest = { passkeyPeer, passkeyRpId, parsePasskeyRequest, clientDataFor, checkPasskeyAnswer, cleanText, readPasskeySwitch, passkeyRequestAllowed };

self.apassyLoginTest = { handleLoginField, captureLoginTarget, targetCall, resolveLoginTarget, updateLogin, loginAccessChange, recentLoginResult, rememberLoginResult };
