// A mock of the chrome APIs that the extension uses, for node unit checks.
//
// loadBackground() runs extension/background.js (and fill.js) in a fresh vm
// context with a fake clock. The test plays the browser: it opens runtime ports
// with a sender of its choice (as the browser fills port.sender), answers on
// native ports, and decides what chrome.tabs.get says.
//
// loadPage() runs passkey-page.js and passkey-bridge.js against a small fake
// DOM (window events, CredentialsContainer, PublicKeyCredential). Its
// chrome.runtime.connect goes to a background from loadBackground(), so a test
// can drive navigator.credentials end to end.

import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { webcrypto } from "node:crypto";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const EXTENSION_DIR = path.resolve(HERE, "../../../extension");
export const EXTENSION_ID = "bbnpgnjnfjlbgggmpnhejpmfjhmmhiih";
const MANIFEST = JSON.parse(fs.readFileSync(path.join(EXTENSION_DIR, "manifest.json"), "utf8"));
const source = (name) => fs.readFileSync(path.join(EXTENSION_DIR, name), "utf8");

// WebCrypto runs on the thread pool, so a call can outlive any fixed number of
// turns on a busy CI runner. The background gets a crypto whose in-flight calls
// are counted, and `flush` also waits until none is left.
let cryptoInFlight = 0;
let cryptoStarted = 0;
export function trackedCrypto(real = webcrypto.subtle) {
  const subtle = new Proxy(real, {
    get(target, key) {
      const value = target[key];
      if (typeof value !== "function") return value;
      return (...args) => {
        cryptoInFlight += 1;
        cryptoStarted += 1;
        const done = () => { cryptoInFlight -= 1; };
        let result;
        try { result = value.apply(target, args); } catch (error) { done(); throw error; }
        Promise.resolve(result).then(done, done);
        return result;
      };
    },
  });
  return {
    subtle,
    getRandomValues: (array) => webcrypto.getRandomValues(array),
    randomUUID: () => webcrypto.randomUUID(),
  };
}

const turns = async (rounds) => {
  for (let i = 0; i < rounds; i += 1) await new Promise((resolve) => setImmediate(resolve));
};

// Runs turns for plain callbacks until `rounds` turns in a row had no WebCrypto call:
// a call that ends during the last turns still has its own callbacks to run (a port
// message takes another turn). 5 s at most, then it fails with a message instead of a
// wrong assertion.
export const flush = async (rounds = 20) => {
  const deadline = Date.now() + 5000;
  for (;;) {
    const quiet = cryptoInFlight === 0;
    const started = cryptoStarted;
    await turns(rounds);
    if (quiet && cryptoInFlight === 0 && cryptoStarted === started) return;
    if (Date.now() > deadline) throw new Error("flush: a WebCrypto call was still pending after 5000 ms");
    if (cryptoInFlight > 0) await new Promise((resolve) => setTimeout(resolve, 1));
  }
};

// Waits until `condition()` holds. It fails with a clear message when the
// deadline passes, so a slow runner shows "never became true" and not a
// misleading assertion later.
export const waitFor = async (condition, timeoutMs = 5000) => {
  const deadline = Date.now() + timeoutMs;
  await flush();
  while (!condition()) {
    if (Date.now() > deadline) throw new Error(`waitFor: not true after ${timeoutMs} ms: ${condition}`);
    await new Promise((resolve) => setTimeout(resolve, 5));
    await flush();
  }
};

function event() {
  const listeners = [];
  return {
    listeners,
    addListener: (fn) => listeners.push(fn),
    removeListener: (fn) => { const i = listeners.indexOf(fn); if (i >= 0) listeners.splice(i, 1); },
    fire: (...args) => listeners.slice().map((fn) => fn(...args)),
  };
}

// Two ends of a port. A message is cloned and arrives a little later, as in
// the browser. Closing one end fires onDisconnect on the other end only.
export function portPair(name, sender, setLastError) {
  const make = () => ({ name, onMessage: event(), onDisconnect: event(), closed: false, received: [] });
  const a = make();
  const b = make();
  a.sender = sender;
  b.sender = sender;
  const link = (from, to) => {
    from.postMessage = (message) => {
      if (from.closed) throw new Error("Attempting to use a disconnected port object");
      const copy = structuredClone(message);
      setImmediate(() => {
        if (to.closed) return;
        to.received.push(copy);
        to.onMessage.fire(copy, to);
      });
    };
    from.disconnect = (errorMessage) => {
      if (from.closed) return;
      from.closed = true;
      setImmediate(() => {
        if (to.closed) return;
        to.closed = true;
        if (setLastError) setLastError(errorMessage);
        to.onDisconnect.fire(to);
        if (setLastError) setLastError(undefined);
      });
    };
  };
  link(a, b);
  link(b, a);
  return [a, b];
}

class FakeClock {
  constructor() {
    this.now = 0;
    this.timers = new Map();
    this.next = 1;
  }
  setTimeout = (fn, ms = 0) => {
    const id = this.next++;
    this.timers.set(id, { at: this.now + Math.max(0, ms), fn });
    return id;
  };
  clearTimeout = (id) => { this.timers.delete(id); };
  async advance(ms) {
    const end = this.now + ms;
    for (;;) {
      const due = [...this.timers.entries()].filter(([, t]) => t.at <= end).sort((x, y) => x[1].at - y[1].at)[0];
      if (!due) break;
      this.timers.delete(due[0]);
      this.now = due[1].at;
      due[1].fn();
      await flush();
    }
    this.now = end;
    await flush();
  }
}

// A sender as the browser fills it for the bridge in the top frame of a tab.
export function senderFor(origin, extra = {}) {
  return {
    id: EXTENSION_ID,
    tab: { id: 5, url: `${origin}/login`, ...(extra.tab || {}) },
    frameId: 0,
    documentId: "DOC-1",
    documentLifecycle: "active",
    origin,
    url: `${origin}/login`,
    ...extra,
  };
}

// The two passkey scripts as the extension registers them when passkeys are on.
export const PASSKEY_SCRIPT_RECORDS = Object.freeze([
  { id: "apassy-passkey-page", js: ["passkey-page.js"], world: "MAIN" },
  { id: "apassy-passkey-bridge", js: ["passkey-bridge.js"], world: "ISOLATED" },
]);
export const PASSKEY_ORIGINS = Object.freeze(["https://*/*", "http://localhost/*"]);

// passkeys: start as a browser where the owner turned passkeys on: both scripts
// registered, both optional host permissions granted, and the switch stored on.
// stored: the initial chrome.storage.local (it wins over `passkeys` for the switch).
export function loadBackground({ permissions = [], passkeys = false, stored } = {}) {
  const clock = new FakeClock();
  const natives = [];
  const registered = new Map();
  const granted = new Set(permissions);
  // chrome.storage.local, and the order of the calls that change passkey state.
  const storage = new Map();
  const log = [];
  const storageFaults = { read: false, write: false };
  // The next N calls of getRegisteredContentScripts (scripts) or of
  // permissions.contains (permissions) reject, as a transient browser error.
  const apiFaults = { scripts: 0, permissions: 0 };
  const fault = (name) => {
    if (apiFaults[name] <= 0) return;
    apiFaults[name] -= 1;
    throw new Error(`${name} read failed`);
  };
  if (passkeys) {
    for (const origin of PASSKEY_ORIGINS) granted.add(origin);
    for (const script of PASSKEY_SCRIPT_RECORDS) {
      registered.set(script.id, {
        ...structuredClone(script), matches: [...PASSKEY_ORIGINS], runAt: "document_start",
        allFrames: false, matchOriginAsFallback: false, persistAcrossSessions: true,
      });
    }
    storage.set("passkeySwitch", { on: true, generation: 1 });
  }
  for (const [key, value] of Object.entries(stored || {})) storage.set(key, structuredClone(value));
  const tabs = new Map();
  // documentId -> the origin of that document. A test sets it for its sender.
  const documents = new Map();
  const scripts = [];
  const badge = { text: "", title: "Apassy" };
  let lastError;
  let nativeMode = "ok";
  let host = null;

  const runtime = {
    id: EXTENSION_ID,
    getURL: (p = "") => `chrome-extension://${EXTENSION_ID}/${p}`,
    getManifest: () => structuredClone(MANIFEST),
    get lastError() { return lastError ? { message: lastError } : undefined; },
    onStartup: event(),
    onInstalled: event(),
    onConnect: event(),
    onMessage: event(),
    getContexts: async () => [],
    connectNative(name) {
      if (name !== "com.wydrox.apassy") throw new Error("bad host name");
      const [mine, theirs] = portPair(name, undefined, (m) => { lastError = m; });
      const record = { port: theirs, sent: theirs.received, get disconnected() { return theirs.closed; } };
      natives.push(record);
      if (nativeMode === "missing") {
        setImmediate(() => theirs.disconnect("Specified native messaging host not found."));
      } else if (host) {
        theirs.onMessage.addListener((request) => host(request, record));
      }
      return mine;
    },
  };

  const chrome = {
    runtime,
    permissions: {
      contains: async ({ origins }) => {
        fault("permissions");
        return origins.every((o) => granted.has(o));
      },
      onAdded: event(),
      onRemoved: event(),
    },
    storage: {
      local: {
        // Like the browser: a string, an array of keys, an object of defaults, or nothing.
        get: async (keys) => {
          if (storageFaults.read) throw new Error("storage read failed");
          const wanted = keys == null ? [...storage.keys()]
            : typeof keys === "string" ? [keys]
            : Array.isArray(keys) ? keys : Object.keys(keys);
          const out = {};
          for (const key of wanted) {
            if (storage.has(key)) out[key] = structuredClone(storage.get(key));
            else if (keys && typeof keys === "object" && !Array.isArray(keys)) out[key] = structuredClone(keys[key]);
          }
          return out;
        },
        set: async (items) => {
          if (storageFaults.write) throw new Error("storage write failed");
          for (const [key, value] of Object.entries(items)) {
            storage.set(key, structuredClone(value));
            log.push({ op: "storage.set", key, value: structuredClone(value) });
          }
        },
        remove: async (keys) => {
          for (const key of [].concat(keys)) storage.delete(key);
        },
      },
    },
    scripting: {
      registerContentScripts: async (list) => {
        for (const s of list) registered.set(s.id, structuredClone(s));
        log.push({ op: "register", ids: list.map((s) => s.id) });
      },
      unregisterContentScripts: async ({ ids }) => {
        for (const id of ids) registered.delete(id);
        log.push({ op: "unregister", ids: [...ids] });
      },
      getRegisteredContentScripts: async ({ ids } = {}) => {
        fault("scripts");
        return [...registered.values()].filter((s) => !ids || ids.includes(s.id)).map((s) => structuredClone(s));
      },
      executeScript: async (details) => {
        // The liveness check of a document: like the browser, it fails for a
        // document that is gone, and runs in the frame of that document.
        if (details.target.documentIds) {
          const [documentId] = details.target.documentIds;
          if (!documents.has(documentId)) throw new Error(`No document with id ${documentId}`);
          return [{ documentId, result: documents.get(documentId) }];
        }
        // The function goes as source; target and args are cloned.
        scripts.push({ func: details.func, target: structuredClone(details.target), args: structuredClone(details.args) });
        return [{ result: scripts.result ? scripts.result(details) : { ok: true } }];
      },
    },
    tabs: {
      sendMessage: async () => {},
      onRemoved: event(),
      onActivated: event(),
      onUpdated: event(),
      get: async (id) => {
        if (!tabs.has(id)) throw new Error("No tab with id");
        return { id, url: tabs.get(id) };
      },
      query: async () => [...tabs.entries()].map(([id, url]) => ({ id, url, lastAccessed: id })),
    },
    action: {
      setBadgeText: async ({ text }) => { badge.text = text; },
      setBadgeBackgroundColor: async () => {},
      setTitle: async ({ title }) => { badge.title = title; },
    },
  };

  const context = vm.createContext({
    chrome,
    crypto: trackedCrypto(),
    TextEncoder,
    URL,
    atob,
    btoa,
    structuredClone,
    setTimeout: clock.setTimeout,
    clearTimeout: clock.clearTimeout,
  });
  context.self = context;
  context.importScripts = (file) => vm.runInContext(source(file), context, { filename: file });
  vm.runInContext(source("background.js"), context, { filename: "background.js" });

  return {
    context,
    clock,
    natives,
    registered,
    granted,
    storage,
    // Set read or write to true and chrome.storage.local rejects that call.
    storageFaults,
    // Set a count and that many reads of the scripts or of the permissions reject.
    apiFaults,
    log,
    tabs,
    documents,
    scripts,
    badge,
    chrome,
    // Messages are cloned, as runtime messaging does.
    handle: async (message) => structuredClone(await context.apassyHandle(structuredClone(message))),
    internals: context.apassyPasskeyTest,
    setNative(mode) { nativeMode = mode; },
    // host(request, record): answer with record.port.postMessage(...)
    setHost(fn) { host = fn; },
    // Opens a port as the bridge does; the browser fills the sender.
    connect(sender, name = "apassy-passkey") {
      const [page, worker] = portPair(name, sender);
      runtime.onConnect.fire(worker);
      return page;
    },
  };
}

// --- the page ----------------------------------------------------------------

// Like the browser: the attributes of these interfaces are accessors on the
// prototype that throw for an object the browser did not make.
function illegal() {
  throw new TypeError("Illegal invocation");
}

function makeInterfaces() {
  class Credential {}
  for (const name of ["id", "type"]) Object.defineProperty(Credential.prototype, name, { get: illegal, enumerable: true, configurable: true });
  class PublicKeyCredential extends Credential {}
  for (const name of ["rawId", "response", "authenticatorAttachment"]) {
    Object.defineProperty(PublicKeyCredential.prototype, name, { get: illegal, enumerable: true, configurable: true });
  }
  PublicKeyCredential.prototype.getClientExtensionResults = illegal;
  PublicKeyCredential.prototype.toJSON = illegal;
  class AuthenticatorResponse {}
  Object.defineProperty(AuthenticatorResponse.prototype, "clientDataJSON", { get: illegal, enumerable: true, configurable: true });
  class AuthenticatorAttestationResponse extends AuthenticatorResponse {}
  Object.defineProperty(AuthenticatorAttestationResponse.prototype, "attestationObject", { get: illegal, enumerable: true, configurable: true });
  for (const name of ["getAuthenticatorData", "getPublicKey", "getPublicKeyAlgorithm", "getTransports"]) {
    AuthenticatorAttestationResponse.prototype[name] = illegal;
  }
  class AuthenticatorAssertionResponse extends AuthenticatorResponse {}
  for (const name of ["authenticatorData", "signature", "userHandle"]) {
    Object.defineProperty(AuthenticatorAssertionResponse.prototype, name, { get: illegal, enumerable: true, configurable: true });
  }
  const calls = [];
  class CredentialsContainer {}
  // The browser's own methods: they record the call and answer "browser".
  Object.defineProperty(CredentialsContainer.prototype, "create", {
    value: function create(options) { calls.push({ op: "create", options, self: this }); return Promise.resolve("browser-create"); },
    writable: true, enumerable: true, configurable: true,
  });
  Object.defineProperty(CredentialsContainer.prototype, "get", {
    value: function get(options) { calls.push({ op: "get", options, self: this }); return Promise.resolve("browser-get"); },
    writable: true, enumerable: true, configurable: true,
  });
  return {
    Credential, PublicKeyCredential, AuthenticatorResponse, AuthenticatorAttestationResponse,
    AuthenticatorAssertionResponse, CredentialsContainer, calls,
  };
}

// Runs the two page scripts in this realm against a fresh fake window.
// connect(): what chrome.runtime.connect of the bridge does.
export function loadPage({ connect, bridge = true, clock = new FakeClock() } = {}) {
  const win = new EventTarget();
  const interfaces = makeInterfaces();
  Object.assign(win, interfaces, {
    AbortSignal,
    CustomEvent,
    DOMException,
    btoa,
    atob,
    crypto: webcrypto,
    setTimeout: clock.setTimeout,
    clearTimeout: clock.clearTimeout,
  });
  win.top = win;
  win.navigator = { credentials: new interfaces.CredentialsContainer(), userActivation: { isActive: true } };
  const requests = [];
  win.addEventListener("apassy-passkey-request", (e) => {
    try { requests.push(JSON.parse(e.detail)); } catch { requests.push(null); }
  });
  const run = (file) => {
    const fn = new Function("window", "chrome", "CustomEvent", source(file));
    fn(win, { runtime: { connect: (info) => connect(info) } }, CustomEvent);
  };
  run("passkey-page.js");
  if (bridge) run("passkey-bridge.js");
  return { window: win, navigator: win.navigator, calls: interfaces.calls, interfaces, clock, requests };
}

export { FakeClock };
