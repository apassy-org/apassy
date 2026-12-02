// A small synthetic DOM for the isolated-world scripts: enough of Element,
// HTMLInputElement, selectors and page order to run login-target.js and
// login-suggestions.js in node. This is not browser acceptance; the Helium
// Playwright tests in CI cover real pages.
import fs from "node:fs";
import vm from "node:vm";
import { webcrypto } from "node:crypto";

export const extensionSource = (name) =>
  fs.readFileSync(new URL(`../../../extension/${name}`, import.meta.url), "utf8");

// Simple selectors only: tag, [attr], [attr=value], tag:not([attr]), and lists of them.
function matchesOne(el, selector) {
  if (selector === "*") return true;
  const m = /^([a-z0-9]+)?(?:\[([a-z-]+)(?:=["']?([^\]"']+)["']?)?\])?(?::not\(\[([a-z-]+)\]\))?$/i.exec(selector);
  if (!m) throw new Error(`unsupported selector: ${selector}`);
  const [, tag, attr, value, without] = m;
  if (tag && el.tagName !== tag.toUpperCase()) return false;
  if (attr && (!el.hasAttribute(attr) || (value !== undefined && el.getAttribute(attr) !== value))) return false;
  if (without && el.hasAttribute(without)) return false;
  return true;
}

export class Element {
  constructor(tag, attrs = {}, ...children) {
    this.tagName = tag.toUpperCase();
    this.attrs = { ...attrs };
    this.children = [];
    this.parentNode = null;
    this.isConnected = true;
    this.append(...children);
  }
  append(...nodes) {
    for (const node of nodes) {
      if (typeof node === "string") { this.children.push(new Text(node, this)); continue; }
      node.parentNode = this;
      this.children.push(node);
    }
  }
  get parentElement() { return this.parentNode instanceof Element && !this.parentNode.isRoot ? this.parentNode : null; }
  get id() { return this.attrs.id || ""; }
  get className() { return this.attrs.class || ""; }
  get textContent() { return this.children.map((child) => child.textContent).join(" "); }
  getAttribute(name) { return Object.hasOwn(this.attrs, name) ? String(this.attrs[name]) : null; }
  hasAttribute(name) { return Object.hasOwn(this.attrs, name); }
  descendants() { return this.children.filter((c) => c instanceof Element).flatMap((c) => [c, ...c.descendants()]); }
  matches(selector) { return selector.split(",").some((part) => matchesOne(this, part.trim())); }
  querySelectorAll(selector) { return this.descendants().filter((el) => el.matches(selector)); }
  querySelector(selector) { return this.querySelectorAll(selector)[0] || null; }
  closest(selector) {
    for (let el = this; el instanceof Element && !el.isRoot; el = el.parentNode) if (el.matches(selector)) return el;
    return null;
  }
  getRootNode() { let node = this; while (node.parentNode) node = node.parentNode; return node; }
  // Page order within one tree: 4 when `other` follows this node, 2 when it precedes it.
  compareDocumentPosition(other) {
    const order = this.getRootNode().descendants();
    return order.indexOf(other) > order.indexOf(this) ? 4 : 2;
  }
}
class Text {
  constructor(text, parent) { this.text = text; this.parentNode = parent; }
  get textContent() { return this.text; }
}

export class Input extends Element {
  constructor(attrs = {}) {
    super("INPUT", { type: "text", ...attrs });
    this._value = attrs.value || "";
    this.readOnly = Boolean(attrs.readonly);
    this.disabled = Boolean(attrs.disabled);
    this.events = [];
  }
  get type() { return this.attrs.type; }
  set type(value) { this.attrs.type = value; }
  get name() { return this.attrs.name || ""; }
  get autocomplete() { return this.attrs.autocomplete || ""; }
  get placeholder() { return this.attrs.placeholder || ""; }
  get maxLength() { return this.hasAttribute("maxlength") ? Number(this.attrs.maxlength) : -1; }
  get minLength() { return this.hasAttribute("minlength") ? Number(this.attrs.minlength) : -1; }
  get form() { return this.closest("form"); }
  get labels() { const label = this.closest("label"); return label ? [label] : []; }
  get textContent() { return ""; }
  getBoundingClientRect() {
    return this.attrs.hidden ? { left: 0, top: 0, right: 0, bottom: 0, width: 0, height: 0 }
      : { left: 10, top: 10, right: 210, bottom: 42, width: 200, height: 32 };
  }
  // `transparent`: opacity 0 on the field, seen only with the opacity check.
  checkVisibility(options = {}) {
    return !this.attrs.hidden && !((options.opacityProperty || options.checkOpacity) && this.attrs.transparent);
  }
  focus() { this.getRootNode().activeElement = this; }
  dispatchEvent(event) { this.events.push(event.type); }
}
Object.defineProperty(Input.prototype, "value", {
  get() { return this._value; },
  set(value) { this._value = String(value); },
  configurable: true,
});

export const el = (tag, attrs, ...children) => new Element(tag, attrs, ...children);
export const input = (attrs) => new Input(attrs);
export const form = (attrs, ...children) => {
  const node = new Element("form", attrs, ...children);
  Object.defineProperty(node, "action", { get: () => new URL(attrs.action || "", "https://site.example/").href });
  return node;
};

// Runs the named isolated-world scripts against a document made of `children`.
export function page(children, { title = "", path = "/", focus = null, extra = {} } = {}) {
  const document = new Element("#document");
  document.isRoot = true;
  document.title = title;
  document.activeElement = null;
  document.listeners = new Map();
  document.addEventListener = (name, fn) => document.listeners.set(name, [...(document.listeners.get(name) || []), fn]);
  document.append(...children);
  const location = { origin: "https://site.example", href: `https://site.example${path}`, pathname: path, hash: "", hostname: "site.example" };
  document.baseURI = location.href;
  // Window events (popstate, hashchange, pagehide) and the Navigation API's navigate.
  const listeners = new Map();
  const on = (name, fn) => listeners.set(name, [...(listeners.get(name) || []), fn]);
  const navigation = { addEventListener: (name, fn) => on(`navigation:${name}`, fn), get currentEntry() { return { url: location.href }; } };
  const context = vm.createContext({
    document, location, origin: location.origin, HTMLInputElement: Input, crypto: webcrypto, URL, Date,
    Event: class { constructor(type) { this.type = type; } },
    setTimeout, clearTimeout, queueMicrotask, addEventListener: on, navigation,
    chrome: { runtime: { id: "extension", sendMessage: async () => ({ ok: false }), onMessage: { addListener() {} },
      getURL: (file) => `chrome-extension://extension/${file}` } },
    ...extra,
  });
  context.self = context.top = context;
  const run = (name) => vm.runInContext(extensionSource(name), context, { filename: name });
  if (focus) focus.focus();
  const dispatch = (name, event) => { for (const fn of document.listeners.get(name) || []) fn(event); };
  const focusEvent = (field, isTrusted) => { field.focus(); dispatch("focusin", { isTrusted, composedPath: () => [field] }); };
  // The owner clicks `field` (a trusted pointerdown, then the focus), or an untrusted
  // synthetic focus with isTrusted false.
  const focusIn = (field, isTrusted = true) => {
    if (isTrusted) dispatch("pointerdown", { isTrusted: true, button: 0, composedPath: () => [field] });
    focusEvent(field, isTrusted);
  };
  // A page script calls field.focus(): the focus events are trusted, but no owner input chose it.
  const scriptFocus = (field) => focusEvent(field, true);
  // The owner presses Tab, which moves the focus into `field`.
  const tabInto = (field) => { dispatch("keydown", { isTrusted: true, key: "Tab", composedPath: () => [document.activeElement] }); focusEvent(field, true); };
  // The owner types in the focused field.
  const typeIn = (field) => dispatch("keydown", { isTrusted: true, key: "a", composedPath: () => [field] });
  const fire = (name, event = {}) => { for (const fn of listeners.get(name) || []) fn(event); };
  return { context, document, location, run, focusIn, scriptFocus, tabInto, typeIn, fire };
}
