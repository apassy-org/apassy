import { test, expect, LOGINS, NEW_PASSWORD, PASSWORD, USERNAME } from "../support/fixtures.mjs";
import { goto } from "../support/helium.mjs";
import { shadowNodes, shadowText } from "../cdp/closed-shadow.mjs";
// A temporary extension copy grants localhost, as the existing passkey fixture
// does. The production manifest and all real browser profiles remain untouched.
test.use({ loginSiteAccess: true });
const selector = "[data-apassy-login-suggestions]";
// A press reuses a recent owner check only after the panel was fully visible and in
// place for 500 ms (its guard against clickjacking). This leaves room for a busy runner.
const STEADY_WAIT = 1200;
// The page puts its own top-layer box over everything, which clicks pass through.
const coverPage = (page) => page.evaluate(() => {
  const cover = document.createElement("div"); cover.id = "attack-cover"; cover.popover = "manual";
  cover.style.cssText = "position:fixed;inset:0;margin:0;width:100vw;height:100vh;background:white;pointer-events:none";
  document.body.append(cover); cover.showPopover();
});
async function setup(h, path = "/typed") {
  h.setScenario({ vault: "unlocked", logins: LOGINS.map((l) => ({ ...l, site: l.site === "127.0.0.1" ? "localhost" : l.site })) });
  const page = await h.openGranted(path, "localhost");
  expect((await h.handle({ type: "login_access", url: page.url(), on: true })).on).toBe(true);
  return page;
}
async function choose(page, frame = page) {
  await expect(frame.locator(selector)).toHaveAttribute("data-state", "list");
  await expect(frame.locator(selector)).toBeVisible();
  await page.waitForTimeout(STEADY_WAIT);
  await frame.locator("#username").press("Alt+ArrowDown");
  await expect(frame.locator(selector)).toBeFocused();
  await page.keyboard.press("Enter");
}

test("menu aligns to the field, flips over Submit and follows scroll/resize", async ({ h }) => {
  const page = await setup(h);
  await page.setViewportSize({ width: 1000, height: 900 });
  await page.addStyleTag({ content: "body{margin:320px 200px;min-height:1500px}#username,#password{box-sizing:border-box;width:320px;height:40px;margin:8px 0}" });
  await page.focus("#password");
  await expect(page.locator(selector)).toHaveAttribute("data-state", "list");
  // Scroll/resize positioning is asynchronous; wait for the complete geometry.
  const checkGeometry = async () => expect(async () => {
    const field = await page.locator("#password").boundingBox();
    const menu = await page.locator(selector).boundingBox();
    expect(menu.x).toBeCloseTo(field.x, 0);
    // An autofill-style menu: as wide as the field, at most 248 px.
    expect(menu.width).toBeLessThanOrEqual(248);
    expect(menu.y + menu.height).toBeLessThanOrEqual(field.y);
  }).toPass({ timeout: 5000 });
  await checkGeometry();
  await page.evaluate(() => window.scrollTo(0, 40));
  await expect.poll(async () => (await page.locator(selector).boundingBox()).y).toBeLessThan(320);
  await checkGeometry();
  await page.setViewportSize({ width: 800, height: 850 });
  await checkGeometry();
});

test("focus retrieves metadata only, keyboard choice fills after explicit native request", async ({ h }) => {
  const page = await setup(h);
  await page.setViewportSize({ width: 320, height: 640 });
  await page.focus("#username");
  await expect.poll(() => h.requests("suggestions").length).toBeGreaterThan(0);
  expect(h.requests("fill")).toEqual([]);
  await expect(page.locator("#password")).toHaveValue("");
  await expect(page.locator(selector)).toHaveAttribute("data-state", "list");
  const menuBox = await page.locator(selector).boundingBox();
  expect(menuBox.x).toBeGreaterThanOrEqual(0);
  expect(menuBox.x + menuBox.width).toBeLessThanOrEqual(320);
  await page.screenshot({ path: test.info().outputPath("login-suggestions.png") });
  await page.emulateMedia({ colorScheme: "dark" });
  await page.screenshot({ path: test.info().outputPath("login-suggestions-dark.png") });
  await choose(page);
  await expect(page.locator("#password")).toHaveValue(PASSWORD);
  expect(h.requests("fill")).toHaveLength(1);
  // A key press never reuses a recent approval: Apassy asks the owner again.
  expect(Object.hasOwn(h.requests("fill")[0], "trusted_gesture")).toBe(false);
  await expect(page.locator("#username")).toHaveValue(USERNAME);
});

test("typing a username filters before choice and the second account fills", async ({ h }) => {
  const page = await setup(h);
  await page.fill("#username", "SECOND@");
  await expect.poll(() => h.requests("suggestions").some((r) => r.username === "SECOND@")).toBe(true);
  await choose(page);
  await expect(page.locator("#password")).toHaveValue(LOGINS[1].password);
  await expect(page.locator("#username")).toHaveValue(LOGINS[1].username);
});

test("same-origin iframe chooser fills only that frame document", async ({ h }) => {
  const page = await setup(h, "/same-frame");
  const frame = page.frameLocator("#frame");
  await frame.locator("#username").focus();
  await choose(page, frame);
  await expect(frame.locator("#password")).toHaveValue(PASSWORD);
  expect(h.requests("fill")).toHaveLength(1);
  // A key press never reuses a recent approval: Apassy asks the owner again.
  expect(Object.hasOwn(h.requests("fill")[0], "trusted_gesture")).toBe(false);
});

test("navigation during owner approval drops the password and retains a safe result", async ({ h }) => {
  const page = await setup(h);
  const before = await h.handle({ type: "state" });
  const barrier = h.holdReply("fill");
  try {
    await page.focus("#username");
    await choose(page);
    await expect.poll(() => h.requests("fill").length).toBe(1);
    await goto(page, h.url("/typed", "localhost"));
  } finally {
    h.releaseReply(barrier);
  }
  // Wait for the worker's actual nonsecret outcome, rather than a timed sleep.
  await expect.poll(async () => (await h.actionResult(before.tabId))?.code).toBe("page_changed");
  await expect(page.locator("#password")).toHaveValue("");
  const state = await h.handle({ type: "state" });
  expect(state.recent).toBeNull();
});

test("cross-origin embedded page uses explicit own-tab recovery, with no fill request", async ({ h }) => {
  const page = await setup(h, "/cross-frame");
  await page.frameLocator("#frame").locator("#username").focus();
  const state = await h.handle({ type: "state" });
  const result = await h.handle({ type: "fill", tabId: state.tabId, url: state.url, target: state.target, item: 7 });
  expect(result.ok).toBe(false);
  expect(result.message).toContain("own tab");
  expect(h.requests("fill")).toEqual([]);
});

test("Escape dismisses keyboard menu and restores the field without reopening", async ({ h }) => {
  const page = await setup(h);
  await page.focus("#username");
  await expect(page.locator(selector)).toHaveAttribute("data-state", "list");
  await page.locator("#username").press("Alt+ArrowDown");
  await page.keyboard.press("Escape");
  await expect(page.locator(selector)).toHaveCount(0);
  await expect(page.locator("#username")).toBeFocused();
  await page.locator("#username").press("Alt+ArrowDown");
  await expect(page.locator(selector)).toHaveAttribute("data-state", "list");
});

test("unlock alone never fills; the field still needs an explicit account choice", async ({ h }) => {
  const page = await setup(h);
  h.setScenario({ ...h.scenario(), vault: "locked" });
  await page.focus("#username");
  await expect(page.locator(selector)).toHaveAttribute("data-state", "recovery");
  h.setScenario({ ...h.scenario(), vault: "unlocked" });
  await page.waitForTimeout(200);
  expect(h.requests("fill")).toEqual([]);
  await expect(page.locator("#password")).toHaveValue("");
  // The recovery menu offers Open Apassy only. After unlocking, the owner closes it and
  // opens the menu again from the field.
  await page.locator("#username").press("Escape");
  await expect(page.locator(selector)).toHaveCount(0);
  await page.locator("#username").press("ArrowDown");
  await choose(page);
  await expect(page.locator("#password")).toHaveValue(PASSWORD);
});

test("turning off suggestions while approval waits prevents the pending fill", async ({ h }) => {
  const page = await setup(h);
  const before = await h.handle({ type: "state" });
  const barrier = h.holdReply("fill");
  try {
    await page.focus("#username");
    await choose(page);
    await expect.poll(() => h.requests("fill").length).toBe(1);
    expect((await h.handle({ type: "login_access", url: page.url(), on: false })).on).toBe(false);
  } finally {
    h.releaseReply(barrier);
  }
  await expect.poll(async () => (await h.actionResult(before.tabId))?.code).toBe("page_changed");
  await expect(page.locator("#password")).toHaveValue("");
  await expect(page.locator(selector)).toHaveCount(0);
});

// Sign-up forms: the panel leads with "Use Strong Password". Apassy makes the password
// and saves the login after its owner check (the mock host's "create"); only then are
// the new-password fields filled. Saved logins of the site stay below the button.
async function signupPage(h, path, create = {}) {
  h.setScenario({ vault: "unlocked", logins: LOGINS.map((l) => ({ ...l, site: l.site === "127.0.0.1" ? "localhost" : l.site })),
    create: { password: NEW_PASSWORD, ...create } });
  const page = await h.openGranted(path, "localhost");
  expect((await h.handle({ type: "login_access", url: page.url(), on: true })).on).toBe(true);
  return page;
}
async function useStrongPassword(page, field) {
  await expect(page.locator(selector)).toHaveAttribute("data-state", "signup");
  await page.waitForTimeout(STEADY_WAIT);
  // The first button of a sign-up panel is Use Strong Password, above the accounts.
  await page.locator(field).press("Alt+ArrowDown");
  await expect(page.locator(selector)).toBeFocused();
  await page.keyboard.press("Enter");
}
// A create that may reuse a recent approval (a mouse press on a steady panel, or the
// popup) has trusted_gesture; a key press on the panel does not.
const REUSE = { trusted_gesture: true };
const createRequest = (page, username, fields = {}) => ({
  v: 1, cmd: "create", url: page.url(), title: "localhost", username, length: 20, symbols: true, ...fields,
});

test("sign-up form: Use Strong Password saves in Apassy, then fills the password and its confirmation", async ({ h }) => {
  const page = await signupPage(h, "/signup");
  await page.fill("#email", "new@example.com");
  await expect.poll(() => h.requests("suggestions").some((r) => r.username === "new@example.com")).toBe(true);
  await page.focus("#new-password");
  await useStrongPassword(page, "#new-password");
  await expect(page.locator(selector)).toHaveAttribute("data-state", "success");
  await expect(page.locator("#new-password")).toHaveValue(NEW_PASSWORD);
  await expect(page.locator("#confirm-password")).toHaveValue(NEW_PASSWORD);
  await expect(page.locator("#email")).toHaveValue("new@example.com");
  await expect(page.locator("#search")).toHaveValue("");
  await expect(page.locator("#newsletter")).toHaveValue("");
  expect(h.requests("create")).toEqual([createRequest(page, "new@example.com")]);
  expect(h.requests("fill")).toEqual([]);
  expect(h.requests("save")).toEqual([]);
});

test("sign-up step with a read-only email: the panel saves that email; the field stays as it is", async ({ h }) => {
  const page = await signupPage(h, "/signup-readonly");
  await page.focus("#password");
  await expect(page.locator(selector)).toHaveAttribute("data-state", "signup");
  await page.screenshot({ path: test.info().outputPath("signup-panel.png") });
  await page.emulateMedia({ colorScheme: "dark" });
  await page.screenshot({ path: test.info().outputPath("signup-panel-dark.png") });
  await useStrongPassword(page, "#password");
  await expect(page.locator(selector)).toHaveAttribute("data-state", "success");
  await expect(page.locator("#password")).toHaveValue(NEW_PASSWORD);
  await expect(page.locator("#email")).toHaveValue("owner@example.com");
  expect(h.requests("create")).toEqual([createRequest(page, "owner@example.com")]);
});

test("sign-up: when the owner declines in Apassy, nothing is filled or saved", async ({ h }) => {
  const page = await signupPage(h, "/signup-readonly", { code: "cancelled" });
  await page.focus("#password");
  await useStrongPassword(page, "#password");
  await expect(page.locator(selector)).toHaveAttribute("data-state", "failure");
  await expect(page.locator("#password")).toHaveValue("");
  expect(h.requests("create")).toHaveLength(1);
  expect(h.requests("save")).toEqual([]);
});

test("sign-in and change-password forms keep the account list; only the sign-up form of a page leads with a new password", async ({ h }) => {
  const page = await signupPage(h, "/new-and-current");
  await page.focus("#password");
  await expect(page.locator(selector)).toHaveAttribute("data-state", "list");
  await page.focus("#new-password");
  await expect(page.locator(selector)).toHaveAttribute("data-state", "signup");
  await goto(page, h.url("/journey-password", "localhost"));
  await page.focus("#password");
  await expect(page.locator(selector)).toHaveAttribute("data-state", "list");
  expect(h.requests("create")).toEqual([]);
});

test("popup after the field lost focus: a page with two forms still leads with Use Strong Password", async ({ h }) => {
  const page = await signupPage(h, "/new-and-current");
  await page.fill("#join-email", "new@example.com");
  // The owner moves on with Tab: an owner choice, unlike a focus that a script makes.
  await page.locator("#join-email").press("Tab");
  await expect(page.locator("#new-password")).toBeFocused();
  await expect(page.locator(selector)).toHaveAttribute("data-state", "signup");
  // Opening the popup can take the focus from the page; a page may also blur its field.
  await page.evaluate(() => document.activeElement.blur());
  expect(await page.evaluate(() => document.activeElement === document.body)).toBe(true);
  const popup = await h.openPopupPage();
  await expect(popup.locator("#strong")).toContainText("Use Strong Password");
  await expect(popup.locator("#strong")).toContainText("Saves new@example.com");
  await expect(popup.locator("#new-open")).toHaveCount(0);
  await popup.locator("#strong").click();
  await expect(popup.locator("main h2")).toHaveText("Saved in Apassy");
  await expect(page.locator("#new-password")).toHaveValue(NEW_PASSWORD);
  await expect(page.locator("#join-email")).toHaveValue("new@example.com");
  await expect(page.locator("#password")).toHaveValue("");
  await expect(page.locator("#username")).toHaveValue("");
  expect(h.requests("create")).toEqual([createRequest(page, "new@example.com", REUSE)]);
});

// The popup's Use Strong Password is a password create: in a browser with remote control
// its wait says that Apassy asks each time (asks_each_time of bypass_status).
test("popup Use Strong Password in a browser with remote control says that Apassy asks each time", async ({ h }) => {
  const page = await signupPage(h, "/signup-readonly", { delayMs: 3000 });
  h.setScenario({ ...h.scenario(), remoteControl: true });
  await page.focus("#password");
  const popup = await h.openPopupPage();
  await expect(popup.locator("#strong")).toContainText("Use Strong Password");
  await expect.poll(() => h.answers("bypass_status").some((answer) => answer.ok)).toBe(true);
  await popup.locator("#strong").click();
  await expect(popup.locator("#note")).toHaveText("Asks each time: this browser allows remote control");
  await expect(popup.locator("main h2")).toHaveText("Saved in Apassy");
  await expect(page.locator("#password")).toHaveValue(NEW_PASSWORD);
});

// The guard of the inline actions: a press on a panel that the page covers still
// works, but without the trusted gesture, so Apassy asks the owner again.
test("inline press: a mouse press on a steady, uncovered panel reuses the owner check", async ({ h }) => {
  const page = await signupPage(h, "/signup-readonly");
  const cdp = await h.context.newCDPSession(page);
  await page.focus("#password");
  await expect(page.locator(selector)).toHaveAttribute("data-state", "signup");
  await page.waitForTimeout(STEADY_WAIT);
  await pressRow(cdp, "Use Strong Password");
  await expect(page.locator(selector)).toHaveAttribute("data-state", "success");
  expect(h.requests("create")).toEqual([createRequest(page, "owner@example.com", REUSE)]);
});

test("inline press: Use Strong Password under a page cover asks the owner again", async ({ h }) => {
  const page = await signupPage(h, "/signup-readonly");
  const cdp = await h.context.newCDPSession(page);
  await page.focus("#password");
  await expect(page.locator(selector)).toHaveAttribute("data-state", "signup");
  await page.waitForTimeout(STEADY_WAIT);
  await coverPage(page);
  await page.waitForTimeout(400);
  await pressRow(cdp, "Use Strong Password");
  await expect.poll(() => h.requests("create").length).toBe(1);
  expect(h.requests("create")).toEqual([createRequest(page, "owner@example.com")]);
});

// A mouse press on the account row whose text includes `title`, through CDP (the panel is a closed shadow root).
async function pressRow(cdp, title) {
  const nodes = await shadowNodes(cdp, "data-apassy-login-suggestions");
  const texts = (n) => [n.nodeType === 3 ? n.nodeValue : "", ...(n.children || []).flatMap(texts)];
  const row = nodes.find((n) => n.nodeName === "BUTTON" && texts(n).includes(title));
  if (!row) throw new Error(`no row for ${title}`);
  const { model } = await cdp.send("DOM.getBoxModel", { nodeId: row.nodeId });
  const q = model.content, x = (q[0] + q[2] + q[4] + q[6]) / 4, y = (q[1] + q[3] + q[5] + q[7]) / 4;
  for (const type of ["mousePressed", "mouseReleased"]) await cdp.send("Input.dispatchMouseEvent", { type, x, y, button: "left", clickCount: 1 });
}

for (const covered of [false, true]) {
  test(`inline press: Fill by mouse ${covered ? "under a page cover asks the owner again" : "on a steady panel reuses the owner check"}`, async ({ h }) => {
    const page = await setup(h);
    const cdp = await h.context.newCDPSession(page);
    await page.focus("#username");
    await expect(page.locator(selector)).toHaveAttribute("data-state", "list");
    await page.waitForTimeout(STEADY_WAIT);
    if (covered) { await coverPage(page); await page.waitForTimeout(400); }
    await pressRow(cdp, LOGINS[0].username);
    await expect.poll(() => h.requests("fill").length).toBe(1);
    expect(Object.hasOwn(h.requests("fill")[0], "trusted_gesture")).toBe(!covered);
    if (!covered) expect(h.requests("fill")[0].trusted_gesture).toBe(true);
  });
}

test("page CSS on the panel's host and on html and body cannot make the panel unreadable", async ({ h }) => {
  const page = await signupPage(h, "/signup-readonly");
  await page.addStyleTag({ content: `html, body, [data-apassy-login-suggestions] { color: transparent !important;
    font-size: 0 !important; letter-spacing: 40px !important; text-indent: -9999px !important; opacity: 0.05 !important;
    filter: blur(6px) !important; }` });
  await page.focus("#password");
  await expect(page.locator(selector)).toHaveAttribute("data-state", "signup");
  const host = await page.locator(selector).evaluate((el) => {
    const style = getComputedStyle(el);
    return { opacity: style.opacity, filter: style.filter, fontSize: style.fontSize, letterSpacing: style.letterSpacing, color: style.color };
  });
  expect(host.opacity).toBe("1");
  expect(host.filter).toBe("none");
  expect(host.fontSize).toBe("13px");
  expect(host.letterSpacing).toBe("normal");
  expect(host.color).not.toBe("rgba(0, 0, 0, 0)");
  // Inside the closed shadow root, through CDP: the menu and the Use Strong Password row.
  const cdp = await h.context.newCDPSession(page);
  const nodes = await shadowNodes(cdp, "data-apassy-login-suggestions");
  await cdp.send("CSS.enable");
  const computed = async (node) => Object.fromEntries((await cdp.send("CSS.getComputedStyleForNode", { nodeId: node.nodeId }))
    .computedStyle.map((p) => [p.name, p.value]));
  const texts = (n) => [n.nodeType === 3 ? n.nodeValue : "", ...(n.children || []).flatMap(texts)];
  const menu = await computed(nodes.find((n) => n.nodeName === "DIV" && (n.attributes || []).join(" ").includes("class menu")));
  const button = await computed(nodes.find((n) => n.nodeName === "BUTTON" && texts(n).includes("Use Strong Password")));
  for (const [name, style, size, color] of [["menu", menu, "13px", null], ["row", button, "13px", "rgb(29, 29, 31)"]]) {
    expect(style["font-size"], name).toBe(size);
    expect(style["letter-spacing"], name).toBe("normal");
    expect(style["text-indent"], name).toBe("0px");
    expect(style.opacity, name).toBe("1");
    expect(style.filter, name).toBe("none");
    expect(style.color, name).not.toBe("rgba(0, 0, 0, 0)");
    if (color) expect(style.color, name).toBe(color);
  }
});

test("popup: a field that a page script focused in another form is not taken for the owner's", async ({ h }) => {
  const page = await signupPage(h, "/new-and-current");
  // The owner clicks the sign-up password; then the page moves the focus to the sign-in form.
  await page.locator("#new-password").click();
  await page.evaluate(() => document.querySelector("#password").focus());
  let popup = await h.openPopupPage();
  await popup.locator("#save-open").click();
  await expect(popup.locator("#note")).toHaveText("Click the password field you want, then open Apassy.");
  await popup.close();
  // The owner clicks the sign-in password: now it is the owner's choice.
  await page.bringToFront();
  await page.locator("#password").click();
  popup = await h.openPopupPage();
  await popup.locator("#save-open").click();
  await expect(popup.locator("#save-form")).toBeVisible();
});

// After Use Strong Password the login is in Apassy: submitting the form offers nothing,
// also after the owner typed into the password field and deleted it again.
for (const edit of [false, true]) {
  test(`sign-up submit after Use Strong Password offers no save or update${edit ? ", also after a type-then-delete edit" : ""}`, async ({ h }) => {
    const page = await signupPage(h, "/offer/signup");
    await page.locator("#username").pressSequentially("new@example.test");
    await page.focus("#password");
    await useStrongPassword(page, "#password");
    await expect(page.locator(selector)).toHaveAttribute("data-state", "success");
    await expect(page.locator("#password")).toHaveValue(NEW_PASSWORD);
    await expect(page.locator("#confirm")).toHaveValue(NEW_PASSWORD);
    await expect(page.locator(selector)).toHaveCount(0);
    if (edit) {
      await page.locator("#password").press("End");
      await page.locator("#password").press("x");
      await page.locator("#password").press("Backspace");
      await expect(page.locator("#password")).toHaveValue(NEW_PASSWORD);
    }
    await page.locator("#submit").click();
    await page.waitForURL(/\/offer\/done/);
    await page.waitForTimeout(2500);
    await expect(page.locator("[data-apassy-save-offer]")).toHaveCount(0);
    expect(h.requests("save")).toEqual([]);
    expect(h.requests("update")).toEqual([]);
    expect(h.requests("create")).toHaveLength(1);
  });
}

// The waiting row's second line says why the app asks, only when the app's bypass_status
// answer has asks_each_time (a browser with remote control); otherwise it says that
// nothing is filled yet.
for (const remoteControl of [true, false]) {
  test(`the waiting state ${remoteControl ? "says" : "does not say"} that a browser with remote control asks each time`, async ({ h }) => {
    const page = await setup(h);
    h.setScenario({ ...h.scenario(), ...(remoteControl ? { remoteControl: true } : {}) });
    const cdp = await h.context.newCDPSession(page);
    const barrier = h.holdReply("fill");
    try {
      await page.focus("#username");
      await choose(page);
      await expect.poll(() => h.requests("fill").length).toBe(1);
      await expect.poll(() => h.answers("bypass_status").some((answer) => answer.ok)).toBe(true);
      if (remoteControl) {
        await expect.poll(() => shadowText(cdp, "data-apassy-login-suggestions")).toContain("Asks each time: this browser allows remote control");
      } else {
        await expect.poll(() => shadowText(cdp, "data-apassy-login-suggestions")).toContain("Confirm in Apassy");
        const text = await shadowText(cdp, "data-apassy-login-suggestions");
        expect(text).toContain("Nothing filled yet");
        expect(text).not.toContain("remote control");
      }
    } finally {
      h.releaseReply(barrier);
    }
    await expect(page.locator("#password")).toHaveValue(PASSWORD);
  });
}
