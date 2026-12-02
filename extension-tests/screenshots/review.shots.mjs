// PNGs of the field menu and the popup for the owner's review, at device scale 2, in
// light and dark, each cropped to the menu, the field or the popup plus about 40 px of
// page around it. Run by playwright.screenshots.config.mjs; the pages are the synthetic
// ones of support/pages.mjs (/signup-readonly is the Backblaze-like step: "Create your
// account.", a read-only email, one password field). Nothing here decides whether CI passes.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { test, expect, LOGINS, NEW_PASSWORD } from "../support/fixtures.mjs";
import { shadowText } from "../cdp/closed-shadow.mjs";

test.use({ loginSiteAccess: true });

const OUT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../review-screenshots");
fs.mkdirSync(OUT, { recursive: true });
const MENU = "[data-apassy-login-suggestions]";
const MARK = "[data-apassy-login-button]";
const MARGIN = 40;
// The menu lets a press count only after it was visible and still for 500 ms.
const STEADY_WAIT = 1200;
const localLogins = (logins) => logins.map((l) => ({ ...l, site: l.site === "127.0.0.1" ? "localhost" : l.site }));

// A CDP session that renders the page at device scale 2.
async function retina(h, page, width, height) {
  const cdp = await h.context.newCDPSession(page);
  await cdp.send("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 2, mobile: false });
  return cdp;
}

// Saves `name`-light.png and `name`-dark.png: the box of `locator` plus MARGIN, kept
// inside the viewport.
async function shootBoth(page, cdp, locator, name) {
  for (const scheme of ["light", "dark"]) {
    await page.emulateMedia({ colorScheme: scheme });
    // Let the theme change or a redraw paint first.
    await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
    const box = await locator.boundingBox();
    if (!box) throw new Error(`${name}: nothing to capture`);
    const view = await page.evaluate(() => ({ width: innerWidth, height: innerHeight }));
    const x = Math.max(0, box.x - MARGIN), y = Math.max(0, box.y - MARGIN);
    const clip = { x, y, width: Math.min(view.width, box.x + box.width + MARGIN) - x,
      height: Math.min(view.height, box.y + box.height + MARGIN) - y, scale: 1 };
    const { data } = await cdp.send("Page.captureScreenshot", { format: "png", clip });
    fs.writeFileSync(path.join(OUT, `${name}-${scheme}.png`), Buffer.from(data, "base64"));
  }
  await page.emulateMedia({ colorScheme: "light" });
}

async function open(h, pathname, scenario) {
  h.setScenario({ vault: "unlocked", logins: [], ...scenario });
  const page = await h.openGranted(pathname, "localhost");
  // Fields of a usual size (the bare test pages use the browser's small default).
  await page.addStyleTag({ content: "body{font:14px system-ui;margin:24px}input{box-sizing:border-box;width:260px;height:32px;padding:0 10px;font:14px system-ui;border:1px solid #b9b9c0;border-radius:6px;margin:4px 0 12px}" });
  expect((await h.handle({ type: "login_access", url: page.url(), on: true })).on).toBe(true);
  return { page, cdp: await retina(h, page, 900, 640) };
}
// The sign-up page with the menu open on its password field.
async function signup(h, create = {}, pathname = "/signup-readonly", extra = {}) {
  const opened = await open(h, pathname, { create: { password: NEW_PASSWORD, ...create }, ...extra });
  await opened.page.focus("#password");
  await expect(opened.page.locator(MENU)).toHaveAttribute("data-state", "signup");
  return opened;
}
// Use Strong Password from the keyboard (which always asks again in Apassy).
async function useStrongPassword(page) {
  await page.waitForTimeout(STEADY_WAIT);
  await page.locator("#password").press("Alt+ArrowDown");
  await page.keyboard.press("Enter");
}

test("01 and 09: sign-up, idle and with the keyboard focus on its row", async ({ h }) => {
  const { page, cdp } = await signup(h);
  const menu = page.locator(MENU);
  await shootBoth(page, cdp, menu, "01-signup");
  await page.locator("#password").press("Alt+ArrowDown");
  await expect(menu).toBeFocused();
  await shootBoth(page, cdp, menu, "09-keyboard-focus");
});

test("02 and 03: waiting for the owner check, then saved", async ({ h }) => {
  const { page, cdp } = await signup(h);
  const menu = page.locator(MENU);
  const barrier = h.holdReply("create");
  try {
    await useStrongPassword(page);
    await expect(menu).toHaveAttribute("data-state", "waiting");
    await shootBoth(page, cdp, menu, "02-waiting");
  } finally {
    h.releaseReply(barrier);
  }
  await expect(menu).toHaveAttribute("data-state", "success");
  await shootBoth(page, cdp, menu, "03-saved");
});

test("04: not saved (declined in Apassy)", async ({ h }) => {
  const { page, cdp } = await signup(h, { code: "cancelled" });
  await useStrongPassword(page);
  await expect(page.locator(MENU)).toHaveAttribute("data-state", "failure");
  await shootBoth(page, cdp, page.locator(MENU), "04-not-saved");
});

test("05: partly filled, with Fill Again", async ({ h }) => {
  const { page, cdp } = await signup(h, {}, "/signup-rerender");
  await useStrongPassword(page);
  await expect(page.locator(MENU)).toHaveAttribute("data-state", "partial");
  await shootBoth(page, cdp, page.locator(MENU), "05-partly-filled");
});

test("06: sign-in with nothing saved: no menu, only the dimmed mark in the field", async ({ h }) => {
  const { page, cdp } = await open(h, "/typed");
  await page.focus("#username");
  await expect(page.locator(MARK)).toHaveCount(1);
  await page.waitForTimeout(400);
  await expect(page.locator(MENU)).toHaveCount(0);
  await shootBoth(page, cdp, page.locator("#username"), "06-sign-in-nothing-saved");
});

test("07: the popup on a sign-up page leads with Use Strong Password", async ({ h }) => {
  h.setScenario({ vault: "unlocked", logins: [], create: { password: NEW_PASSWORD } });
  const page = await h.openGranted("/signup-readonly", "localhost");
  expect((await h.handle({ type: "login_access", url: page.url(), on: true })).on).toBe(true);
  await page.focus("#password");
  const popup = await h.openPopupPage();
  const cdp = await retina(h, popup, 440, 520);
  await expect(popup.locator("#strong")).toContainText("Use Strong Password");
  await shootBoth(popup, cdp, popup.locator("body"), "07-popup-signup");
});

test("08: the popup's several-forms message", async ({ h }) => {
  // Two forms and no field focused or chosen: the popup cannot choose one.
  h.setScenario({ vault: "unlocked", logins: localLogins(LOGINS) });
  await h.openGranted("/new-and-current", "localhost");
  const popup = await h.openPopupPage();
  const cdp = await retina(h, popup, 440, 520);
  await popup.locator("#save-open").click();
  await expect(popup.locator("#note")).toHaveText("Click the password field you want, then open Apassy.");
  await shootBoth(popup, cdp, popup.locator("body"), "08-popup-several-forms");
});

test("10: sign-in with saved accounts, the first one ready for Enter", async ({ h }) => {
  const { page, cdp } = await open(h, "/typed", { logins: localLogins(LOGINS) });
  await page.focus("#password");
  await expect(page.locator(MENU)).toHaveAttribute("data-state", "list");
  await shootBoth(page, cdp, page.locator(MENU), "10-sign-in-accounts");
  // The popup's account rows.
  const popup = await h.openPopupPage();
  const popupCdp = await retina(h, popup, 440, 520);
  await expect(popup.locator("button.login")).toHaveCount(2);
  await shootBoth(popup, popupCdp, popup.locator("body"), "10-popup-accounts");
});

test("11: waiting in a browser that allows remote control", async ({ h }) => {
  const { page, cdp } = await signup(h, {}, "/signup-readonly", { remoteControl: true });
  const barrier = h.holdReply("create");
  try {
    await useStrongPassword(page);
    await expect.poll(() => shadowText(cdp, "data-apassy-login-suggestions")).toContain("remote control");
    await shootBoth(page, cdp, page.locator(MENU), "11-waiting-remote-control");
  } finally {
    h.releaseReply(barrier);
  }
});

test("12: an error: Apassy is locked", async ({ h }) => {
  const { page, cdp } = await open(h, "/typed", { vault: "locked", logins: localLogins(LOGINS) });
  await page.focus("#password");
  await expect(page.locator(MENU)).toHaveAttribute("data-state", "recovery");
  await shootBoth(page, cdp, page.locator(MENU), "12-locked");
});
