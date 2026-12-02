// PNGs of the sign-up panel and the popup states for the owner's review, at device
// scale 2, each cropped to the panel or popup plus about 40 px of page around it.
// Run by playwright.screenshots.config.mjs; the pages are the synthetic ones of
// support/pages.mjs (/signup-readonly is the Backblaze-like step: "Create your account.",
// a read-only email, one password field). Nothing here decides whether CI passes.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { test, expect, LOGINS, NEW_PASSWORD } from "../support/fixtures.mjs";

test.use({ loginSiteAccess: true });

const OUT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../review-screenshots");
fs.mkdirSync(OUT, { recursive: true });
const PANEL = "[data-apassy-login-suggestions]";
const MARGIN = 40;
// The panel lets a press count only after it was visible and still for 500 ms.
const STEADY_WAIT = 1200;

// A CDP session that renders the page at device scale 2.
async function retina(h, page, width, height) {
  const cdp = await h.context.newCDPSession(page);
  await cdp.send("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 2, mobile: false });
  return cdp;
}

// Saves `name`.png: the box of `locator` plus MARGIN, kept inside the viewport.
async function shoot(page, cdp, locator, name) {
  const box = await locator.boundingBox();
  if (!box) throw new Error(`${name}: nothing to capture`);
  const view = await page.evaluate(() => ({ width: innerWidth, height: innerHeight }));
  const x = Math.max(0, box.x - MARGIN), y = Math.max(0, box.y - MARGIN);
  const clip = { x, y, width: Math.min(view.width, box.x + box.width + MARGIN) - x,
    height: Math.min(view.height, box.y + box.height + MARGIN) - y, scale: 1 };
  // Let a theme change or a redraw paint first.
  await page.evaluate(() => new Promise((resolve) => requestAnimationFrame(() => requestAnimationFrame(resolve))));
  const { data } = await cdp.send("Page.captureScreenshot", { format: "png", clip });
  fs.writeFileSync(path.join(OUT, `${name}.png`), Buffer.from(data, "base64"));
}

const localLogins = (logins) => logins.map((l) => ({ ...l, site: l.site === "127.0.0.1" ? "localhost" : l.site }));

// A sign-up page with the field panel open on its password field.
async function signupPanel(h, pathname, create = {}) {
  h.setScenario({ vault: "unlocked", logins: [], create: { password: NEW_PASSWORD, ...create } });
  const page = await h.openGranted(pathname, "localhost");
  expect((await h.handle({ type: "login_access", url: page.url(), on: true })).on).toBe(true);
  const cdp = await retina(h, page, 900, 640);
  await page.focus("#password");
  await expect(page.locator(PANEL)).toHaveAttribute("data-state", "signup");
  return { page, cdp };
}

// Use Strong Password from the keyboard, after the panel was still long enough.
async function useStrongPassword(page) {
  await page.waitForTimeout(STEADY_WAIT);
  await page.locator("#password").press("Alt+ArrowDown");
  await page.keyboard.press("Enter");
}

test("1 and 9: the sign-up panel idle, and its primary button with keyboard focus", async ({ h }) => {
  const { page, cdp } = await signupPanel(h, "/signup-readonly");
  const panel = page.locator(PANEL);
  await shoot(page, cdp, panel, "01-signup-panel-light");
  await page.emulateMedia({ colorScheme: "dark" });
  await shoot(page, cdp, panel, "01-signup-panel-dark");
  // Alt+Down moves the keyboard focus to the first button: Use Strong Password.
  await page.locator("#password").press("Alt+ArrowDown");
  await expect(panel).toBeFocused();
  await shoot(page, cdp, panel, "09-primary-focus-dark");
  await page.emulateMedia({ colorScheme: "light" });
  await shoot(page, cdp, panel, "09-primary-focus-light");
});

test("2 and 3: waiting for the owner check, then saved", async ({ h }) => {
  const { page, cdp } = await signupPanel(h, "/signup-readonly");
  const panel = page.locator(PANEL);
  const barrier = h.holdReply("create");
  try {
    await useStrongPassword(page);
    await expect(panel).toHaveAttribute("data-state", "waiting");
    await shoot(page, cdp, panel, "02-waiting-light");
  } finally {
    h.releaseReply(barrier);
  }
  await expect(panel).toHaveAttribute("data-state", "success");
  await shoot(page, cdp, panel, "03-saved-light");
});

test("4: not saved (the owner cancelled in Apassy)", async ({ h }) => {
  const { page, cdp } = await signupPanel(h, "/signup-readonly", { code: "cancelled" });
  const panel = page.locator(PANEL);
  await useStrongPassword(page);
  await expect(panel).toHaveAttribute("data-state", "failure");
  await shoot(page, cdp, panel, "04-not-saved-light");
});

test("5: saved, confirmation not filled, with Show saved login", async ({ h }) => {
  const { page, cdp } = await signupPanel(h, "/signup-rerender");
  const panel = page.locator(PANEL);
  await useStrongPassword(page);
  await expect(panel).toHaveAttribute("data-state", "partial");
  await shoot(page, cdp, panel, "05-confirmation-not-filled-light");
});

test("6: the empty state on a sign-in page", async ({ h }) => {
  h.setScenario({ vault: "unlocked", logins: [] });
  const page = await h.openGranted("/typed", "localhost");
  expect((await h.handle({ type: "login_access", url: page.url(), on: true })).on).toBe(true);
  const cdp = await retina(h, page, 900, 640);
  await page.focus("#username");
  const panel = page.locator(PANEL);
  await expect(panel).toHaveAttribute("data-state", "empty");
  await shoot(page, cdp, panel, "06-empty-sign-in-light");
  await page.emulateMedia({ colorScheme: "dark" });
  await shoot(page, cdp, panel, "06-empty-sign-in-dark");
});

test("7: the popup on a sign-up page leads with Use Strong Password", async ({ h }) => {
  h.setScenario({ vault: "unlocked", logins: [], create: { password: NEW_PASSWORD } });
  const page = await h.openGranted("/signup-readonly", "localhost");
  expect((await h.handle({ type: "login_access", url: page.url(), on: true })).on).toBe(true);
  await page.focus("#password");
  const popup = await h.openPopupPage();
  const cdp = await retina(h, popup, 440, 520);
  await expect(popup.locator("#strong")).toHaveText("Use Strong Password");
  const body = popup.locator("body");
  await shoot(popup, cdp, body, "07-popup-signup-light");
  await popup.emulateMedia({ colorScheme: "dark" });
  await shoot(popup, cdp, body, "07-popup-signup-dark");
});

test("8: the popup's several-forms message", async ({ h }) => {
  // Two forms and no field focused or remembered: the popup cannot choose one.
  h.setScenario({ vault: "unlocked", logins: localLogins(LOGINS) });
  await h.openGranted("/new-and-current", "localhost");
  const popup = await h.openPopupPage();
  const cdp = await retina(h, popup, 440, 520);
  await popup.locator("#save-open").click();
  await expect(popup.locator("#note")).toHaveText("Click the password field you want, then open Apassy.");
  await shoot(popup, cdp, popup.locator("body"), "08-popup-several-forms-light");
});
