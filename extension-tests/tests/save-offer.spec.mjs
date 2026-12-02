import { test, expect, passwordSha256, OFFER_PASSWORD, LOGINS } from "../support/fixtures.mjs";
import { shadowText, shadowButton } from "../cdp/closed-shadow.mjs";
test.use({ loginSiteAccess: true });
const banner = "data-apassy-save-offer";
// The first status of an offer, until it takes a press.
const OFFER_WAITS = "Saving needs your approval in Apassy.";
// The status after a trusted press that the visibility guard refused.
const NOT_VISIBLE = "Apassy could not confirm this box is fully visible.";
// A save starts two mock hosts (status, then save): slow on a busy macOS runner.
const HOST_WAIT = { timeout: 20_000 };
async function setup(h, path, existing = false) {
  h.setScenario({ vault: "unlocked", logins: existing ? [{ ...LOGINS[0], site: "localhost" }] : [] });
  const page = await h.openGranted(path, "localhost");
  await h.handle({ type: "login_access", on: true });
  const cdp = await h.context.newCDPSession(page);
  await expect.poll(() => page.evaluate(() => !!document.querySelector("form"))).toBe(true);
  return { page, cdp };
}
async function type(page, selector, value) {
  await page.locator(selector).pressSequentially(value);
}
// The banner takes a press only after it was fully visible for 250 ms (its guard against
// clickjacking), which a busy runner can delay past the pause of shadowButton. Press until
// the banner says that it took the press: its buttons are then off, so none acts twice.
async function press(cdp, label) {
  const until = Date.now() + 10_000;
  for (;;) {
    await shadowButton(cdp, banner, label);
    const text = await shadowText(cdp, banner);
    if (!text.includes(OFFER_WAITS) && !text.includes(NOT_VISIBLE)) return;
    if (Date.now() >= until) throw new Error(`the save offer did not take ${label}: ${text}`);
  }
}
// Press a button of a banner whose status does not change on a press (a blocked offer),
// until `done` holds: a refused press (see press) is simply pressed again.
async function pressUntil(cdp, label, done) {
  const until = Date.now() + 15_000;
  for (;;) {
    await shadowButton(cdp, banner, label);
    for (const end = Date.now() + 1500; Date.now() < end;) {
      if (await done()) return;
      await new Promise((r) => setTimeout(r, 100));
    }
    if (Date.now() >= until) throw new Error(`the save offer did not take ${label}: ${await shadowText(cdp, banner)}`);
  }
}
async function submitTyped(page, username = "new@example.test") {
  await type(page, "#username", username); await type(page, "#password", OFFER_PASSWORD);
  await page.locator("#submit").click();
}
for (const path of ["signin", "signup", "xhr", "click", "change", "step1", "replace"]) {
  test(`typed ${path} offers ${path === "change" ? "update" : "save"} after navigation or a fetch transition`, async ({ h }) => {
    const existing = path === "change";
    const { page, cdp } = await setup(h, "/offer/" + path, existing);
    await type(page, "#username", existing ? LOGINS[0].username : "new@example.test");
    if (path === "step1") {
      await page.locator("#submit").click(); await expect(page).toHaveURL(/\/offer\/step2/);
      await expect(page.locator("[data-apassy-save-offer]")).toHaveCount(0);
    }
    if (path === "change") await type(page, "#current", "synthetic-old");
    await type(page, "#password", OFFER_PASSWORD);
    if (["signup", "change"].includes(path)) await type(page, "#confirm", OFFER_PASSWORD);
    await page.locator("#submit").click();
    await expect.poll(() => shadowText(cdp, banner)).toContain(existing ? "Update the password in Apassy?" : "Save this login in Apassy?");
    expect(h.requests("save")).toEqual([]); expect(h.requests("update")).toEqual([]);
    expect(await page.locator("[data-apassy-save-offer]").evaluate((el) => el.shadowRoot)).toBeNull();
    const command = existing ? "update" : "save";
    await press(cdp, existing ? "Update" : "Save");
    // The host's answer, then the banner: no fixed time for two host starts.
    await expect.poll(() => h.answers(command).length, HOST_WAIT).toBe(1);
    expect(h.answers(command)[0].ok).toBe(true);
    await expect.poll(() => shadowText(cdp, banner)).toContain(existing ? "Login updated" : "Login saved");
    const request = h.requests(command)[0];
    expect(request.trusted_gesture).toBe(true); expect(request.password).toBe("[redacted]");
    expect(request.password_sha256).toBe(passwordSha256(OFFER_PASSWORD));
    expect(request.username).toBe(existing ? LOGINS[0].username : "new@example.test");
  });
}
test("Apassy fill without editing never offers", async ({ h }) => {
  const { page, cdp } = await setup(h, "/offer/signin", true);
  await page.focus("#username"); const state = await h.handle({ type: "state" });
  expect((await h.handle({ type: "fill", tabId: state.tabId, url: state.url, target: state.target, item: 7 })).ok).toBe(true);
  await page.locator("#submit").click(); await expect(page).toHaveURL(/\/offer\/done/);
  await expect(page.locator("[data-apassy-save-offer]")).toHaveCount(0);
  expect(h.requests("save")).toEqual([]); expect(h.requests("update")).toEqual([]);
  expect(await shadowText(cdp, banner)).toBe("");
});
test("an untrusted click after trusted typing cannot stage an offer", async ({ h }) => {
  const { page } = await setup(h, "/offer/signin");
  await type(page, "#username", "new@example.test"); await type(page, "#password", OFFER_PASSWORD);
  await page.evaluate(() => document.querySelector("#submit").click());
  await expect(page).toHaveURL(/\/offer\/done/);
  await expect(page.locator("[data-apassy-save-offer]")).toHaveCount(0);
  expect(h.requests("save")).toEqual([]);
});
test("hidden hosts and pointer-transparent top-layer overlays cannot clickjack Save", async ({ h }) => {
  const { page, cdp } = await setup(h, "/offer/xhr");
  await type(page, "#username", "new@example.test"); await type(page, "#password", OFFER_PASSWORD);
  await page.locator("#submit").click();
  await expect.poll(() => shadowText(cdp, banner)).toContain("Save this login");
  await page.evaluate(() => {
    document.querySelector("[data-apassy-save-offer]").style.opacity = "0";
  });
  await shadowButton(cdp, banner, "Save"); expect(h.requests("save")).toEqual([]);
  await page.evaluate(() => {
    document.querySelector("[data-apassy-save-offer]").style.opacity = "1";
    const cover = document.createElement("div"); cover.id = "attack-cover"; cover.popover = "manual";
    cover.style.cssText = "position:fixed;inset:0;margin:0;width:100vw;height:100vh;background:white;pointer-events:none";
    document.body.append(cover); cover.showPopover();
  });
  await shadowButton(cdp, banner, "Save"); expect(h.requests("save")).toEqual([]);
  await page.evaluate(() => document.getElementById("attack-cover").remove());
  await press(cdp, "Save");
  await expect.poll(() => h.requests("save").length, HOST_WAIT).toBe(1);
});
test("Never excludes the site after reload and can be undone in toolbar settings", async ({ h }) => {
  const { page, cdp } = await setup(h, "/offer/signin");
  await type(page, "#username", "new@example.test"); await type(page, "#password", OFFER_PASSWORD);
  await page.locator("#submit").click(); await expect.poll(() => shadowText(cdp, banner)).toContain("Save this login");
  await press(cdp, "Never for this site");
  await expect.poll(async () => (await h.handle({ type: "login_access_state" })).siteOff).toBe(true);
  await expect(page.locator("[data-apassy-save-offer]")).toHaveCount(0);
  await page.goto(h.url("/offer/signin", "localhost"));
  await type(page, "#username", "new@example.test"); await type(page, "#password", OFFER_PASSWORD);
  await page.locator("#submit").click(); await expect(page).toHaveURL(/\/offer\/done/);
  await expect(page.locator("[data-apassy-save-offer]")).toHaveCount(0);
  await expect.poll(async () => (await h.handle({ type: "login_access_state" })).siteOff).toBe(true);
  await h.handle({ type: "login_site", url: page.url(), on: true });
  await expect.poll(async () => (await h.handle({ type: "login_access_state" })).siteOff).toBe(false);
});

for (const [name, scenario, reason] of [
  ["a locked vault", { vault: "locked" }, "Apassy is locked. Unlock it, then press Save."],
  ["no open vault", { vault: "none" }, "No vault is open in Apassy. Open one, then press Save."],
  ["Apassy not running", { notRunning: true }, "Apassy is not running. Open it, then press Save."],
]) {
  test(`with ${name} the offer still shows, names the reason, and Save asks again`, async ({ h }) => {
    const { page, cdp } = await setup(h, "/offer/xhr");
    h.setScenario({ ...scenario, logins: [] });
    await submitTyped(page);
    await expect.poll(() => shadowText(cdp, banner)).toContain(reason);
    expect(await shadowText(cdp, banner)).toContain("Show Apassy");
    expect(h.requests("save")).toEqual([]);
    // Save while still blocked: the app is asked again, the reason comes back, nothing is saved.
    const asked = h.requests("suggestions").length;
    await pressUntil(cdp, "Save", async () => h.requests("suggestions").length > asked && (await shadowText(cdp, banner)).includes(reason));
    expect(h.requests("save")).toEqual([]);
    // Fixed in the app: the next Save proceeds to the save and its owner check.
    h.setScenario({ vault: "unlocked", logins: [] });
    await pressUntil(cdp, "Save", async () => h.requests("save").length === 1);
    await expect.poll(() => shadowText(cdp, banner), HOST_WAIT).toContain("Login saved");
    const request = h.requests("save")[0];
    expect(request.trusted_gesture).toBe(true); expect(request.password).toBe("[redacted]");
    expect(request.password_sha256).toBe(passwordSha256(OFFER_PASSWORD));
  });
}
test("Show Apassy on a blocked offer brings the app forward and keeps the offer", async ({ h }) => {
  const { page, cdp } = await setup(h, "/offer/xhr");
  h.setScenario({ vault: "locked", logins: [] });
  await submitTyped(page);
  await expect.poll(() => shadowText(cdp, banner)).toContain("Apassy is locked.");
  await pressUntil(cdp, "Show Apassy", async () => h.requests("show").length === 1);
  await expect.poll(() => shadowText(cdp, banner)).toContain("Apassy is locked. Unlock it, then press Save.");
  expect(h.requests("save")).toEqual([]);
  expect(JSON.stringify(h.requests())).not.toContain(OFFER_PASSWORD);
});
test("several saved logins with the typed username show why and offer only Close", async ({ h }) => {
  const { page, cdp } = await setup(h, "/offer/xhr");
  h.setScenario({ vault: "unlocked", logins: [{ ...LOGINS[0], site: "localhost" }, { ...LOGINS[0], item: 70, title: "Copy", site: "localhost" }] });
  await submitTyped(page, LOGINS[0].username);
  await expect.poll(() => shadowText(cdp, banner)).toContain("Several logins in Apassy use this username. Update the right one in Apassy.");
  const text = await shadowText(cdp, banner);
  expect(text).toContain("Apassy cannot choose the login"); expect(text).toContain("Close");
  expect(text).not.toContain("Not now"); expect(text).not.toContain("Never for this site");
  await pressUntil(cdp, "Close", async () => (await page.locator("[data-apassy-save-offer]").count()) === 0);
  expect(h.requests("save")).toEqual([]); expect(h.requests("update")).toEqual([]);
});
test("a press refused by the visibility guard says why", async ({ h }) => {
  const { page, cdp } = await setup(h, "/offer/xhr");
  await submitTyped(page);
  await expect.poll(() => shadowText(cdp, banner)).toContain("Save this login");
  await page.evaluate(() => {
    const cover = document.createElement("div"); cover.id = "attack-cover"; cover.popover = "manual";
    cover.style.cssText = "position:fixed;inset:0;margin:0;width:100vw;height:100vh;background:white;pointer-events:none";
    document.body.append(cover); cover.showPopover();
  });
  await shadowButton(cdp, banner, "Save");
  await expect.poll(() => shadowText(cdp, banner)).toContain(`${NOT_VISIBLE} Close anything covering it, then press Save again.`);
  expect(h.requests("save")).toEqual([]);
  await page.evaluate(() => document.getElementById("attack-cover").remove());
  await press(cdp, "Save");
  await expect.poll(() => h.requests("save").length, HOST_WAIT).toBe(1);
});
test("a page that only clears the password field offers nothing", async ({ h }) => {
  // A failed sign-in often clears the password and keeps the form: no offer, so a
  // mistyped password cannot replace a saved one.
  const { page } = await setup(h, "/offer/clear");
  await submitTyped(page);
  await expect(page.locator("#status")).toHaveText("Signed in");
  await page.waitForTimeout(2500);
  await expect(page.locator("[data-apassy-save-offer]")).toHaveCount(0);
  expect(h.requests("save")).toEqual([]); expect(h.requests("update")).toEqual([]);
});
test("the save banner closes the account suggestions and keeps them closed", async ({ h }) => {
  // A saved login for the site, so the field has a menu (with nothing saved it has none).
  const { page, cdp } = await setup(h, "/offer/replace", true);
  const suggestions = page.locator("[data-apassy-login-suggestions]");
  await page.locator("#username").click();
  await expect(suggestions).toHaveCount(1);
  await submitTyped(page);
  await expect.poll(() => shadowText(cdp, banner)).toContain("Save this login in Apassy?");
  await expect(suggestions).toHaveCount(0);
  // Focus on a login field asks for no suggestions and opens no panel while the banner is up.
  const asked = h.requests("suggestions").length;
  await page.locator("#username").click();
  await page.waitForTimeout(1000);
  await expect(suggestions).toHaveCount(0);
  expect(h.requests("suggestions").length).toBe(asked);
});
// A save from a browser with remote control waits with why the app asks: the app's
// bypass_status answer has asks_each_time.
test("a save in a browser with remote control says that Apassy asks each time", async ({ h }) => {
  const { page, cdp } = await setup(h, "/offer/signin");
  h.setScenario({ ...h.scenario(), remoteControl: true, save: { delayMs: 4000 } });
  await submitTyped(page);
  await expect.poll(() => shadowText(cdp, banner)).toContain("Save this login in Apassy?");
  await press(cdp, "Save");
  await expect.poll(() => shadowText(cdp, banner), HOST_WAIT).toContain("Asks each time: this browser allows remote control");
  await expect.poll(() => h.answers("save").length, HOST_WAIT).toBe(1);
  await expect.poll(() => shadowText(cdp, banner)).toContain("Login saved");
});
