// Opt-in rejection check of the signed Apassy browser host and caller guard.
//
// Playwright drives Helium over --remote-debugging-pipe and loads the extension
// with --load-extension. The unpacked copy has the key of the store extension,
// so Helium gives the host the expected origin. That is the forgery that the
// guard refuses (docs/contracts/browser-v1.md, section 9.4): the signed host
// must answer `unsupported` to every passkey and code request, and the app must
// never see one.
//
// A release host reads no socket override: it uses the fixed browser.sock in the
// data folder of the home that the user database names. When nothing is there,
// the test plants a fake app of this user on that path: the guard refuses it as
// the app before the host writes a byte, `status` too. When an Apassy app is
// there, the test leaves it alone and only checks that the host answers.
//
// This test cannot accept anything: a browser that Playwright starts is never a
// normal browser for the guard. The positive check is manual, in Helium started
// from the Finder or the Dock, with the extension from the Chrome Web Store.
//
// Set APASSY_NATIVE_TEST_BUNDLE to an Apassy.app whose host and guard carry the
// Developer ID signature of the Apassy team. The fake app answers `status`; no
// vault and no real browser profile is used, and an existing socket is never
// replaced or removed.

import { test, expect, chromium } from "@playwright/test";
import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const BUNDLE = process.env.APASSY_NATIVE_TEST_BUNDLE;
const HELIUM = "/Applications/Helium.app/Contents/MacOS/Helium";
const ID = "bbnpgnjnfjlbgggmpnhejpmfjhmmhiih";
const ORIGIN = `chrome-extension://${ID}/`;
const TEAM = "7S3F9767BM";

// The team of a valid signed program, from `codesign -dv` (it writes to standard error).
function team(program) {
  execFileSync("/usr/bin/codesign", ["--verify", "--strict", program]);
  const info = spawnSync("/usr/bin/codesign", ["-dv", "--verbose=2", program], { encoding: "utf8" });
  return /^TeamIdentifier=(\S+)$/m.exec(info.stderr)?.[1];
}

// A fake app on browser.sock: it records each request and answers `status`.
function startApp(socket, requests) {
  const server = net.createServer((connection) => {
    let buffer = "";
    connection.on("data", (chunk) => {
      buffer += chunk;
      const end = buffer.indexOf("\n");
      if (end < 0) return;
      const request = JSON.parse(buffer.slice(0, end));
      requests.push(request.cmd);
      const answer = request.cmd === "status"
        ? { ok: true, code: "ok", message: "ok", data: { type: "status", vault: "locked", version: "test" } }
        : { ok: false, code: "refused", message: "the test app answers nothing else", data: { type: "none" } };
      connection.end(JSON.stringify(answer) + "\n");
    });
  });
  return new Promise((resolve) => server.listen(socket, () => resolve(server)));
}

// One request over a native port of its own, from the service worker.
function ask(worker, message) {
  return worker.evaluate((message) => new Promise((resolve) => {
    const port = chrome.runtime.connectNative("com.wydrox.apassy");
    const timer = setTimeout(() => {
      port.disconnect();
      resolve({ code: "test_timeout" });
    }, 30_000);
    port.onMessage.addListener((answer) => {
      clearTimeout(timer);
      port.disconnect();
      resolve(answer);
    });
    port.onDisconnect.addListener(() => {
      clearTimeout(timer);
      resolve({ code: "disconnected", message: chrome.runtime.lastError?.message });
    });
    port.postMessage(message);
  }), message);
}

const b64 = (bytes) => Buffer.from(bytes).toString("base64");
const b64url = (bytes) => Buffer.from(bytes).toString("base64url");

test("the signed host refuses passkeys and codes from a browser started with test switches", async () => {
  test.skip(!BUNDLE, "Requires an Apassy.app signed by the Apassy team.");
  test.setTimeout(120_000);
  const bundle = fs.realpathSync(BUNDLE);
  const host = path.join(bundle, "Contents/MacOS/apassy-browser-host");
  const guard = path.join(bundle, "Contents/MacOS/apassy-browser-guard");
  // An unsigned or ad hoc guard refuses everything; that would prove nothing here.
  expect(team(host)).toBe(TEAM);
  expect(team(guard)).toBe(TEAM);

  const root = fs.mkdtempSync(path.join(os.tmpdir(), "aps-"));
  const profile = path.join(root, "profile");
  const hosts = path.join(profile, "NativeMessagingHosts");
  fs.mkdirSync(hosts, { recursive: true });
  fs.writeFileSync(path.join(hosts, "com.wydrox.apassy.json"), JSON.stringify({
    name: "com.wydrox.apassy", description: "Apassy rejection check",
    path: host, type: "stdio", allowed_origins: [ORIGIN],
  }));
  const extension = path.resolve(HERE, "../../extension");
  const requests = [];
  // The fixed socket of a release build (src/browser/wire.rs, release_socket_path).
  const data = path.join(os.userInfo().homedir, "Library/Application Support/Apassy");
  const socket = path.join(data, "browser.sock");
  const occupied = fs.existsSync(socket);
  const madeData = !fs.existsSync(data);
  let app;
  let planted;
  if (!occupied) {
    fs.mkdirSync(data, { recursive: true, mode: 0o700 });
    app = await startApp(socket, requests);
    planted = fs.statSync(socket).ino;
  }
  let context;
  try {
    const env = { ...process.env };
    delete env.APASSY_BROWSER_SOCKET;
    delete env.APASSY_BROWSER_FIXTURE_APP;
    delete env.APASSY_BROWSER_GUARD;
    context = await chromium.launchPersistentContext(profile, {
      executablePath: HELIUM, headless: true, env,
      ignoreDefaultArgs: ["--disable-extensions"],
      args: [`--disable-extensions-except=${extension}`, `--load-extension=${extension}`],
    });
    let worker = context.serviceWorkers().find((w) => w.url().startsWith(ORIGIN));
    if (!worker) worker = await context.waitForEvent("serviceworker");

    // The host runs. A planted app of this user is not the signed Apassy app, so
    // the guard refuses it before any byte of the request leaves the host.
    const status = await ask(worker, { v: 1, cmd: "status" });
    if (occupied) {
      expect(["ok", "unsupported", "not_running"], JSON.stringify(status)).toContain(status.code);
    } else {
      expect(status).toMatchObject({ ok: false, code: "unsupported" });
      expect(status.message).toContain("cannot verify the app");
    }
    expect(requests).toEqual([]);

    const client = JSON.stringify({
      type: "webauthn.get", challenge: b64url(new Uint8Array(32).fill(1)),
      origin: "https://example.com", crossOrigin: false,
    });
    const guarded = [
      {
        v: 1, cmd: "passkey_get", rid: "3b241101-e2bb-4255-8caf-4136c566a962",
        origin: "https://example.com", rp_id: "example.com",
        client_data_json: b64(Buffer.from(client)), allowed: [],
      },
      { v: 1, cmd: "fill_code", url: "https://example.com/2fa", item: 7 },
    ];
    for (const request of guarded) {
      const answer = await ask(worker, request);
      expect(answer, request.cmd).toMatchObject({ ok: false, code: "unsupported" });
      expect(answer.message, request.cmd).toContain("cannot verify");
    }
    // The guard refused in the host: the app saw no request.
    expect(requests).toEqual([]);
  } finally {
    await context?.close();
    if (app) {
      await new Promise((resolve) => app.close(resolve));
      // Remove only the socket that this test made; Apassy may have started since.
      try {
        if (fs.statSync(socket).ino === planted) fs.rmSync(socket);
      } catch {}
      if (madeData) {
        try { fs.rmdirSync(data); } catch {}
      }
    }
    fs.rmSync(root, { recursive: true, force: true });
  }
});
