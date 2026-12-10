import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { test } from "node:test";
import worker from "../src/connect-carrier.ts";

const secret = "synthetic-carrier-edge-secret-32-bytes";
function request(path = "/v1/tls-carrier", extra: Record<string, string> = {}) {
  return new Request("https://carrier.invalid" + path, { method: "POST",
    headers: { "cf-connecting-ip": "192.0.2.9", "content-length": "13", ...extra }, body: '{"version":1}' });
}

test("dedicated binding receives only authenticated platform address and opaque body", async () => {
  let calls = 0;
  const response = await worker.fetch(request(undefined, {
    "x-apassy-edge": "forged", "x-apassy-carrier-client": "198.51.100.8",
    "x-apassy-carrier-client-mac": "forged", "x-forwarded-for": "198.51.100.8",
  }), { EDGE_SECRET: secret, RELAY: { async fetch(target, init) {
    calls++;
    assert.equal(target, "http://connect-carrier/v1/tls-carrier");
    assert.equal(init?.redirect, "manual");
    const headers = new Headers(init?.headers);
    assert.equal(headers.get("x-apassy-edge"), secret);
    assert.equal(headers.get("x-apassy-carrier-client"), "192.0.2.9");
    assert.equal(headers.get("x-apassy-carrier-client-mac"), createHmac("sha256", secret)
      .update("apassy-connect carrier client v1\0" + "192.0.2.9").digest("hex"));
    assert.equal(headers.get("x-forwarded-for"), null);
    return new Response("{}", { status: 201, headers: { "set-cookie": "bad=1" } });
  } } });
  assert.equal(response.status, 201); assert.equal(calls, 1);
  assert.equal(response.headers.get("set-cookie"), null);
  assert.equal(response.headers.get("cache-control"), "no-store");
});

test("unsupported targets, credentials, missing proof source and oversized bodies never forward", async () => {
  const env = { EDGE_SECRET: secret, RELAY: { async fetch() { assert.fail("must not forward"); return new Response(); } } };
  for (const path of ["/internal/push", "/v1/account", "/v1/tls-carrier?target=evil", "/v1/tls-carrier/"]) {
    assert.equal((await worker.fetch(request(path), env)).status, 404);
  }
  for (const name of ["authorization", "cookie", "origin", "upgrade", "service-worker"]) {
    assert.equal((await worker.fetch(request(undefined, { [name]: "forged" }), env)).status, 400);
  }
  assert.equal((await worker.fetch(request(undefined, { "content-length": "90001" }), env)).status, 413);
  const noAddress = request(); noAddress.headers.delete("cf-connecting-ip");
  assert.equal((await worker.fetch(noAddress, env)).status, 403);
  assert.equal((await worker.fetch(request(), {})).status, 503);
});

test("redirects and binding failure fail closed", async () => {
  assert.equal((await worker.fetch(request(), { EDGE_SECRET: secret, RELAY: {
    async fetch() { return new Response(null, { status: 302, headers: { location: "https://evil.invalid" } }); },
  } })).status, 502);
  assert.equal((await worker.fetch(request(), { EDGE_SECRET: secret, RELAY: {
    async fetch() { throw new Error("synthetic"); },
  } })).status, 502);
});
