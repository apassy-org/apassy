// Isolated candidate entry point. No Wrangler route/configuration mounts this file.
// RELAY must be a dedicated private service binding to the guarded carrier, never
// the existing relay backend. The existing production index.ts is unchanged.
import type { Env } from "./index.ts";

const OPEN = "/v1/tls-carrier";
const STEP = "/v1/tls-carrier/step";
const MAX_BODY = 90_000;

function refused(status: number): Response {
  return new Response(JSON.stringify({ error: "carrier_refused" }), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store" },
  });
}

export default {
  async fetch(request: Request, env: Pick<Env, "EDGE_SECRET" | "RELAY">): Promise<Response> {
    const raw = request.url.replace(/^[^:]+:\/\/[^/?#]+/, "");
    const url = new URL(request.url);
    if (url.protocol !== "https:" || raw !== url.pathname ||
        !((request.method === "POST" && (raw === OPEN || raw === STEP)) ||
          (request.method === "DELETE" && raw === OPEN))) return refused(404);
    if (["authorization", "proxy-authorization", "cookie", "origin", "upgrade", "service-worker"]
        .some((name) => request.headers.has(name)) ||
        (request.headers.get("connection") ?? "").toLowerCase().split(",").some((v) => v.trim() === "upgrade")) {
      return refused(400);
    }
    const length = request.headers.get("content-length");
    if (!length || !/^[0-9]+$/.test(length)) return refused(411);
    if (Number(length) > MAX_BODY) return refused(413);
    if (request.headers.has("transfer-encoding")) return refused(400);
    if (!env.RELAY || !env.EDGE_SECRET || env.EDGE_SECRET.length < 32) return refused(503);
    // Cloudflare owns this header on a public request. Deployment must exclude
    // untrusted same-zone Worker subrequests and Pseudo IPv4 overwrite mode.
    const address = request.headers.get("cf-connecting-ip");
    if (!address || address.length > 45 || !/^[0-9a-fA-F:.]+$/.test(address)) return refused(403);
    const encoder = new TextEncoder();
    const key = await crypto.subtle.importKey("raw", encoder.encode(env.EDGE_SECRET),
      { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const mac = await crypto.subtle.sign("HMAC", key,
      encoder.encode("apassy-connect carrier client v1\0" + address));
    // Start empty: no caller forwarding metadata, cookies or application credentials
    // cross the outer boundary, including attacker copies of these three headers.
    const headers = new Headers({
      "content-type": "application/json", "content-length": length,
      "x-apassy-edge": env.EDGE_SECRET,
      "x-apassy-carrier-client": address,
      "x-apassy-carrier-client-mac": [...new Uint8Array(mac)].map((b) => b.toString(16).padStart(2, "0")).join(""),
    });
    const init: RequestInit & { duplex?: "half" } = {
      method: request.method, headers, body: request.body, redirect: "manual", duplex: "half",
    };
    try {
      const response = await env.RELAY.fetch("http://connect-carrier" + raw, init);
      if (response.status < 200 || response.status >= 600 ||
          (response.status >= 300 && response.status < 400)) return refused(502);
      // Outer responses cannot install cookies, redirect, or request credentials.
      return new Response(response.body, { status: response.status, headers: {
        "content-type": "application/json", "cache-control": "no-store",
      } });
    } catch { return refused(502); }
  },
};
