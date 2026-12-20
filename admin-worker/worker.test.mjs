import assert from "node:assert/strict";
import test from "node:test";
import worker from "./worker.mjs";

const ORIGIN = "https://velru-admin.loftyabhi.site";

function makeEnv() {
  const calls = { assets: [], telemetry: [] };
  return {
    calls,
    ASSETS: {
      async fetch(req) {
        calls.assets.push({ url: req.url, method: req.method });
        return new Response("asset-ok", {
          status: 200,
          headers: { "content-type": "text/html; charset=utf-8" },
        });
      },
    },
    TELEMETRY: {
      async fetch(req) {
        calls.telemetry.push({
          url: req.url,
          method: req.method,
          jwt: req.headers.get("cf-access-jwt-assertion"),
          origin: req.headers.get("origin"),
          contentType: req.headers.get("content-type"),
        });
        return new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      },
    },
  };
}

function assertSecurityHeaders(res) {
  assert.match(res.headers.get("Content-Security-Policy") || "", /frame-ancestors 'none'/);
  assert.equal(res.headers.get("X-Content-Type-Options"), "nosniff");
  assert.equal(res.headers.get("Referrer-Policy"), "no-referrer");
  assert.equal(res.headers.get("X-Robots-Tag"), "noindex, nofollow");
  assert.equal(res.headers.get("Cache-Control"), "no-store");
}

test("serves only allowlisted static admin assets with strict headers", async () => {
  const env = makeEnv();
  const expectedTypes = {
    "/": "text/html; charset=utf-8",
    "/index.html": "text/html; charset=utf-8",
    "/admin.css": "text/css; charset=utf-8",
    "/admin.js": "application/javascript; charset=utf-8",
  };
  for (const [path, contentType] of Object.entries(expectedTypes)) {
    const res = await worker.fetch(new Request(`${ORIGIN}${path}`), env);
    assert.equal(res.status, 200, path);
    assert.equal(res.headers.get("Content-Type"), contentType, path);
    assertSecurityHeaders(res);
  }
  assert.equal(env.calls.assets.length, 4);
  assert.equal(env.calls.telemetry.length, 0);

  for (const blocked of ["/README.md", "/_headers", "/other.html", "/admin.js.map"]) {
    const res = await worker.fetch(new Request(`${ORIGIN}${blocked}`), env);
    assert.equal(res.status, 404, blocked);
    assertSecurityHeaders(res);
  }
  const postRoot = await worker.fetch(new Request(`${ORIGIN}/`, { method: "POST" }), env);
  assert.equal(postRoot.status, 405);
  assertSecurityHeaders(postRoot);
});

test("forwards only allowlisted admin API routes preserving origin and Access headers", async () => {
  const env = makeEnv();
  const getPaths = ["/v2/admin/telemetry", "/v1/admin/catalogue"];
  const postPaths = [
    "/v1/admin/catalogue/draft",
    "/v1/admin/catalogue/publish",
    "/v1/admin/catalogue/rollback",
  ];

  for (const path of getPaths) {
    const req = new Request(`${ORIGIN}${path}`, {
      method: "GET",
      headers: { "cf-access-jwt-assertion": "jwt-get" },
    });
    const res = await worker.fetch(req, env);
    assert.equal(res.status, 200, path);
    assertSecurityHeaders(res);
  }

  for (const path of postPaths) {
    const req = new Request(`${ORIGIN}${path}`, {
      method: "POST",
      headers: {
        origin: ORIGIN,
        "content-type": "application/json",
        "cf-access-jwt-assertion": "jwt-post",
      },
      body: "{}",
    });
    const res = await worker.fetch(req, env);
    assert.equal(res.status, 200, path);
    assertSecurityHeaders(res);
  }

  assert.equal(env.calls.telemetry.length, 5);
  assert.equal(env.calls.telemetry[0].url, `${ORIGIN}/v2/admin/telemetry`);
  assert.equal(env.calls.telemetry[0].jwt, "jwt-get");
  assert.equal(env.calls.telemetry[2].url, `${ORIGIN}/v1/admin/catalogue/draft`);
  assert.equal(env.calls.telemetry[2].origin, ORIGIN);
  assert.equal(env.calls.telemetry[2].contentType, "application/json");
  assert.equal(env.calls.telemetry[2].jwt, "jwt-post");
});

test("fails closed on non-HTTPS, query strings, wrong methods, and public routes", async () => {
  const env = makeEnv();
  const cases = [
    ["http://velru-admin.loftyabhi.site/", "GET", 400],
    [`${ORIGIN}/v2/admin/telemetry?foo=1`, "GET", 400],
    [`${ORIGIN}/?next=/v2/admin/telemetry`, "GET", 400],
    [`${ORIGIN}/v2/admin/telemetry`, "POST", 404],
    [`${ORIGIN}/v1/admin/catalogue/publish`, "GET", 404],
    [`${ORIGIN}/v1/admin/unknown`, "GET", 404],
    [`${ORIGIN}/v1/stats`, "GET", 404],
    [`${ORIGIN}/v2/stats`, "GET", 404],
    [`${ORIGIN}/v1/catalogue`, "GET", 404],
    [`${ORIGIN}/v1/events`, "POST", 404],
    [`${ORIGIN}/v2/events`, "POST", 404],
    [`${ORIGIN}/v3/events`, "POST", 404],
  ];

  for (const [url, method, expected] of cases) {
    const res = await worker.fetch(new Request(url, { method }), env);
    assert.equal(res.status, expected, `${method} ${url}`);
    assertSecurityHeaders(res);
  }
  assert.equal(env.calls.telemetry.length, 0);
  assert.equal(env.calls.assets.length, 0);
});
