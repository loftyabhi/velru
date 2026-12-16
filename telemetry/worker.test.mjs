import test from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { readFileSync } from "node:fs";
import worker from "./worker.mjs";

function fixture() {
  const sql = new DatabaseSync(":memory:");
  const schema = readFileSync(new URL("schema.sql", import.meta.url), "utf8");
  sql.exec(schema);
  sql.exec(schema);
  const DB = {
    prepare(query) {
      const statement = sql.prepare(query);
      return {
        all: () => ({ results: statement.all() }),
        first: () => statement.get(),
        bind: (...args) => ({
          run: () => ({ meta: statement.run(...args) }),
          first: () => statement.get(...args),
          all: () => ({ results: statement.all(...args) }),
        }),
      };
    },
    batch(stmts) {
      sql.exec("BEGIN");
      try {
        const results = stmts.map((s) => s.run());
        sql.exec("COMMIT");
        return results;
      } catch (e) {
        sql.exec("ROLLBACK");
        throw e;
      }
    },
  };
  return { DB, sql };
}

const base = "https://example.org/v1/";
const baseV2 = "https://example.org/v2/";
const send = (env, body, headers = {}) =>
  worker.fetch(
    new Request(base + "events", {
      method: "POST",
      body,
      headers: { "content-type": "application/json", ...headers },
    }),
    env
  );
const sendV2 = (env, body, headers = {}) =>
  worker.fetch(
    new Request(baseV2 + "events", {
      method: "POST",
      body: typeof body === "string" ? body : JSON.stringify(body),
      headers: { "content-type": "application/json", ...headers },
    }),
    env
  );
const event = (i, kind = "session") =>
  JSON.stringify({ v: 1, kind, id: i.toString(16).padStart(32, "0") });
const eventV2 = (i, extra = {}) => ({
  v: 2,
  event_id: i.toString(16).padStart(32, "0"),
  kind: "flash",
  source: "flasher",
  app_version: "0.2.0",
  durations_ms: { total_ms: 42000 },
  hw: {
    os_family: "linux",
    os_label: "Linux Mint 22.3",
    cpu_vendor: "amd",
    gpu_driver: "amdgpu",
    ram_gib: 16,
    storage_classes: ["nvme"],
    firmware: "uefi",
    secure_boot: "enabled",
    usb_bus_speed: "usb3",
  },
  ...extra,
});
const get = async (env) => (await worker.fetch(new Request(base + "stats"), env)).json();
const getV2 = async (env) => (await worker.fetch(new Request(baseV2 + "stats"), env)).json();

test("only exact, bounded payloads reach D1", async () => {
  for (const body of [
    "",
    "null",
    "[]",
    event(1, "terminal"),
    event(1).replace("1,", "2,"),
    event(1).replace("{", '{"v":1,'),
    event(1).replace("{", '{"ip":"x",'),
    event(1) + "\n",
    "\uFEFF" + event(1),
  ])
    assert.equal((await send({}, body)).status, 400);
  assert.equal((await send({}, "z".repeat(129), { "content-length": "1" })).status, 413);
  assert.equal((await send({}, event(1), { "content-type": "text/plain" })).status, 415);
  assert.equal((await send({}, event(1))).status, 503);
  assert.equal((await worker.fetch(new Request(base + "stats?filter=id"), {})).status, 400);
  assert.equal((await worker.fetch(new Request(base + "events"), {})).status, 404);
});

test("atomic deduplication, rollup, shared minute and day caps", async () => {
  const env = fixture();
  const { sql } = env;
  assert.equal((await send(env, event(1))).status, 204);
  assert.equal((await send(env, event(1, "download"))).status, 429);
  assert.equal((await send(env, event(2, "download"))).status, 204);
  sql.exec("UPDATE totals SET burst=30, minute=CAST(unixepoch()/60 AS INTEGER)");
  assert.equal((await send(env, event(3))).status, 429);
  sql.exec("UPDATE totals SET minute=0");
  assert.equal((await send(env, event(3))).status, 204);
  assert.deepEqual(
    { ...sql.prepare("SELECT session,download,burst FROM totals").get() },
    { session: 2, download: 1, burst: 1 }
  );
  sql.exec("UPDATE totals SET session=3999,minute=0");
  assert.equal((await send(env, event(4))).status, 429);
  assert.equal(sql.prepare("SELECT count(*) n FROM seen").get().n, 3);
  assert.equal(sql.prepare("SELECT length(digest) n FROM seen").get().n, 64);
});

test("empty, small, open and expired cells stay private; export and cleanup are idempotent", async () => {
  const env = fixture();
  const { sql } = env;
  const { start, end } = await get(env);
  const empty = { v: 1, start, end, sessions: null, downloads: null };
  assert.deepEqual(await get(env), empty);
  sql.prepare("INSERT INTO totals VALUES (?,19,20,0,1),(?,80,80,0,1)").run(start, end);
  for (let i = 0; i < 2; i++) assert.deepEqual(await get(env), { ...empty, downloads: 20 });
  sql.exec("INSERT INTO seen VALUES ('old',date('now','-29 days')),('new',date('now','-28 days'))");
  for (let i = 0; i < 2; i++) await worker.scheduled({ scheduledTime: Date.now() }, env);
  assert.deepEqual(
    sql.prepare("SELECT digest FROM seen").all().map((x) => x.digest),
    ["new"]
  );
});

test("v2 rejects PII/unknown keys, deduplicates idempotent events, protects admin route, and hides k<20", async () => {
  const env = { ...fixture(), ADMIN_TOKEN: "secret-token" };
  const { sql } = env;

  assert.equal((await sendV2(env, { ...eventV2(10), ip: "1.2.3.4" })).status, 400);
  assert.equal(
    (
      await sendV2(env, {
        ...eventV2(11, {
          kind: "error",
          error: {
            stage: "xorg_boot",
            code: "COMMAND_FAILED",
            signature: "Failed reading /home/alice/x from 10.0.0.2",
          },
        }),
      })
    ).status,
    400
  );

  // First flash succeeds (204); retry with identical event_id returns 409 without double-counting.
  assert.equal((await sendV2(env, eventV2(20))).status, 204);
  assert.equal((await sendV2(env, eventV2(20))).status, 409);

  // Error event aggregates cleanly without storing IP or paths.
  assert.equal(
    (
      await sendV2(
        env,
        eventV2(21, {
          kind: "error",
          source: "launcher",
          error: {
            stage: "xorg_boot",
            code: "COMMAND_FAILED",
            signature: "drmSetMaster failed",
          },
        })
      )
    ).status,
    204
  );

  // k < 20 stays null/empty on public /v2/stats; once >= 20 in rolling 30d window, exposed cleanly.
  const s2 = await getV2(env);
  assert.equal(s2.v, 2);
  assert.equal(s2.flashes, null);
  assert.deepEqual(s2.hardware, {});
  assert.deepEqual(s2.boot_compatibility, {});

  const curMonth = s2.end.slice(0, 7);
  sql.prepare("INSERT OR REPLACE INTO totals_v2 VALUES (?,'flasher','flash',25,0,1)").run(s2.start);
  sql.prepare("INSERT OR REPLACE INTO hw_monthly VALUES (?,'gpu_driver','amdgpu',21)").run(curMonth);
  sql
    .prepare("INSERT OR REPLACE INTO flash_hist VALUES (?,'usb3','linux',60000,20,840000)")
    .run(curMonth);

  // Boot compatibility: < 5 stays private on /v2/stats, >= 5 promoted permanently and survives scheduled() cleanup.
  for (let n = 100; n < 104; n++) {
    assert.equal(
      (await sendV2(env, eventV2(n, { kind: "boot", source: "launcher", release_id: "ubuntu-24.04.4-desktop-amd64", durations_ms: undefined }))).status,
      204
    );
  }
  const belowThreshold = await getV2(env);
  assert.deepEqual(belowThreshold.boot_compatibility, {});

  assert.equal(
    (await sendV2(env, eventV2(105, { kind: "boot", source: "launcher", release_id: "ubuntu-24.04.4-desktop-amd64", durations_ms: undefined }))).status,
    204
  );

  const populated = await getV2(env);
  assert.equal(populated.flashes, 26);
  assert.equal(populated.hardware.gpu_driver.amdgpu, 21);
  assert.equal(populated.flash_avg_ms_by_usb.usb3, 42000);
  assert.equal(populated.boot_compatibility["ubuntu-24.04.4-desktop-amd64"].uefi, 5);
  assert.equal(populated.boot_compatibility["ubuntu-24.04.4-desktop-amd64"].secure_boot_strict, 5);

  // Admin endpoint requires Bearer token.
  assert.equal((await worker.fetch(new Request(baseV2 + "admin/telemetry"), env)).status, 401);
  const admin = await worker.fetch(
    new Request(baseV2 + "admin/telemetry", {
      headers: { Authorization: "Bearer secret-token" },
    }),
    env
  );
  assert.equal(admin.status, 200);
  const adminJson = await admin.json();
  assert.equal(adminJson.errors.length, 1);
  assert.equal(adminJson.errors[0].signature, "drmSetMaster failed");
  assert.ok(adminJson.boot_compatibility.some((r) => r.release_id === "ubuntu-24.04.4-desktop-amd64"));

  // Scheduled cleanup 200 days later expires daily/monthly rollups while preserving boot_compatibility permanently.
  await worker.scheduled({ scheduledTime: Date.now() + 200 * 86400 * 1000 }, env);
  const afterExpiry = await getV2(env);
  assert.equal(afterExpiry.flashes, null);
  assert.deepEqual(afterExpiry.hardware, {});
  assert.equal(afterExpiry.boot_compatibility["ubuntu-24.04.4-desktop-amd64"].uefi, 5);
});

test("v2 one-shot and automatic reports share one atomic dedup decision", async () => {
  const env = fixture();
  const ev = eventV2(1, { source:"launcher", kind:"session", durations_ms:{boot_to_ui_ms:3000} });
  ev.hw.storage_classes = Array(6).fill("nvme");
  ev.hw.board_model = "demo-board";
  const replies = await Promise.all([sendV2(env,ev), sendV2(env,ev)]);
  assert.deepEqual(replies.map(r=>r.status).sort(),[204,409]);
  for (const table of ["hw_monthly","private_monthly"]) {
    assert.equal(env.sql.prepare("SELECT MAX(total) AS n FROM "+table).get().n,1);
  }
  assert.equal(env.sql.prepare("SELECT sum_ms FROM private_monthly WHERE dim='boot_to_ui_ms'").get().sum_ms,3000);
  assert.equal(env.sql.prepare("SELECT COUNT(*) AS n FROM hw_monthly WHERE key='demo-board'").get().n,0);
  assert.equal((await sendV2(env,eventV2(2,{kind:"error",error:{stage:"wifi",code:"IO",signature:"ssid=DEMO serial=EXAMPLE"}}))).status,400);
  assert.equal((await sendV2(env,eventV2(3,{durations_ms:{raw_log:"forbidden"}}))).status,400);
});

test("v2 shares the minute limit across event kinds",async()=>{
  const env=fixture();
  const minute=Math.floor(Date.now()/60000), day=new Date().toISOString().slice(0,10);
  for (const kind of ["flash","error"]) env.sql.prepare("INSERT INTO totals_v2 VALUES (?,?,?,?,?,?)").run(day,"flasher",kind,30,minute,30);
  assert.equal((await sendV2(env,eventV2(10))).status,429);
  assert.equal(env.sql.prepare("SELECT count(*) AS n FROM flash_hist").get().n,0);
});

const sendV3 = (env, body) => worker.fetch(new Request("https://telemetry.invalid/v3/events", {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: typeof body === "string" ? body : JSON.stringify(body),
}), env);

const eventV3 = (i, overrides = {}) => ({
  v: 3,
  event_id: i.toString(16).padStart(32, "0"),
  source: "healthd",
  app_version: "0.2.1",
  incident_type: "io_pressure",
  severity: "warn",
  component: "usb_store",
  kernel_category: "usb_io",
  boot_mode: "normal",
  phase: "downloading",
  metric_bucket: "psi_gt_50",
  duration_ms: 4200,
  attempted_action: "throttle",
  outcome: "mitigated",
  ...overrides,
});

test("v3 rejects PII/unknown keys, deduplicates, rolls up privately, and expires at 3 months", async () => {
  const env = fixture();
  env.ADMIN_TOKEN = "secret-admin-token";

  assert.equal((await sendV3(env, eventV3(1, { extra_key: 1 }))).status, 400);
  assert.equal((await sendV3(env, eventV3(1, { incident_type: "arbitrary" }))).status, 400);
  assert.equal((await sendV3(env, eventV3(1, { metric_bucket: "192.168.1.1" }))).status, 400);

  assert.equal((await sendV3(env, eventV3(1))).status, 204);
  assert.equal((await sendV3(env, eventV3(1))).status, 409);

  // Public v2 stats must never expose v3 incident rows.
  const pub = await (await worker.fetch(new Request("https://telemetry.invalid/v2/stats"), env)).json();
  assert.equal(pub.incidents_v3, undefined);

  const admin = await worker.fetch(new Request("https://telemetry.invalid/v2/admin/telemetry", {
    headers: { authorization: "Bearer secret-admin-token" },
  }), env);
  assert.equal(admin.status, 200);
  const adminJson = await admin.json();
  assert.equal(adminJson.incidents_v3.length, 1);
  assert.equal(adminJson.incidents_v3[0].incident_type, "io_pressure");
  assert.equal(adminJson.incidents_v3[0].occurrence_count, 1);
  assert.ok(adminJson.health_coverage_note.includes("opt-in"));

  // Cleanup 120 days later removes v3 incident rows.
  await worker.scheduled({ scheduledTime: Date.now() + 120 * 86400 * 1000 }, env);
  assert.equal(env.sql.prepare("SELECT COUNT(*) AS n FROM incidents_v3").get().n, 0);
});

test("admin catalogue workflow enforces auth, HTTPS/mirror policy, confirm, and monotonic rollback", async () => {
  const env = fixture();
  env.ADMIN_TOKEN = "secret-admin-token";
  env.ADMIN_EMAILS = "maintainer@example.org";

  // Public catalogue is 404 before any published revision.
  assert.equal((await worker.fetch(new Request("https://telemetry.invalid/v1/catalogue"), env)).status, 404);

  // Unauthorized and missing Access identity rejected.
  assert.equal((await worker.fetch(new Request("https://telemetry.invalid/v1/admin/catalogue"), env)).status, 401);
  assert.equal((await worker.fetch(new Request("https://telemetry.invalid/v1/admin/catalogue", {
    headers: { authorization: "Bearer secret-admin-token" },
  }), env)).status, 403);

  const authHeaders = {
    "content-type": "application/json",
    authorization: "Bearer secret-admin-token",
    "cf-access-authenticated-user-email": "maintainer@example.org",
  };

  // Reject non-HTTPS and private mirror hosts.
  const badDraft = await worker.fetch(new Request("https://telemetry.invalid/v1/admin/catalogue/draft", {
    method: "POST",
    headers: authHeaders,
    body: JSON.stringify({
      summary: "bad mirror",
      manifest: {
        schema_version: 1,
        catalogue_version: 1,
        releases: [{
          release_id: "fedora-41-workstation",
          display_name: "Fedora Workstation 41",
          image: { mirrors: ["http://127.0.0.1/fedora.iso"] },
        }],
      },
    }),
  }), env);
  assert.equal(badDraft.status, 400);

  // Valid draft v1 -> publish -> draft v2 -> publish -> rollback to v1 (creates v3).
  const makeManifest = (ver, sha) => ({
    schema_version: 1,
    catalogue_version: ver,
    releases: [{
      release_id: "debian-13-amd64",
      display_name: "Debian 13",
      status: "active",
      image: {
        mirrors: ["https://cdimage.debian.org/debian-cd/current/amd64/iso-cd/debian-13.iso"],
        sha256: sha,
      },
    }],
  });

  const d1 = await worker.fetch(new Request("https://telemetry.invalid/v1/admin/catalogue/draft", {
    method: "POST",
    headers: authHeaders,
    body: JSON.stringify({ summary: "Initial Debian 13", manifest: makeManifest(1, "a".repeat(64)) }),
  }), env);
  assert.equal(d1.status, 201);
  const d1Json = await d1.json();
  assert.equal(d1Json.revision, 1);

  // Publish without confirm:true is rejected.
  const noConfirm = await worker.fetch(new Request("https://telemetry.invalid/v1/admin/catalogue/publish", {
    method: "POST",
    headers: authHeaders,
    body: JSON.stringify({ revision: 1 }),
  }), env);
  assert.equal(noConfirm.status, 400);

  const pub1 = await worker.fetch(new Request("https://telemetry.invalid/v1/admin/catalogue/publish", {
    method: "POST",
    headers: authHeaders,
    body: JSON.stringify({ revision: 1, confirm: true, signature_b64: "c2ln" }),
  }), env);
  assert.equal(pub1.status, 200);

  const d2 = await worker.fetch(new Request("https://telemetry.invalid/v1/admin/catalogue/draft", {
    method: "POST",
    headers: authHeaders,
    body: JSON.stringify({ summary: "Update SHA", manifest: makeManifest(2, "b".repeat(64)) }),
  }), env);
  assert.equal(d2.status, 201);
  assert.equal((await worker.fetch(new Request("https://telemetry.invalid/v1/admin/catalogue/publish", {
    method: "POST",
    headers: authHeaders,
    body: JSON.stringify({ revision: 2, confirm: true }),
  }), env)).status, 200);

  // Rollback to revision 1 creates monotonic revision 3.
  const rb = await worker.fetch(new Request("https://telemetry.invalid/v1/admin/catalogue/rollback", {
    method: "POST",
    headers: authHeaders,
    body: JSON.stringify({ target_revision: 1, confirm: true }),
  }), env);
  assert.equal(rb.status, 201);
  const rbJson = await rb.json();
  assert.equal(rbJson.revision, 3);

  const pubCat = await (await worker.fetch(new Request("https://telemetry.invalid/v1/catalogue"), env)).json();
  assert.equal(pubCat.revision, 3);
  assert.equal(pubCat.manifest.catalogue_version, 3);
  assert.equal(pubCat.manifest.releases[0].image.sha256, "a".repeat(64));
});
