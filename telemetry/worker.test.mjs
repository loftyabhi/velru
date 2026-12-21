import test from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { readFileSync } from "node:fs";
import worker from "./worker.mjs";

import { generateKeyPairSync, sign } from "node:crypto";
const access = generateKeyPairSync("rsa",{modulusLength:2048});
const signer = generateKeyPairSync("ed25519");
const config = {
  ACCESS_PUBLIC_JWK: JSON.stringify({...access.publicKey.export({format:"jwk"}),kid:"key1"}),
  ACCESS_ISSUER:"https://team.cloudflareaccess.com",ACCESS_AUD:"admin",ADMIN_EMAILS:"admin@example.org",
  ADMIN_ORIGIN:"https://example.org",
  CATALOGUE_PUBLIC_KEY_B64: Buffer.from(signer.publicKey.export({format:"jwk"}).x,"base64url").toString("base64")
};
function auth(extra={}) {
  const now = Math.floor(Date.now()/1000);
  const jwt = [{alg:"RS256",kid:"key1"},{type:"app",iss:config.ACCESS_ISSUER,aud:["admin"],
    email:config.ADMIN_EMAILS,iat:now,exp:now+60,...extra}].map(x=>Buffer.from(JSON.stringify(x)).toString("base64url")).join(".");
  return {"content-type":"application/json",origin:config.ADMIN_ORIGIN,
    "cf-access-jwt-assertion":jwt+"."+sign("sha256",Buffer.from(jwt),access.privateKey).toString("base64url")};
}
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
  return { DB, sql, ...config };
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
const getV2Res = (env) => worker.fetch(new Request(baseV2 + "stats"), env);
const getV2 = async (env) => (await getV2Res(env)).json();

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
  const env = fixture();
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

  // Boot compatibility: exposed dynamically from >= 1 verified boot (matching admin panel) and survives scheduled() cleanup.
  assert.equal(
    (await sendV2(env, eventV2(100, { kind: "boot", source: "launcher", release_id: "ubuntu-24.04.4-desktop-amd64", durations_ms: undefined }))).status,
    204
  );
  const firstBootRes = await getV2Res(env);
  assert.equal(firstBootRes.headers.get("Access-Control-Allow-Origin"), "*");
  const firstBoot = await firstBootRes.json();
  assert.equal(firstBoot.boot_compatibility["ubuntu-24.04.4-desktop-amd64"].uefi, 1);
  assert.equal(firstBoot.boot_compatibility["ubuntu-24.04.4-desktop-amd64"].secure_boot_strict, 1);

  for (let n = 101; n < 105; n++) {
    assert.equal(
      (await sendV2(env, eventV2(n, { kind: "boot", source: "launcher", release_id: "ubuntu-24.04.4-desktop-amd64", durations_ms: undefined }))).status,
      204
    );
  }

  const populated = await getV2(env);
  assert.equal(populated.flashes, 26);
  assert.equal(populated.hardware.gpu_driver.amdgpu, 21);
  assert.equal(populated.flash_avg_ms_by_usb.usb3, 42000);
  assert.equal(populated.boot_compatibility["ubuntu-24.04.4-desktop-amd64"].uefi, 5);
  assert.equal(populated.boot_compatibility["ubuntu-24.04.4-desktop-amd64"].secure_boot_strict, 5);

  // Admin endpoint requires verified identity.
  assert.equal((await worker.fetch(new Request(baseV2 + "admin/telemetry"), env)).status, 401);
  const admin = await worker.fetch(
    new Request(baseV2 + "admin/telemetry", {
      headers: auth(),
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
  env.ADMIN_ORIGIN = "https://telemetry.invalid";

  assert.equal((await sendV3(env, eventV3(1, { extra_key: 1 }))).status, 400);
  assert.equal((await sendV3(env, eventV3(1, { incident_type: "arbitrary" }))).status, 400);
  assert.equal((await sendV3(env, eventV3(1, { metric_bucket: "192.168.1.1" }))).status, 400);

  assert.equal((await sendV3(env, eventV3(1))).status, 204);
  assert.equal((await sendV3(env, eventV3(1))).status, 409);

  // Public v2 stats must never expose v3 incident rows.
  const pub = await (await worker.fetch(new Request("https://telemetry.invalid/v2/stats"), env)).json();
  assert.equal(pub.incidents_v3, undefined);

  const admin = await worker.fetch(new Request("https://telemetry.invalid/v2/admin/telemetry", {
    headers: auth(),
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

test("Access identity, strict publisher pins, mandatory signatures and monotonic rollback", async () => {
  const env = fixture();
  const get = () => worker.fetch(new Request(base+"catalogue"),env);
  const post = (action,body,headers=auth())=>worker.fetch(new Request(base+"admin/catalogue/"+action,
    {method:"POST",body:JSON.stringify(body),headers}),env);
  const signature = row => sign(null,Buffer.from("Velru catalogue v1\n"+row.manifest_json),signer.privateKey).toString("base64");
  const publish = (row,sig=signature(row))=>post("publish",{revision:row.revision,confirm:true,signature_b64:sig});
  assert.equal((await get()).status,404);
  for (const headers of [{authorization:"Bearer secret","cf-access-authenticated-user-email":config.ADMIN_EMAILS},
    auth({exp:0}),auth({nbf:2147483647}),auth({iss:"elsewhere"}),auth({aud:["other"]}),auth({email:"other@example.org"}),
    {...auth(),origin:"https://untrusted.example"}, {...auth(),"cf-access-jwt-assertion":"x.y.z"}]) {
    assert.equal((await post("draft",{},headers)).status,401);
  }
  const manifest = JSON.parse(readFileSync(new URL("../catalogue/catalogue.json",import.meta.url)));
  manifest.published_at_unix = Math.floor(Date.now()/1000);
  manifest.expires_at_unix = manifest.published_at_unix+86400;
  for (const patch of [{mirrors:["http://localhost/file.iso"]},{mirrors:["https://evil.example/test.iso"]},
    {size_bytes:0},{sha256:null},{extra:true}]) {
    const bad = structuredClone(manifest);
    Object.assign(bad.releases[0].image,patch);
    assert.equal((await post("draft",{manifest:bad})).status,400);
  }
  const draft = async () => {
    const res = await post("draft",{manifest,actor:"forged"});
    assert.equal(res.status,201);
    const row = await res.json();
    assert.equal(row.actor,config.ADMIN_EMAILS);
    return row;
  };
  const first = await draft();
  assert.equal((await post("publish",{revision:first.revision})).status,400);
  assert.equal((await post("publish",{revision:first.revision,confirm:true})).status,403);
  assert.equal((await publish(first,Buffer.alloc(64).toString("base64"))).status,403);
  assert.equal((await publish(first)).status,200);
  const stale = await draft();
  manifest.releases[0].image.sha256 = "b".repeat(64);
  const second = await draft();
  assert.equal((await publish(stale)).status,409);
  assert.equal((await publish(second)).status,200);
  const rollback = await (await post("rollback",{target_revision:first.revision,confirm:true})).json();
  assert.equal(rollback.revision,second.revision+1);
  assert.equal((await (await get()).json()).revision,second.revision);
  assert.equal((await publish(rollback,signature(first))).status,403);
  assert.equal((await publish(rollback)).status,200);
  const current = await (await get()).json();
  assert.equal(current.manifest.catalogue_version,rollback.revision);
  assert.equal(current.manifest.releases[0].image.sha256,JSON.parse(first.manifest_json).releases[0].image.sha256);
  assert.equal(env.sql.prepare("SELECT COUNT(*) n FROM catalogue_revisions WHERE status='published'").get().n,1);
  const extra = structuredClone(manifest.releases[0]);
  extra.distribution="new-distro";
  extra.release_id="new-distro-1";
  extra.image.filename="new.iso";
  extra.image.mirrors=["https://127.0.0.1/new.iso"];
  extra.publisher_verification={method:"trusted-catalogue-digest",key_fingerprint:null,checksum_url:"https://distro.org/sums",signature_url:null};
  manifest.releases.push(extra);
  for(const host of ["127.0.0.1","localhost","internal.lan","192.168.0.1","vendor.org:8443"]){
    extra.image.mirrors=["https://"+host+"/new.iso"];
    assert.equal((await post("draft",{manifest})).status,400);
  }
  extra.image.mirrors=["https://distro.org/new.iso"];
  const expanded=await draft();
  assert.equal((await publish(expanded)).status,200);
  assert.equal((await (await get()).json()).revision,rollback.revision);
  const v2=()=>worker.fetch(new Request(base.replace("/v1/","/v2/")+"catalogue"),env);
  assert.equal((await (await v2()).json()).revision,expanded.revision);
  env.sql.exec("UPDATE catalogue_revisions SET signature_b64=NULL");
  assert.equal((await v2()).status,503);
  assert.equal((await get()).status,503);
});

test("maintainer panel loads, edits, reviews and signs the exact Worker draft", async () => {
  const {runInNewContext} = await import("node:vm");
  const {execFileSync} = await import("node:child_process");
  const {mkdtempSync, writeFileSync, rmSync} = await import("node:fs");
  const {tmpdir} = await import("node:os");
  const {fileURLToPath} = await import("node:url");
  const env = fixture();
  const read = path => readFileSync(new URL(path,import.meta.url),"utf8");
  const element = () => ({
    addEventListener(event, fn) { this[event]=fn; }, children: [], appendChild(child){this.children.push(child);}, append(...cells){this.children.push(...cells);},
    set innerHTML(value){this.children=[];},
    querySelector(){ return this; }, showModal(){this.open=true;}, close(){this.open=false;}
  });
  const elements = Object.fromEntries(Array.from(read("../admin/index.html").matchAll(/\bid="([^"]+)"/g),m=>[m[1],element()]));
  const ui = id => elements[id];
  runInNewContext(read("../admin/admin.js"), {
    location:{origin:config.ADMIN_ORIGIN}, URL, AbortSignal,
    document:{getElementById:ui,createElement:element,querySelectorAll:()=>[]},
    fetch:async (url,options)=>{
      if (new URL(url).origin === "https://api.github.com") {
        assert.equal(options.credentials, "omit");
        if(url.includes("/actions/runs?"))return Response.json({workflow_runs:[{name:"Build",run_number:4,head_sha:"abcdef0123",status:"queued",updated_at:"now"}]});
        if(url.includes("/issues?"))return Response.json(url.endsWith("&page=2")?
          [{number:2,title:"duplicate"},{number:111,title:"Second page"}]:
          [{number:100,title:"PR",pull_request:{}},...Array.from({length:99},(_,i)=>({number:i+1,title:"Issue"}))]);
        return new Response(null,{status:403});
      }
      assert.equal(new URL(url).origin,config.ADMIN_ORIGIN);
      assert.equal(options.headers?.authorization,undefined);
      return worker.fetch(new Request(url,{...options, headers:{...options.headers,...auth()}}), env);
    }
  });
  await ui("btn-refresh-gh").click();
  assert.match(ui("gh-releases").textContent,/403/);
  assert.equal(ui("gh-issues").children.length,99);
  assert.equal(ui("gh-more").hidden,false);
  await ui("gh-more").click();
  assert.equal(ui("gh-issues").children.length,100);
  assert.equal(ui("gh-issues").children.at(-1).textContent,"#111 Second page");
  assert.equal(ui("gh-more").hidden,true);
  assert.match(ui("gh-runs").children[0].textContent,/queued/);
  env.sql.exec(`
    INSERT INTO totals VALUES ('2026-12-13',4,1,1,1);
    INSERT INTO totals_v2 VALUES ('2026-12-14','launcher','session',7,1,1);
    INSERT INTO private_monthly VALUES ('2026-12','launcher','session','boot_to_ui_ms','duration',2,62600),
      ('2026-12','launcher','session','version','0.2.1',7,0),
      ('2026-12','flasher','flash','write_ms','duration',1,0);
  `);
  ui("btn-demo").click();
  await ui("btn-connect").click();
  assert.equal(ui("kpi-sessions").textContent,"11");
  assert.equal(ui("kpi-downloads").textContent,"1");
  assert.deepEqual(ui("diag-tbody").children.map(tr=>tr.children[6].textContent),["31300","0","—"]);
  assert.equal(JSON.parse(ui("manifest").value).releases.length,0);
  assert.equal(ui("btn-publish-rev").disabled,true);
  const m=JSON.parse(read("../catalogue/catalogue.json"));
  m.published_at_unix=Math.floor(Date.now()/1000);
  m.expires_at_unix=m.published_at_unix+3600;
  ui("manifest").value=JSON.stringify(m);
  ui("import").click();
  await ui("btn-save-draft").click();
  env.CATALOGUE_PUBLIC_KEY_B64 = "invalid";
  await ui("btn-connect").click();
  assert.equal(ui("btn-publish-rev").disabled,true);
  assert.equal(ui("btn-save-draft").disabled,false);
  env.CATALOGUE_PUBLIC_KEY_B64 = config.CATALOGUE_PUBLIC_KEY_B64;
  await ui("btn-connect").click();
  assert.equal(ui("btn-publish-rev").disabled,false);
  ui("btn-publish-rev").click();
  assert.equal(ui("publish-dialog").open,true);
  const dir=mkdtempSync(tmpdir()+"/velru-test-");
  try {
    writeFileSync(dir+"/draft",ui("sign-input").value);
    writeFileSync(dir+"/key",signer.privateKey.export({type:"pkcs8",format:"pem"}),{mode:0o600});
    ui("pub-sig").value=execFileSync(process.execPath,
      [fileURLToPath(new URL("../tools/ci/sign_catalogue.mjs",import.meta.url)),dir+"/draft",dir+"/key"],{encoding:"utf8"}).trim();
    ui("pub-confirm").checked=true;
    await ui("publish-dialog").submit({preventDefault(){}});
    const response=await worker.fetch(new Request(base+"catalogue"),env);
    assert.equal(response.status,200);
    assert.equal((await response.json()).manifest_json,ui("sign-input").value);
  } finally { rmSync(dir,{recursive:true}); }
});

test("invalid UTF-8 is rejected before D1 and an unconfigured catalogue stays offline", async () => {
  for (const version of [1, 2, 3]) {
    const req = new Request(`https://example.org/v${version}/events`, {
      method: "POST", headers: {"Content-Type": "application/json"},
      body: new Uint8Array([0x22, 0xff, 0x22]),
    });
    assert.equal((await worker.fetch(req, {})).status, 400);
  }
  assert.equal((await worker.fetch(new Request("https://example.org/v1/catalogue"), {})).status, 404);
});
