// @ts-check
import {catalogueKey, identity, signed, valid} from "./admin-security.mjs";
// Standalone Cloudflare Worker for Velru v1 + P17 v2 telemetry, deduplication, and k >= 20 public stats. Zero dependencies.

const MAX_V1_BYTES = 128;
const MAX_V2_BYTES = 4096;
const MAX_V3_BYTES = 2048;
const MAX_CATALOGUE_BYTES = 512 * 1024;
const V2_TOP_KEYS = new Set([
  "v", "event_id", "kind", "source", "app_version", "boot_mode",
  "release_id", "mirror_host", "cache_hit", "durations_ms", "error", "hw"
]);
const V3_TOP_KEYS = new Set([
  "v", "event_id", "source", "app_version", "incident_type", "severity",
  "component", "kernel_category", "boot_mode", "phase", "metric_bucket",
  "duration_ms", "attempted_action", "outcome"
]);
const V3_SOURCES = new Set(["flasher", "launcher", "healthd"]);
const V3_INCIDENT_TYPES = new Set([
  "memory_pressure", "io_pressure", "cpu_pressure", "usb_stall",
  "usb_disconnect", "disk_full", "http_stall", "ipc_saturated",
  "heartbeat_missing", "kernel_c2h", "kernel_gpu_reset", "kernel_usb_io",
  "kernel_oom", "healthy_summary"
]);
const V3_SEVERITIES = new Set(["info", "warn", "critical"]);
const V3_COMPONENTS = new Set(["healthd", "http", "usb_store", "ipc", "gui", "network", "kernel"]);
const V3_KERNEL_CATS = new Set(["none", "c2h", "gpu_reset", "usb_io", "oom", "other"]);
const V3_BOOT_MODES = new Set(["normal", "toram", "host"]);
const V3_PHASES = new Set(["idle", "preflight", "downloading", "verifying", "publishing", "booting", "recovering"]);
const V3_ACTIONS = new Set([
  "none", "notify", "throttle", "pause_new_work",
  "cooperative_cancel", "stop_usb_writes", "mark_unknown"
]);
const V3_OUTCOMES = new Set(["observed", "mitigated", "paused", "cancelled_safely", "degraded", "unknown"]);
const V2_HW_KEYS = new Set([
  "os_family", "os_label", "arch", "cpu_vendor", "cpu_model", "cpu_cores",
  "gpu_pci_id", "gpu_driver", "display_backend", "board_vendor", "board_model",
  "ram_gib", "storage_classes", "wifi_chipset", "firmware", "secure_boot",
  "usb_bus_speed", "usb_size_bucket"
]);
const FLASH_BUCKETS_MS = [15000, 30000, 60000, 120000, 180000, 300000, 600000, 1200000, 3600000];

const digest = async (text) => {
  const bytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return Array.from(new Uint8Array(bytes), (x) => x.toString(16).padStart(2, "0")).join("");
};

async function readBoundedBody(request, limit) {
  if (
    request.headers.get("content-type") !== "application/json" ||
    request.headers.has("content-encoding") ||
    !request.body
  ) {
    return 415;
  }
  if (Number(request.headers.get("content-length")) > limit) return 413;
  const reader = request.body.getReader();
  const chunks = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (size + value.length > limit) {
      await reader.cancel();
      return 413;
    }
    chunks.push(value);
    size += value.length;
  }
  const merged = new Uint8Array(size);
  let off = 0;
  for (const c of chunks) {
    merged.set(c, off);
    off += c.length;
  }
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(merged);
  } catch {
    return 400;
  }
}

async function parseV1(request) {
  const raw = await readBoundedBody(request, MAX_V1_BYTES);
  if (typeof raw === "number") return raw;
  // Exact canonical Rust payload. Also excludes duplicate keys and escaped fields.
  const match = /^\{"v":1,"kind":"(session|download)","id":"([0-9a-f]{32})"\}$/.exec(raw);
  return match ? { kind: match[1], hash: await digest(match[2]) } : 400;
}

const cleanStr = (v, maxLen, fallback = "unknown") => {
  if (typeof v !== "string") return fallback;
  const s = v.replace(/[\x00-\x1f\x7f]/g, " ").trim().slice(0, maxLen);
  return s || fallback;
};

const optCleanStr = (v, maxLen) => {
  if (v === undefined || v === null) return null;
  if (typeof v !== "string") return undefined;
  const s = v.replace(/[\x00-\x1f\x7f]/g, " ").trim().slice(0, maxLen);
  return s || null;
};

const hasPiiToken = (s) =>
  /(?:https?:\/\/|\/home\/[A-Za-z0-9._-]+|\\Users\\[A-Za-z0-9._-]+|\b\d{1,3}(?:\.\d{1,3}){3}\b|(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2})/.test(
    s
  );

async function parseV2(request) {
  const raw = await readBoundedBody(request, MAX_V2_BYTES);
  if (typeof raw === "number") return raw;
  let obj;
  try {
    obj = JSON.parse(raw);
  } catch {
    return 400;
  }
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return 400;
  for (const k of Object.keys(obj)) {
    if (!V2_TOP_KEYS.has(k)) return 400;
  }
  if (obj.v !== 2) return 400;
  if (typeof obj.event_id !== "string" || !/^[0-9a-f]{32}$/.test(obj.event_id)) return 400;
  if (!["session", "download", "flash", "error", "boot"].includes(obj.kind)) return 400;
  if (!["flasher", "launcher"].includes(obj.source)) return 400;
  if (obj.kind === "boot" && (obj.source !== "launcher" || !obj.release_id)) return 400;
  if (typeof obj.app_version !== "string" || !/^\d+\.\d+\.\d+(?:-[a-z0-9.-]+)?$/i.test(obj.app_version) || obj.app_version.length > 24) return 400;
  if (obj.release_id !== undefined && (typeof obj.release_id !== "string" || !/^[a-z0-9_.-]{1,80}$/.test(obj.release_id) || hasPiiToken(obj.release_id))) return 400;
  if (obj.mirror_host !== undefined && (typeof obj.mirror_host !== "string" || !/^[a-z0-9.-]{1,80}$/.test(obj.mirror_host) || hasPiiToken(obj.mirror_host))) return 400;
  if (obj.cache_hit !== undefined && typeof obj.cache_hit !== "boolean") return 400;
  if (obj.kind !== "error" && obj.error !== undefined) return 400;
  if (!obj.hw || typeof obj.hw !== "object" || Array.isArray(obj.hw)) return 400;
  for (const k of Object.keys(obj.hw)) {
    if (!V2_HW_KEYS.has(k)) return 400;
    const value = obj.hw[k];
    if (k === "storage_classes") {
      if (!Array.isArray(value) || value.length > 8 || value.some(x => !["nvme","sata_ssd","sata_hdd","emmc","usb"].includes(x))) return 400;
    } else if (k === "cpu_cores" || k === "ram_gib") {
      if (!Number.isInteger(value) || value < 0 || value > 65535) return 400;
    } else if (value !== null && (typeof value !== "string" || value.length > 64 || hasPiiToken(value)
        || /(?:ssid|serial|uuid|wwn|token=|password=|@|[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12})/i.test(value))) return 400;
  }

  let err = null;
  if (obj.kind === "error") {
    if (!obj.error || typeof obj.error !== "object" || Array.isArray(obj.error)) return 400;
    const stage = optCleanStr(obj.error.stage, 24);
    const code = optCleanStr(obj.error.code, 40);
    const signature = optCleanStr(obj.error.signature, 160);
    if (!stage || !code || !signature || hasPiiToken(signature)) return 400;
    if (Object.keys(obj.error).some(k => !["stage","code","signature"].includes(k))
        || !["transfer","wifi","power","xorg_boot","usb_provision","launcher_download"].includes(stage)
        || !/^[A-Z_]{2,40}$/.test(code)
        || /(?:ssid|serial|wwn|uuid|token=|password=|@|[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12})/i.test(signature)) return 400;
    // Do not retain arbitrary client error text. Preserve the known legacy Xorg signature.
    err = { stage, code, signature: stage === "xorg_boot" && signature === "drmSetMaster failed" ? signature : code };
  }

  const privateDims = [["version", obj.app_version]];
  if (obj.durations_ms !== undefined) {
    if (!obj.durations_ms || typeof obj.durations_ms !== "object" || Array.isArray(obj.durations_ms)) return 400;
    for (const [step, ms] of Object.entries(obj.durations_ms)) {
      if (!["total_ms","download_ms","verify_ms","provision_ms","write_ms","boot_to_ui_ms"].includes(step)
          || !Number.isInteger(ms) || ms < 0 || ms > 86400000) return 400;
      privateDims.push([step, "duration", ms]);
    }
  }
  if (obj.cache_hit !== undefined) privateDims.push(["cache_hit", String(obj.cache_hit)]);
  if (obj.mirror_host) privateDims.push(["mirror_host", obj.mirror_host]);
  if (obj.kind === "session" || obj.kind === "flash") {
    for (const field of ["os_label","arch","cpu_model","cpu_cores","gpu_pci_id","display_backend","board_vendor","board_model","wifi_chipset","usb_size_bucket"]) {
      if (obj.hw[field] != null) privateDims.push([field, String(obj.hw[field])]);
    }
  }
  let totalMs = null;
  if (obj.durations_ms && typeof obj.durations_ms === "object") {
    const t = obj.durations_ms.total_ms;
    if (typeof t === "number" && Number.isInteger(t) && t >= 0 && t <= 86400000) {
      totalMs = t;
    }
  }

  const hw = {
    os_family: ["linux", "windows"].includes(obj.hw.os_family) ? obj.hw.os_family : "other",
    os_label: cleanStr(obj.hw.os_label, 48),
    cpu_vendor: cleanStr(obj.hw.cpu_vendor, 16),
    gpu_driver: cleanStr(obj.hw.gpu_driver, 24),
    ram_gib: Number.isInteger(obj.hw.ram_gib) && obj.hw.ram_gib > 0 && obj.hw.ram_gib <= 1024 ? String(obj.hw.ram_gib) : "unknown",
    firmware: ["uefi", "bios"].includes(obj.hw.firmware) ? obj.hw.firmware : "unknown",
    secure_boot: ["enabled", "disabled", "unknown"].includes(obj.hw.secure_boot) ? obj.hw.secure_boot : "unknown",
    usb_bus_speed: ["usb3", "usb2"].includes(obj.hw.usb_bus_speed) ? obj.hw.usb_bus_speed : "unknown",
    storage_classes: Array.isArray(obj.hw.storage_classes)
      ? obj.hw.storage_classes.filter((x) => ["nvme", "sata_ssd", "sata_hdd", "emmc"].includes(x)).slice(0, 6)
      : [],
  };
  if (hasPiiToken(hw.os_label)) return 400;

  const bootCompatModes = [];
  if (obj.kind === "boot") {
    if (hw.firmware === "bios") bootCompatModes.push("legacy_bios");
    else if (hw.firmware === "uefi") {
      bootCompatModes.push("uefi");
      if (hw.secure_boot === "enabled") bootCompatModes.push("secure_boot_strict");
    }
  }

  return {
    privateDims,
    hash: await digest("v2:" + obj.event_id),
    kind: obj.kind,
    source: obj.source,
    app_version: cleanStr(obj.app_version, 24),
    boot_mode: ["normal", "toram"].includes(obj.boot_mode) ? obj.boot_mode : null,
    release_id: optCleanStr(obj.release_id, 64) || null,
    bootCompatModes,
    totalMs,
    err,
    hw,
  };
}

async function ingestV1(db, event, now) {
  const day = now.toISOString().slice(0, 10);
  const minute = Math.floor(now.getTime() / 60000);
  const [seen] = await db.batch([
    db.prepare(`INSERT OR IGNORE INTO seen(digest,day)
      SELECT ?,? WHERE NOT EXISTS (
        SELECT 1 FROM totals WHERE day=? AND
          (session+download>=4000 OR (minute=? AND burst>=30)))`)
      .bind(event.hash, day, day, minute),
    db.prepare(`INSERT INTO totals(day,session,download,minute,burst)
      SELECT ?,?,?,?,1 WHERE changes()=1
      ON CONFLICT(day) DO UPDATE SET
        session=session+excluded.session, download=download+excluded.download,
        burst=CASE WHEN minute=excluded.minute THEN burst+1 ELSE 1 END,
        minute=excluded.minute`)
      .bind(day, Number(event.kind === "session"), Number(event.kind === "download"), minute)
  ]);
  return new Response(null, { status: seen.meta.changes ? 204 : 429 });
}

const flashBucket = (ms) => FLASH_BUCKETS_MS.find((b) => ms <= b) ?? FLASH_BUCKETS_MS[FLASH_BUCKETS_MS.length - 1];

async function ingestV2(db, ev, now) {
  const day = now.toISOString().slice(0, 10);
  const month = day.slice(0, 7);
  const minute = Math.floor(now.getTime() / 60000);

  // Every subsequent statement changes exactly one row on acceptance and
  // zero rows on duplicate or limit. Keep this chain in the same transaction.
  const stmts = [
    db.prepare(`INSERT OR IGNORE INTO seen(digest,day)
      SELECT ?,? WHERE
        (SELECT COALESCE(SUM(count),0) FROM totals_v2 WHERE day=?) < 8000 AND
        (SELECT COALESCE(SUM(burst),0) FROM totals_v2 WHERE day=? AND minute=?) < 60`)
      .bind(ev.hash, day, day, day, minute),
    db.prepare(`INSERT INTO totals_v2(day,source,kind,count,minute,burst)
      SELECT ?,?,?,1,?,1 WHERE changes()=1
      ON CONFLICT(day,source,kind) DO UPDATE SET
        count=count+1,
        burst=CASE WHEN minute=excluded.minute THEN burst+1 ELSE 1 END,
        minute=excluded.minute`).bind(day, ev.source, ev.kind, minute),
  ];

  if (ev.kind === "session" || ev.kind === "flash") {
    const dims = [
      ["cpu_vendor", ev.hw.cpu_vendor],
      ["gpu_driver", ev.hw.gpu_driver],
      ["ram_gib", ev.hw.ram_gib],
      ["firmware", ev.hw.firmware],
      ["secure_boot", ev.hw.secure_boot],
      ["host_os", ev.hw.os_family],
      ["usb_speed", ev.hw.usb_bus_speed],
    ];
    for (const sc of new Set(ev.hw.storage_classes)) dims.push(["storage", sc]);
    if (ev.boot_mode) dims.push(["boot_mode", ev.boot_mode]);
    for (const [dim, key] of dims) {
      stmts.push(
        db.prepare(`INSERT INTO hw_monthly(month,dim,key,total)
          SELECT ?,?,?,1 WHERE changes()=1
          ON CONFLICT(month,dim,key) DO UPDATE SET total=total+1`)
          .bind(month, dim, key)
      );
    }
  }

  if (ev.kind === "flash" && ev.totalMs !== null) {
    const bucket = flashBucket(ev.totalMs);
    stmts.push(
      db.prepare(`INSERT INTO flash_hist(month,usb_speed,host_os,bucket_ms,total,sum_total_ms)
        SELECT ?,?,?,?,1,? WHERE changes()=1
        ON CONFLICT(month,usb_speed,host_os,bucket_ms) DO UPDATE SET
          total=total+1, sum_total_ms=sum_total_ms+excluded.sum_total_ms`)
        .bind(month, ev.hw.usb_bus_speed, ev.hw.os_family, bucket, ev.totalMs)
    );
  }

  if (ev.kind === "download" && ev.release_id) {
    stmts.push(
      db.prepare(`INSERT INTO hw_monthly(month,dim,key,total)
        SELECT ?,'release',?,1 WHERE changes()=1
        ON CONFLICT(month,dim,key) DO UPDATE SET total=total+1`)
        .bind(month, ev.release_id)
    );
  }

  if (ev.kind === "error" && ev.err) {
    const hwSig = `${ev.hw.os_family}|${ev.hw.gpu_driver}|${ev.hw.firmware}`;
    stmts.push(
      db.prepare(`INSERT INTO error_aggregates(day,source,app_version,stage,error_code,hw_sig,signature,occurrence_count)
        SELECT ?,?,?,?,?,?,?,1 WHERE changes()=1
        ON CONFLICT(day,source,app_version,stage,error_code,hw_sig) DO UPDATE SET
          occurrence_count=occurrence_count+1, signature=excluded.signature`)
        .bind(day, ev.source, ev.app_version, ev.err.stage, ev.err.code, hwSig, ev.err.signature)
    );
  }

  if (ev.kind === "boot" && ev.release_id && ev.bootCompatModes.length > 0) {
    for (const mode of ev.bootCompatModes) {
      stmts.push(
        db.prepare(`INSERT INTO boot_compatibility(release_id,mode,verified_count,updated_at)
          SELECT ?,?,1,? WHERE changes()=1
          ON CONFLICT(release_id,mode) DO UPDATE SET
            verified_count=verified_count+1, updated_at=excluded.updated_at`)
          .bind(ev.release_id, mode, day)
      );
    }
  }

  for (const [dim, key, ms = 0] of ev.privateDims) {
    stmts.push(db.prepare(`INSERT INTO private_monthly(month,source,kind,dim,key,total,sum_ms)
      SELECT ?,?,?,?,?,1,? WHERE changes()=1
      ON CONFLICT(month,source,kind,dim,key) DO UPDATE SET total=total+1,sum_ms=sum_ms+excluded.sum_ms`)
      .bind(month, ev.source, ev.kind, dim, key, ms));
  }
  const [seen] = await db.batch(stmts);
  if (seen.meta.changes) return new Response(null, { status: 204 });
  const duplicate = await db.prepare("SELECT 1 AS hit FROM seen WHERE digest=?").bind(ev.hash).first();
  return new Response(null, { status: duplicate ? 409 : 429 });
}

async function parseV3(request) {
  const raw = await readBoundedBody(request, MAX_V3_BYTES);
  if (typeof raw === "number") return raw;
  let obj;
  try {
    obj = JSON.parse(raw);
  } catch {
    return 400;
  }
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return 400;
  for (const k of Object.keys(obj)) {
    if (!V3_TOP_KEYS.has(k)) return 400;
  }
  if (obj.v !== 3) return 400;
  if (typeof obj.event_id !== "string" || !/^[0-9a-f]{32}$/.test(obj.event_id)) return 400;
  if (!V3_SOURCES.has(obj.source)) return 400;
  if (typeof obj.app_version !== "string" || !/^\d{1,4}\.\d{1,4}\.\d{1,4}$/.test(obj.app_version) || obj.app_version.length > 24) return 400;
  if (!V3_INCIDENT_TYPES.has(obj.incident_type)) return 400;
  if (!V3_SEVERITIES.has(obj.severity)) return 400;
  if (!V3_COMPONENTS.has(obj.component)) return 400;
  if (!V3_KERNEL_CATS.has(obj.kernel_category)) return 400;
  if (!V3_BOOT_MODES.has(obj.boot_mode)) return 400;
  if (!V3_PHASES.has(obj.phase)) return 400;
  if (typeof obj.metric_bucket !== "string" || !/^(?:psi_gt_|count_|b_)\d{1,3}$/.test(obj.metric_bucket) || hasPiiToken(obj.metric_bucket)) return 400;
  if (obj.duration_ms !== undefined && (!Number.isInteger(obj.duration_ms) || obj.duration_ms < 0 || obj.duration_ms > 86400000)) return 400;
  if (!V3_ACTIONS.has(obj.attempted_action)) return 400;
  if (!V3_OUTCOMES.has(obj.outcome)) return 400;

  return {
    hash: await digest("v3:" + obj.event_id),
    source: obj.source,
    app_version: obj.app_version,
    incident_type: obj.incident_type,
    severity: obj.severity,
    component: obj.component,
    kernel_category: obj.kernel_category,
    boot_mode: obj.boot_mode,
    phase: obj.phase,
    metric_bucket: obj.metric_bucket,
    duration_ms: obj.duration_ms ?? 0,
    attempted_action: obj.attempted_action,
    outcome: obj.outcome,
  };
}

async function ingestV3(db, ev, now) {
  const day = now.toISOString().slice(0, 10);
  const minute = Math.floor(now.getTime() / 60000);

  const [seen] = await db.batch([
    db.prepare(`INSERT OR IGNORE INTO seen(digest,day)
      SELECT ?,? WHERE
        (SELECT COALESCE(SUM(count),0) FROM totals_v2 WHERE day=?) < 8000 AND
        (SELECT COALESCE(SUM(burst),0) FROM totals_v2 WHERE day=? AND minute=?) < 60`)
      .bind(ev.hash, day, day, day, minute),
    db.prepare(`INSERT INTO totals_v2(day,source,kind,count,minute,burst)
      SELECT ?,?,'health_v3',1,?,1 WHERE changes()=1
      ON CONFLICT(day,source,kind) DO UPDATE SET
        count=count+1,
        burst=CASE WHEN minute=excluded.minute THEN burst+1 ELSE 1 END,
        minute=excluded.minute`).bind(day, ev.source, minute),
    db.prepare(`INSERT INTO incidents_v3(
        day,source,app_version,incident_type,severity,component,kernel_category,
        boot_mode,phase,metric_bucket,attempted_action,outcome,occurrence_count,sum_duration_ms
      )
      SELECT ?,?,?,?,?,?,?,?,?,?,?,?,1,? WHERE changes()=1
      ON CONFLICT(day,source,app_version,incident_type,severity,component,kernel_category,boot_mode,phase,metric_bucket,attempted_action,outcome)
      DO UPDATE SET
        occurrence_count=occurrence_count+1,
        sum_duration_ms=sum_duration_ms+excluded.sum_duration_ms`)
      .bind(
        day, ev.source, ev.app_version, ev.incident_type, ev.severity, ev.component,
        ev.kernel_category, ev.boot_mode, ev.phase, ev.metric_bucket,
        ev.attempted_action, ev.outcome, ev.duration_ms
      ),
  ]);
  if (seen.meta.changes) return new Response(null, { status: 204 });
  const duplicate = await db.prepare("SELECT 1 AS hit FROM seen WHERE digest=?").bind(ev.hash).first();
  return new Response(null, { status: duplicate ? 409 : 429 });
}

const safeCount = (n) => (Number.isSafeInteger(n) && n >= 20 ? n : null);

function prevMonthWindow(now) {
  const end = now.toISOString().slice(0, 7) + "-01";
  const previous = new Date(end + "T00:00:00Z");
  previous.setUTCMonth(previous.getUTCMonth() - 1);
  return { start: previous.toISOString().slice(0, 10), end, month: previous.toISOString().slice(0, 7) };
}

function rollingWindow(now) {
  const end = now.toISOString().slice(0, 10);
  const startDate = new Date(end + "T00:00:00Z");
  startDate.setUTCDate(startDate.getUTCDate() - 29);
  const start = startDate.toISOString().slice(0, 10);
  return { start, end, startMonth: start.slice(0, 7), endMonth: end.slice(0, 7) };
}

async function statsV1(db, now) {
  const { start, end } = prevMonthWindow(now);
  const row = await db.prepare(`SELECT SUM(session) AS sessions, SUM(download) AS downloads
    FROM totals WHERE day>=? AND day<?`).bind(start, end).first();
  return Response.json(
    { v: 1, start, end, sessions: safeCount(row?.sessions), downloads: safeCount(row?.downloads) },
    { headers: { "Cache-Control": "public, max-age=3600", "X-Content-Type-Options": "nosniff" } }
  );
}

async function statsV2(db, now) {
  const { start, end, startMonth, endMonth } = rollingWindow(now);
  const v1 = await db.prepare(`SELECT SUM(session) AS sessions, SUM(download) AS downloads
    FROM totals WHERE day>=? AND day<=?`).bind(start, end).first();
  const v2Rows = (await db.prepare(`SELECT kind, SUM(count) AS total
    FROM totals_v2 WHERE day>=? AND day<=? GROUP BY kind`).bind(start, end).all()).results;
  const byKind = Object.fromEntries(v2Rows.map((r) => [r.kind, r.total]));
  const sessions = safeCount((v1?.sessions || 0) + (byKind.session || 0));
  const downloads = safeCount((v1?.downloads || 0) + (byKind.download || 0));
  const flashes = safeCount(byKind.flash || 0);
  const errors = safeCount(byKind.error || 0);

  const hwRows = (await db.prepare(
    `SELECT dim, key, SUM(total) AS total FROM hw_monthly WHERE month>=? AND month<=? GROUP BY dim, key`
  ).bind(startMonth, endMonth).all()).results;
  const hardware = {};
  for (const r of hwRows) {
    if (!Number.isSafeInteger(r.total) || r.total < 20) continue;
    hardware[r.dim] ??= {};
    hardware[r.dim][r.key] = r.total;
  }

  const histRows = (await db.prepare(
    `SELECT usb_speed, SUM(total) AS n, SUM(sum_total_ms) AS sum_ms FROM flash_hist WHERE month>=? AND month<=? GROUP BY usb_speed`
  ).bind(startMonth, endMonth).all()).results;
  const flash_avg_ms_by_usb = {};
  for (const r of histRows) {
    if (Number.isSafeInteger(r.n) && r.n >= 20 && Number.isSafeInteger(r.sum_ms)) {
      flash_avg_ms_by_usb[r.usb_speed] = Math.round(r.sum_ms / r.n);
    }
  }

  const compatRows = (await db.prepare(
    `SELECT release_id, mode, verified_count FROM boot_compatibility
     WHERE verified_count >= 1
     ORDER BY verified_count DESC, release_id ASC`
  ).all()).results;
  const boot_compatibility = {};
  for (const r of compatRows) {
    if (!Number.isSafeInteger(r.verified_count) || r.verified_count < 1) continue;
    boot_compatibility[r.release_id] ??= {};
    boot_compatibility[r.release_id][r.mode] = r.verified_count;
  }

  return Response.json(
    { v: 2, start, end, sessions, downloads, flashes, errors, flash_avg_ms_by_usb, hardware, boot_compatibility },
    {
      headers: {
        "Cache-Control": "public, max-age=3600",
        "X-Content-Type-Options": "nosniff",
        "Access-Control-Allow-Origin": "*",
      },
    }
  );
}

async function adminTelemetry(request, env, db) {
  const errors = (await db.prepare(
    `SELECT day, source, app_version, stage, error_code, hw_sig, signature, occurrence_count
     FROM error_aggregates ORDER BY day DESC, occurrence_count DESC LIMIT ?`
  ).bind(100).all()).results;
  const benchmarks = (await db.prepare(
    `SELECT month, usb_speed, host_os, bucket_ms, total, sum_total_ms
     FROM flash_hist ORDER BY month DESC LIMIT ?`
  ).bind(100).all()).results;
  const totals = (await db.prepare(
    `SELECT day, source, kind, count FROM totals_v2 ORDER BY day DESC, source, kind`
  ).all()).results;
  const legacy = await db.prepare(
    "SELECT COALESCE(SUM(session),0) AS session, COALESCE(SUM(download),0) AS download FROM totals"
  ).first();
  const diagnostics = (await db.prepare(
    "SELECT month,source,kind,dim,key,total,sum_ms FROM private_monthly ORDER BY month DESC,(key='duration') DESC,total DESC,source,kind,dim,key LIMIT ?"
  ).bind(500).all()).results;
  const boot_compatibility = (await db.prepare(
    "SELECT release_id, mode, verified_count, updated_at FROM boot_compatibility ORDER BY verified_count DESC LIMIT ?"
  ).bind(200).all()).results;
  const incidents_v3 = (await db.prepare(
    `SELECT day, source, app_version, incident_type, severity, component, kernel_category,
            boot_mode, phase, metric_bucket, attempted_action, outcome, occurrence_count, sum_duration_ms
     FROM incidents_v3 ORDER BY day DESC, occurrence_count DESC LIMIT ?`
  ).bind(250).all()).results;
  return Response.json(
    {
      errors,
      benchmarks,
      totals,
      legacy,
      diagnostics,
      boot_compatibility,
      incidents_v3,
      health_coverage_note: "Counts reflect opt-in events only; missing reports do not imply stability or device health.",
    },
    { headers: { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" } }
  );
}

async function publicCatalogue(db, env, legacy) {
  // A signature covers the entire revision. Never filter rows out of a signed document.
  const compatible = legacy ? `status IN ('published','superseded') AND NOT EXISTS (
    SELECT 1 FROM json_each(manifest_json,'$.releases') AS entry
    WHERE json_extract(entry.value,'$.distribution') NOT IN ('debian','ubuntu','fedora','linuxmint')
  )` : "status='published'";
  const row = await db.prepare(
    `SELECT revision, manifest_json, signature_b64, published_at
     FROM catalogue_revisions WHERE ${compatible} ORDER BY revision DESC LIMIT 1`
  ).first();
  if (!row) return new Response(null, { status: 404 });
  let manifest;
  try { manifest = JSON.parse(row.manifest_json); } catch { return new Response(null, { status: 500 }); }
  if (manifest.catalogue_version !== row.revision || !valid(manifest) || !await signed(row,env))
    return failure(503,"No trustworthy catalogue");
  return Response.json(
    {
      revision: row.revision,
      manifest_json: row.manifest_json,
      published_at: row.published_at,
      signature_b64: row.signature_b64 || null,
      manifest,
    },
    { headers: { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" } }
  );
}

async function adminCatalogueList(request, env, db) {
  const revisions = (await db.prepare(
    `SELECT revision, status, actor, summary, manifest_json, signature_b64, created_at, published_at
     FROM catalogue_revisions ORDER BY revision DESC LIMIT ?`
  ).bind(50).all()).results;
  return Response.json(
    { revisions, signing_configured: await catalogueKey(env) !== null },
    { headers: { "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" } }
  );
}

function failure(status, error) {
  return Response.json({error}, {status, headers:{"Cache-Control":"no-store"}});
}

async function changeCatalogue(request, env, actor, action) {
  const raw = await readBoundedBody(request, action === "draft" ? MAX_CATALOGUE_BYTES : 8192);
  if (typeof raw === "number") return failure(raw,"Invalid request");
  let body;
  try { body = JSON.parse(raw); } catch { return failure(400,"Invalid JSON"); }
  const db = env.DB;
  const now = new Date();
  const max = (await db.prepare("SELECT COALESCE(MAX(revision),0) AS n FROM catalogue_revisions").first()).n;
  let manifest, summary;
  if (action === "draft") {
    manifest = body?.manifest;
    summary = cleanStr(body?.summary || "Catalogue draft",200,"Catalogue draft");
  } else {
    const revision = action === "publish" ? body?.revision : body?.target_revision;
    if (!Number.isSafeInteger(revision) || revision < 1 || body.confirm !== true)
      return failure(400,"Confirm the revision explicitly");
    const row = await db.prepare("SELECT * FROM catalogue_revisions WHERE revision=?").bind(revision).first();
    if (!row) return failure(404,"Unknown revision");
    manifest = JSON.parse(row.manifest_json);
    if (manifest.catalogue_version !== revision || !valid(manifest)) return failure(400,"Invalid or expired revision");
    if (action === "publish") {
      if (row.status !== "validated" || revision !== max) return failure(409,"Stale revision");
      if (!await signed({...row,signature_b64:body.signature_b64}, env)) return failure(403,"Invalid signature");
      const result = await db.prepare(
        `UPDATE catalogue_revisions SET status='published',signature_b64=?,published_at=?
         WHERE revision=? AND status='validated' AND manifest_json=?
         AND revision=(SELECT MAX(revision) FROM catalogue_revisions)`
      ).bind(body.signature_b64,now.toISOString(),revision,row.manifest_json).run();
      if (result.meta.changes !== 1) return failure(409,"Revision changed");
      return Response.json({revision,status:"published",published_at:now.toISOString()});
    }
    if (row.status !== "superseded" || !await signed(row,env)) return failure(403,"Untrusted rollback source");
    summary = "Rollback to revision " + revision;
  }
  if (!valid(manifest)) return failure(400,"Invalid catalogue. Check publisher, image, evidence and expiry.");
  const revision = Math.max(max+1, manifest.catalogue_version+1);
  manifest.catalogue_version = revision;
  for (const release of manifest.releases) release.trusted_catalogue_version = revision;
  const json = JSON.stringify(manifest);
  if (!valid(manifest) || new TextEncoder().encode(json).length > MAX_CATALOGUE_BYTES)
    return failure(400,"Invalid revision");
  const result = await db.prepare(
    `INSERT INTO catalogue_revisions(revision,status,actor,summary,manifest_json,created_at)
     SELECT ?, 'validated', ?, ?, ?, ? WHERE (SELECT COALESCE(MAX(revision),0) FROM catalogue_revisions)=?`
  ).bind(revision,actor,summary,json,now.toISOString(),max).run();
  if (result.meta.changes !== 1) return failure(409,"Refresh and retry");
  return Response.json({revision,status:"validated",actor,summary,manifest_json:json},{status:201});
}

export default {
  async fetch(request, env) {
    try {
      const url = new URL(request.url);
      if (url.protocol !== "https:" || url.search) return new Response(null, { status: 400 });
      if (url.pathname === "/v1/stats" && request.method === "GET") {
        return await statsV1(env.DB, new Date());
      }
      if (url.pathname === "/v2/stats" && request.method === "GET") {
        return await statsV2(env.DB, new Date());
      }
      if (env.CATALOGUE_PUBLIC_KEY_B64 && ["/v1/catalogue","/v2/catalogue"].includes(url.pathname) && request.method === "GET") {
        return await publicCatalogue(env.DB, env,url.pathname === "/v1/catalogue");
      }
      if (url.pathname.includes("/admin/")) {
        const actor = await identity(request,env);
        if (!actor) return failure(401,"Access denied");
        if (url.pathname === "/v2/admin/telemetry" && request.method === "GET")
          return await adminTelemetry(request,env,env.DB);
        if (url.pathname === "/v1/admin/catalogue" && request.method === "GET")
          return await adminCatalogueList(request,env,env.DB);
        const route = url.pathname.match(/^\/v1\/admin\/catalogue\/(draft|publish|rollback)$/);
        if (route && request.method === "POST") {
          const response = await changeCatalogue(request,env,actor,route[1]);
          response.headers.set("Cache-Control","no-store");
          return response;
        }
        return failure(404,"Unknown operation");
      }
      if (url.pathname === "/v1/events" && request.method === "POST") {
        const event = await parseV1(request);
        if (typeof event === "number") return new Response(null, { status: event });
        return await ingestV1(env.DB, event, new Date());
      }
      if (url.pathname === "/v2/events" && request.method === "POST") {
        const event = await parseV2(request);
        if (typeof event === "number") return new Response(null, { status: event });
        return await ingestV2(env.DB, event, new Date());
      }
      if (url.pathname === "/v3/events" && request.method === "POST") {
        const event = await parseV3(request);
        if (typeof event === "number") return new Response(null, { status: event });
        return await ingestV3(env.DB, event, new Date());
      }
      return new Response(null, { status: 404 });
    } catch {
      return new Response(null, { status: 503 });
    }
  },
  async scheduled(controller, env) {
    const today = new Date(controller.scheduledTime).toISOString().slice(0, 10);
    await env.DB.batch([
      env.DB.prepare("DELETE FROM seen WHERE day<=date(?,'-29 days')").bind(today),
      env.DB.prepare("DELETE FROM totals WHERE day<date(?,'-3 months')").bind(today),
      env.DB.prepare("DELETE FROM totals_v2 WHERE day<date(?,'-3 months')").bind(today),
      env.DB.prepare("DELETE FROM error_aggregates WHERE day<date(?,'-3 months')").bind(today),
      env.DB.prepare("DELETE FROM incidents_v3 WHERE day<date(?,'-3 months')").bind(today),
      env.DB.prepare("DELETE FROM hw_monthly WHERE month<strftime('%Y-%m',date(?,'-4 months'))").bind(today),
      env.DB.prepare("DELETE FROM private_monthly WHERE month<strftime('%Y-%m',date(?,'-3 months'))").bind(today),
      env.DB.prepare("DELETE FROM flash_hist WHERE month<strftime('%Y-%m',date(?,'-4 months'))").bind(today)
    ]);
  }
};
