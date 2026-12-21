"use strict";

const state = {
  workerUrl: location.origin,
  connected: false,
  signingConfigured: false,
  generation: 0,
  telemetry: null,
  revisions: [],
  draftManifest: {
    schema_version: 1,
    catalogue_version: 1,
    releases: [],
  },
  pendingPublishRev: null,
};

const $ = (id) => document.getElementById(id);

function setBanner(msg, isError = false) {
  const el = $("status-banner");
  if (!msg) {
    el.hidden = true;
    el.textContent = "";
    el.className = "banner";
    return;
  }
  el.hidden = false;
  el.textContent = msg;
  el.className = isError ? "banner error" : "banner";
}

function setConnBadge(text, cls) {
  const b = $("conn-badge");
  b.textContent = text;
  b.className = `badge ${cls}`;
}

function clearAndAppendRow(tbody, cols, msg) {
  tbody.innerHTML = "";
  const tr = document.createElement("tr");
  const td = document.createElement("td");
  td.colSpan = cols;
  td.className = "empty";
  td.textContent = msg;
  tr.appendChild(td);
  tbody.appendChild(tr);
}

function makeCell(text) {
  const td = document.createElement("td");
  td.textContent = text == null ? "—" : String(text);
  return td;
}

function authHeaders() {
  return {
    "content-type": "application/json",
  };
}

async function apiGet(path) {
  const res = await fetch(`${state.workerUrl}${path}`, {
    method: "GET",
    redirect: "error", cache: "no-store",
  });
  if (!res.ok) throw new Error(`HTTP ${res.status} on ${path}`);
  return res.json();
}

async function apiPost(path, body) {
  const res = await fetch(`${state.workerUrl}${path}`, {
    method: "POST",
    headers: authHeaders(), redirect: "error", cache: "no-store",
    body: JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status} on ${path}`);
  return data;
}

function averageMs(sum, count) {
  return Number.isSafeInteger(sum) && sum >= 0 && Number.isSafeInteger(count) && count > 0
    ? Math.round(sum / count) : null;
}

function renderTelemetry() {
  const data = state.telemetry;
  if (!data) return;

  const totalsByKind = {session: data.legacy?.session ?? 0, download: data.legacy?.download ?? 0};
  $("legacy-note").textContent = data.legacy
    ? `Retained totals include ${data.legacy.session} legacy v1 sessions and ${data.legacy.download} legacy v1 downloads.`
    : "Showing v2 sessions and downloads only. Legacy totals unavailable.";
  for (const r of data.totals || []) {
    totalsByKind[r.kind] = (totalsByKind[r.kind] || 0) + Number(r.count || 0);
  }
  $("kpi-sessions").textContent = String(totalsByKind.session || 0);
  $("kpi-downloads").textContent = String(totalsByKind.download || 0);
  $("kpi-flashes").textContent = String(totalsByKind.flash || 0);
  $("kpi-boots").textContent = String(totalsByKind.boot || 0);

  const v3Rows = data.incidents_v3 || [];
  const v3Total = v3Rows.reduce((a, r) => a + Number(r.occurrence_count || 0), 0);
  $("kpi-v3").textContent = String(totalsByKind.health_v3 ?? v3Total);
  $("v3-coverage-note").textContent =
    data.health_coverage_note ||
    "Counts reflect opt-in events only; missing reports do not imply stability or device health.";

  const v3Body = $("v3-tbody");
  if (!v3Rows.length) {
    clearAndAppendRow(v3Body, 10, "No v3 health supervisor incidents reported.");
  } else {
    v3Body.innerHTML = "";
    for (const r of v3Rows) {
      const tr = document.createElement("tr");
      tr.append(
        makeCell(r.day),
        makeCell(r.source),
        makeCell(r.app_version),
        makeCell(r.incident_type),
        makeCell(r.severity),
        makeCell(r.component),
        makeCell(r.boot_mode),
        makeCell(r.attempted_action),
        makeCell(r.outcome),
        makeCell(r.occurrence_count)
      );
      v3Body.appendChild(tr);
    }
  }

  const benchBody = $("bench-tbody");
  const benches = data.benchmarks || [];
  if (!benches.length) {
    clearAndAppendRow(benchBody, 6, "No flash histogram samples.");
  } else {
    benchBody.innerHTML = "";
    for (const b of benches) {
      const avg = averageMs(b.sum_total_ms, b.total);
      const tr = document.createElement("tr");
      tr.append(
        makeCell(b.month),
        makeCell(b.usb_speed),
        makeCell(b.host_os),
        makeCell(b.bucket_ms),
        makeCell(b.total),
        makeCell(avg)
      );
      benchBody.appendChild(tr);
    }
  }

  const diagBody = $("diag-tbody");
  const diags = data.diagnostics || [];
  if (!diags.length) {
    clearAndAppendRow(diagBody, 7, "No diagnostic rollups.");
  } else {
    diagBody.innerHTML = "";
    for (const d of diags) {
      const tr = document.createElement("tr");
      tr.append(
        makeCell(d.month),
        makeCell(d.source),
        makeCell(d.kind),
        makeCell(d.dim),
        makeCell(d.key),
        makeCell(d.total),
        makeCell(d.key === "duration" && d.dim.endsWith("_ms") ? averageMs(d.sum_ms, d.total) : null)
      );
      diagBody.appendChild(tr);
    }
  }

  const errBody = $("err-tbody");
  const errs = data.errors || [];
  if (!errs.length) {
    clearAndAppendRow(errBody, 7, "No scrubbed error aggregates.");
  } else {
    errBody.innerHTML = "";
    for (const e of errs) {
      const tr = document.createElement("tr");
      tr.append(
        makeCell(e.day),
        makeCell(e.source),
        makeCell(e.app_version),
        makeCell(e.stage),
        makeCell(e.error_code),
        makeCell(e.hw_sig),
        makeCell(e.occurrence_count)
      );
      errBody.appendChild(tr);
    }
  }

  const bootBody = $("boot-tbody");
  const boots = data.boot_compatibility || [];
  if (!boots.length) {
    clearAndAppendRow(bootBody, 4, "No community boot compatibility reports.");
  } else {
    bootBody.innerHTML = "";
    for (const b of boots) {
      const tr = document.createElement("tr");
      tr.append(
        makeCell(b.release_id),
        makeCell(b.mode),
        makeCell(b.verified_count),
        makeCell(b.updated_at)
      );
      bootBody.appendChild(tr);
    }
  }
}

$("import").addEventListener("click", () => {
  try {
    const data = JSON.parse($("manifest").value);
    if (!Array.isArray(data.releases) || !data.releases.every(r => typeof r?.image?.sha256 === "string"))
      throw new Error("Provide complete release metadata");
    state.draftManifest = data;
    renderCatalogue();
  } catch (e) { setBanner(e.message,true); }
});

function updateActions() {
  $("btn-save-draft").disabled = !state.connected;
  $("btn-publish-rev").disabled = !state.connected || !state.signingConfigured ||
    state.revisions[0]?.status !== "validated";
  $("signing-status").textContent = !state.connected ? "Connect to manage revisions."
    : !state.signingConfigured ? "Drafts only. Offline verification key missing, invalid or unconfirmed."
    : "Publishing requires the latest validated draft and its offline Ed25519 signature.";
}

function renderCatalogue() {
  updateActions();
  $("manifest").value = JSON.stringify(state.draftManifest,null,2);
  const catBody = $("cat-tbody");
  const releases = state.draftManifest.releases || [];
  const evidence = $("gh-tests");
  evidence.innerHTML = "";
  for (const release of releases) {
    const test = release.tested_compatibility;
    if (!test?.evidence_ids?.length) continue;
    const div = document.createElement("div");
    div.className = "list-item";
    div.textContent = `${release.display_name} · UEFI ${test.uefi} · BIOS ${test.legacy_bios} · Secure Boot ${test.secure_boot_strict} · ${test.evidence_ids.join(", ")}`;
    evidence.appendChild(div);
  }
  if (!evidence.children.length) evidence.textContent = "No boot evidence recorded for this selection.";
  $("draft-count").textContent = new Set(releases.map(r=>r.distribution)).size + " distributions · " + releases.length + " images in editor. Publication requires offline signing.";
  if (!releases.length) {
    clearAndAppendRow(catBody, 6, "No release entries in current draft.");
  } else {
    catBody.innerHTML = "";
    releases.forEach((rel, idx) => {
      const tr = document.createElement("tr");
      const shaShort = rel.image?.sha256 ? `${rel.image.sha256.slice(0, 12)}…` : "—";
      const actTd = document.createElement("td");
      const editBtn = document.createElement("button");
      editBtn.type = "button";
      editBtn.className = "btn small";
      editBtn.textContent = "Edit";
      editBtn.addEventListener("click", () => loadEntryIntoForm(rel));

      const revBtn = document.createElement("button");
      revBtn.type = "button";
      revBtn.className = "btn small";
      revBtn.textContent = "Remove";
      revBtn.addEventListener("click", () => {
        state.draftManifest.releases.splice(idx,1);
        renderCatalogue();
      });

      actTd.append(editBtn, " ", revBtn);
      tr.append(
        makeCell(rel.release_id),
        makeCell(rel.display_name),
        makeCell(rel.status || "active"),
        makeCell(rel.image?.mirrors?.length || 0),
        makeCell(shaShort),
        actTd
      );
      catBody.appendChild(tr);
    });
  }

  const revBody = $("rev-tbody");
  if (!state.revisions.length) {
    clearAndAppendRow(revBody, 7, "No revisions persisted on Worker yet.");
  } else {
    revBody.innerHTML = "";
    for (const rev of state.revisions) {
      const tr = document.createElement("tr");
      const actTd = document.createElement("td");
      if (rev.status === "validated" && rev === state.revisions[0]) {
        const pubBtn = document.createElement("button");
        pubBtn.disabled = $("btn-publish-rev").disabled;
        pubBtn.type = "button";
        pubBtn.className = "btn small primary";
        pubBtn.textContent = "Publish";
        pubBtn.addEventListener("click", () => openPublishDialog(rev.revision));
        actTd.appendChild(pubBtn);
      } else if (rev.status === "superseded") {
        const rbBtn = document.createElement("button");
        rbBtn.type = "button";
        rbBtn.className = "btn small";
        rbBtn.textContent = "Rollback Here";
        rbBtn.addEventListener("click", () => rollbackToRevision(rev.revision));
        actTd.appendChild(rbBtn);
      } else {
        actTd.textContent = "—";
      }
      tr.append(
        makeCell(`r${rev.revision}`),
        makeCell(rev.status),
        makeCell(rev.actor),
        makeCell(rev.summary),
        makeCell(rev.created_at),
        makeCell(rev.published_at || "—"),
        actTd
      );
      revBody.appendChild(tr);
    }
  }
}

function loadEntryIntoForm(rel) {
  $("new-fields").hidden = true;
  $("f-id").readOnly = true;
  $("f-id").value = rel.release_id || "";
  $("f-name").value = rel.display_name || "";
  $("f-mirrors").value = (rel.image?.mirrors || []).join("\n");
  $("f-sha256").value = rel.image?.sha256 || "";
  $("form-error").hidden = true;
}

function validateEntryForm() {
  const release_id = $("f-id").value.trim();
  const display_name = $("f-name").value.trim();
  const mirrors = $("f-mirrors").value
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean);
  const sha256 = $("f-sha256").value.trim().toLowerCase();

  if (!/^[a-z0-9._-]{1,80}$/.test(release_id)) return "Release ID must be 1-80 lowercase alphanumeric/._- chars.";
  if (!display_name || display_name.length > 100) return "Display Name is required (max 100 chars).";
  if (!mirrors.length) return "At least one HTTPS mirror URL is required.";
  for (const m of mirrors) {
    let u;
    try { u = new URL(m); } catch { return `Invalid URL: ${m}`; }
    if (u.protocol !== "https:") return `Only HTTPS mirrors allowed: ${m}`;
    if (/^(localhost|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/i.test(u.hostname)) {
      return `Private/loopback mirror rejected: ${u.hostname}`;
    }
  }
  if (!/^[0-9a-f]{64}$/.test(sha256)) return "SHA-256 must be 64 hex characters.";

  const existing = state.draftManifest.releases.find(r => r.release_id === release_id);
  if (!existing) {
    const value = id => $("f-"+id).value.trim();
    const distribution = value("distro"), version = value("version"), size_bytes = Number(value("size"));
    if (!/^[a-z][a-z0-9-]{0,39}$/.test(distribution) || !/^[A-Za-z0-9._-]{1,40}$/.test(version))
      return "Enter a lowercase distribution ID and a fixed version.";
    if (["debian","ubuntu","fedora","linuxmint"].includes(distribution))
      return "Use the complete manifest for publishers with built-in verification keys.";
    if (!Number.isSafeInteger(size_bytes) || size_bytes<1 || size_bytes>64*2**30)
      return "Enter the exact ISO size in bytes.";
    if (![value("notes"),value("sums")].every(url=>url.startsWith("https://")))
      return "Enter HTTPS release and checksum links.";
    const filename = new URL(mirrors[0]).pathname.split("/").pop();
    if (!filename.endsWith(".iso") || !mirrors.every(u=>u.endsWith("/"+filename))) return "Use matching direct .iso links.";
    return {schema_version:1,release_id,display_name,distribution,version,architecture:"x86_64",
      trusted_catalogue_version:state.draftManifest.catalogue_version,release_notes_url:value("notes"),
      image:{filename,format:"iso",mirrors,sha256,size_bytes},
      installation:{strategy:"ventoy-iso",mode:"guided"},
      publisher_verification:{method:"trusted-catalogue-digest",key_fingerprint:null,checksum_url:value("sums"),signature_url:value("sig")||null},
      publisher_requirements:{minimum_disk_bytes:null,minimum_ram_mib:null,firmware:[]},
      tested_compatibility:{uefi:"untested",legacy_bios:"untested",secure_boot_strict:"untested",ventoy_version:null,evidence_ids:[]}};
  }
  if (!$("f-id").readOnly) return "That release ID already exists. Choose Edit to update it.";
  return {
    ...existing,
    release_id,
    display_name,
    image: {
      ...existing.image,
      mirrors,
      ...(sha256 ? { sha256 } : {}),
    },
  };
}

function openPublishDialog(rev) {
  if (!state.connected || !state.signingConfigured) return;
  $("sign-input").value = state.revisions.find(r => r.revision === rev).manifest_json;
  state.pendingPublishRev = rev;
  $("pub-summary").textContent = `Publishing revision r${rev} makes it live on /v2/catalogue.`;
  $("pub-confirm").checked = false;
  $("pub-sig").value = "";
  $("publish-dialog").showModal();
}

async function rollbackToRevision(targetRev) {
  if (!state.connected) {
    setBanner("Connect via Cloudflare Access to rollback live revisions.", true);
    return;
  }
  try {
    const res = await apiPost("/v1/admin/catalogue/rollback", {
      target_revision: targetRev,
      confirm: true,
    });
    await refreshFromWorker(`Prepared unsigned rollback draft r${res.revision} (from r${targetRev}).`);
  } catch (err) {
    setBanner(`Rollback failed: ${err.message}`, true);
  }
}

async function refreshFromWorker(success = "") {
  const generation = ++state.generation;
  state.connected = false;
  updateActions();
  setBanner("");
  setConnBadge("Connecting…", "warn");
  try {
    const [telemetry, cat] = await Promise.all([
      apiGet("/v2/admin/telemetry"),
      apiGet("/v1/admin/catalogue"),
    ]);
    if (generation !== state.generation) return;
    const draft = cat.revisions.length ? JSON.parse(cat.revisions[0].manifest_json)
      : {schema_version: 1, catalogue_version: 1, releases: []};
    state.signingConfigured = cat.signing_configured === true;
    state.telemetry = telemetry;
    state.revisions = cat.revisions || [];
    state.draftManifest = draft;
    state.connected = true;
    setBanner(success);
    setConnBadge("Connected", "ok");
    renderTelemetry();
    renderCatalogue();
  } catch (err) {
    if (generation !== state.generation) return;
    state.connected = false;
    updateActions();
    setConnBadge("Error", "crit");
    setBanner(`Connection failed: ${err.message}`, true);
  }
}

function loadDemoSnapshot() {
  state.generation++;
  state.connected = false;
  state.telemetry = {
    legacy: {session: 4, download: 1},
    totals: [
      { day: "2026-12-16", source: "launcher", kind: "session", count: 42 },
      { day: "2026-12-16", source: "launcher", kind: "download", count: 31 },
      { day: "2026-12-16", source: "flasher", kind: "flash", count: 27 },
      { day: "2026-12-16", source: "launcher", kind: "boot", count: 14 },
    ],
    incidents_v3: [
      {
        day: "2026-12-16",
        source: "healthd",
        app_version: "0.2.1",
        incident_type: "io_pressure",
        severity: "warn",
        component: "usb_store",
        boot_mode: "normal",
        attempted_action: "throttle",
        outcome: "mitigated",
        occurrence_count: 3,
      },
      {
        day: "2026-12-16",
        source: "healthd",
        app_version: "0.2.1",
        incident_type: "memory_pressure",
        severity: "critical",
        component: "http",
        boot_mode: "toram",
        attempted_action: "pause_new_work",
        outcome: "paused",
        occurrence_count: 1,
      },
    ],
    benchmarks: [
      { month: "2026-12", usb_speed: "usb3", host_os: "linux", bucket_ms: 120000, total: 24, sum_total_ms: 2208000 },
    ],
    diagnostics: [
      { month: "2026-12", source: "launcher", kind: "session", dim: "boot_to_ui_ms", key: "duration", total: 2, sum_ms: 62600 },
      { month: "2026-12", source: "launcher", kind: "session", dim: "version", key: "0.2.1", total: 42 },
    ],
    errors: [
      { day: "2026-12-16", source: "launcher", app_version: "0.2.1", stage: "transfer", error_code: "NETWORK_TIMEOUT", hw_sig: "linux|i915|uefi", occurrence_count: 2 },
    ],
    boot_compatibility: [
      { release_id: "debian-13-amd64", mode: "uefi", verified_count: 11, updated_at: "2026-12-16" },
    ],
    health_coverage_note: "Demo snapshot — counts reflect opt-in events only; missing reports do not imply stability.",
  };
  state.draftManifest = {
    schema_version: 1,
    catalogue_version: 1,
    releases: [
      {
        release_id: "debian-13-amd64",
        display_name: "Debian 13 (amd64)",
        status: "active",
        image: {
          mirrors: ["https://cdimage.debian.org/debian-cd/current/amd64/iso-cd/debian-13.0.0-amd64-netinst.iso"],
          sha256: "a".repeat(64),
        },
      },
      {
        release_id: "fedora-41-workstation-amd64",
        display_name: "Fedora Workstation 41",
        status: "active",
        image: {
          mirrors: ["https://download.fedoraproject.org/pub/fedora/linux/releases/41/Workstation/x86_64/iso/Fedora-Workstation-Live-x86_64-41-1.4.iso"],
          sha256: "b".repeat(64),
        },
      },
    ],
  };
  state.revisions = [
    {
      revision: 1,
      status: "published",
      actor: "maintainer@velru.org",
      summary: "Demo baseline catalogue",
      created_at: "2026-12-16T10:00:00Z",
      published_at: "2026-12-16T10:05:00Z",
    },
  ];
  setConnBadge("Demo Mode", "warn");
  setBanner("Loaded offline demo snapshot. Connect via Cloudflare Access to manage live data.");
  renderTelemetry();
  renderCatalogue();
}

const ghBase = "https://api.github.com/repos/loftyabhi/velru/";
let generation = 0;
let issuePage = 1;
const seenIssues = new Set();

async function githubRead(path) {
  const response = await fetch(ghBase + path, {
    credentials: "omit", referrerPolicy: "no-referrer", redirect: "error",
    signal: AbortSignal.timeout(12000)
  });
  if (!response.ok) throw new Error(`HTTP ${response.status}`);
  return response.json();
}
function projectRow(target, text) {
  const div = document.createElement("div");
  div.className = "list-item";
  div.textContent = text;
  target.appendChild(div);
}

async function loadIssues() {
  const current = generation;
  const more = $("gh-more");
  if (more.disabled) return;
  more.disabled = true;
  $("gh-count").textContent = "Loading issues…";
  try {
    const rows = await githubRead("issues?state=open&per_page=100&page=" + issuePage);
    if (current !== generation) return;
    if (!Array.isArray(rows)) throw new Error("Unexpected response");
    for (const row of rows) {
      if (row.pull_request || !Number.isInteger(row.number) || seenIssues.has(row.number)) continue;
      seenIssues.add(row.number);
      projectRow($("gh-issues"), `#${row.number} ${row.title}`);
    }
    issuePage++;
    more.hidden = rows.length < 100;
    $("gh-count").textContent = `${seenIssues.size} open issues${more.hidden ? "" : " loaded"}`;
  } catch (err) {
    if (current !== generation) return;
    $("gh-count").textContent = `GitHub unavailable (${err.message}). Retry this page.`;
    more.hidden = false;
  } finally {
    if (current === generation) more.disabled = false;
  }
}
$("gh-more").addEventListener("click", loadIssues);

async function refreshGitHub() {
  const current = ++generation;
  issuePage = 1;
  seenIssues.clear();
  $("gh-issues").innerHTML = "";
  $("gh-more").disabled = false;
  $("gh-more").hidden = true;
  async function load(id, path, format) {
    const target = $(id);
    target.textContent = "Loading…";
    try {
      const result = await githubRead(path);
      if (current !== generation) return;
      const items = format(result);
      target.textContent = items.length ? "" : "No entries available.";
      for (const item of items) projectRow(target, item);
    } catch (err) {
      if (current === generation) target.textContent = `GitHub unavailable (${err.message})`;
    }
  }
  await Promise.all([
    loadIssues(),
    load("gh-releases", "releases?per_page=5", rows => rows.map(r => {
      const dl = (r.assets || []).reduce((a,x) => a + (x.download_count || 0), 0);
      return `${r.tag_name} — ${r.name || ""} (${dl} asset downloads)`;
    })),
    load("gh-runs", "actions/runs?per_page=10", data => data.workflow_runs.map(r =>
      `${r.name} #${r.run_number} · ${r.head_sha.slice(0,7)} · ${r.conclusion || r.status} · ${r.updated_at}`))
  ]);
}

document.querySelectorAll('.tabs button[role="tab"]').forEach((tab) => {
  tab.addEventListener("click", () => {
    document.querySelectorAll('.tabs button[role="tab"]').forEach((t) => t.setAttribute("aria-selected", "false"));
    document.querySelectorAll('main section[role="tabpanel"]').forEach((p) => { p.hidden = true; });
    tab.setAttribute("aria-selected", "true");
    $(tab.getAttribute("aria-controls")).hidden = false;
  });
});

$("btn-connect").addEventListener("click", () => refreshFromWorker());
$("btn-demo").addEventListener("click", loadDemoSnapshot);
$("btn-refresh-gh").addEventListener("click", refreshGitHub);

$("btn-new-entry").addEventListener("click", () => {
  $("entry-form").reset();
  $("new-fields").hidden = false;
  $("f-id").readOnly = false;
  $("form-error").hidden = true;
});
$("btn-reset-entry").addEventListener("click", () => {
  $("entry-form").reset();
  $("new-fields").hidden = false;
  $("f-id").readOnly = false;
  $("form-error").hidden = true;
});

$("entry-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const res = validateEntryForm();
  if (typeof res === "string") {
    $("form-error").textContent = res;
    $("form-error").hidden = false;
    return;
  }
  $("form-error").hidden = true;
  const idx = state.draftManifest.releases.findIndex((r) => r.release_id === res.release_id);
  if (idx >= 0) state.draftManifest.releases[idx] = res;
  else state.draftManifest.releases.push(res);
  renderCatalogue();
});

$("btn-save-draft").addEventListener("click", async () => {
  if (!state.connected) {
    setBanner("Connect via Cloudflare Access to save a validated draft to the Worker.", true);
    return;
  }
  try {
    const manifest = JSON.parse($("manifest").value);
    const now = Math.floor(Date.now()/1000);
    if (!manifest.expires_at_unix || manifest.expires_at_unix <= now) {
      manifest.published_at_unix=now;
      manifest.expires_at_unix=now+30*86400;
    }
    const res = await apiPost("/v1/admin/catalogue/draft", {
      summary: "Admin panel draft update",
      manifest,
    });
    await refreshFromWorker(`Saved validated draft revision r${res.revision}.`);
  } catch (err) {
    setBanner(`Draft save failed: ${err.message}`, true);
  }
});

$("btn-publish-rev").addEventListener("click", () => {
  const latest = state.revisions[0];
  if (!latest || latest.status !== "validated") {
    setBanner("Save a validated draft first before publishing.", true);
    return;
  }
  openPublishDialog(latest.revision);
});

$("pub-cancel").addEventListener("click", () => $("publish-dialog").close());
$("publish-dialog").querySelector("form").addEventListener("submit", async (e) => {
  e.preventDefault();
  if (!state.connected || !state.signingConfigured || !$("pub-confirm").checked || !state.pendingPublishRev) return;
  try {
    await apiPost("/v1/admin/catalogue/publish", {
      revision: state.pendingPublishRev,
      confirm: true,
      signature_b64: $("pub-sig").value.trim() || undefined,
    });
    $("publish-dialog").close();
    await refreshFromWorker(`Published revision r${state.pendingPublishRev} to /v2/catalogue.`);
  } catch (err) {
    setBanner(`Publish failed: ${err.message}`, true);
  }
});
