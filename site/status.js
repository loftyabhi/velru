const stamp = document.querySelector("time");
if (stamp && Date.now() - Date.parse(stamp.dateTime) > 48 * 3600000) {
  document.querySelector("#fresh").prepend("Stale snapshot · ");
}

const box = document.querySelector("[data-dl-box]");
if (box) {
  const options = Array.from(box.querySelectorAll("[data-dl-opt]"));
  const cta = box.querySelector("[data-dl-cta]");
  const platform = navigator.userAgentData?.platform || navigator.platform;
  const ua = navigator.userAgent;
  let preferred;
  if (!/android|iphone|ipad|arm|aarch64/i.test(platform + " " + ua)) {
    if (/^win/i.test(platform)) preferred = "windows";
    if (/linux/i.test(platform)) {
      preferred = /ubuntu|debian|mint/i.test(ua) ? "linux-deb" : "linux-portable";
    }
  }

  function select(button) {
    for (const option of options) {
      option.setAttribute("aria-pressed", String(option === button));
    }
    for (const field of ["title", "meta", "note", "verify", "cta"]) {
      const element = box.querySelector(`[data-dl-${field}]`);
      if (element) element.textContent = button.dataset[field];
    }
    cta.href = button.dataset.url;
  }

  for (const option of options) {
    option.addEventListener("click", () => select(option));
    if (option.dataset.key === preferred) select(option);
  }
}

const LIVE_STATS_URL = "https://velru-telemetry.loftyabhi.site/v2/stats";
const COMPAT_MODES = ["uefi", "legacy_bios", "secure_boot_strict"];

function counted(number, noun) {
  return `${number} ${noun}${number === 1 ? "" : "s"}`;
}

function formatBootLabel(vmTested, count) {
  const n = Number.isSafeInteger(count) && count >= 1 ? count : 0;
  if (vmTested) {
    return n > 0 ? `VM tested · ${counted(n, "boot")}` : "VM tested";
  }
  if (n > 0) {
    return `Verified (${counted(n, "boot")})`;
  }
  return null;
}

function renderCompatCell(td, vmTested, count) {
  const label = formatBootLabel(vmTested, count);
  td.textContent = "";
  if (label) {
    const span = document.createElement("span");
    span.className = "pass";
    span.textContent = label;
    td.appendChild(span);
    return true;
  }
  td.textContent = "—";
  return false;
}

const filter = document.getElementById("os-filter");
const toggleBtn = document.getElementById("os-toggle");
let showAllImages = false;

function isRowVerified(row) {
  return Boolean(row.querySelector(".pass"));
}

function sortVerifiedFirst(tbody) {
  if (!tbody || typeof tbody.appendChild !== "function") return;
  const rows = [...tbody.querySelectorAll("tr[data-release-id]")];
  const verified = rows.filter(isRowVerified);
  const others = rows.filter((r) => !isRowVerified(r));
  for (const row of verified.concat(others)) {
    tbody.appendChild(row);
  }
}

function applyFilter() {
  const tbody = document.getElementById("os-list");
  const results = document.getElementById("os-results");
  if (!tbody) return;
  const rows = [...tbody.querySelectorAll("tr[data-release-id]")];
  const query = (filter?.value || "").trim().toLowerCase();
  const verifiedCount = rows.filter(isRowVerified).length;
  const unverifiedCount = rows.length - verifiedCount;
  const canCollapse = unverifiedCount > 0 && verifiedCount > 0;
  let visible = 0;

  for (const row of rows) {
    const label = (row.cells[0]?.textContent || "").toLowerCase();
    const id = (row.dataset.releaseId || "").toLowerCase();
    const verified = isRowVerified(row);
    const matchesQuery = !query || label.includes(query) || id.includes(query);
    const hidden = query ? !matchesQuery : canCollapse && !showAllImages && !verified;
    row.hidden = hidden;
    if (!hidden) visible++;
  }

  if (results) {
    if (query) {
      results.textContent = `${visible} of ${rows.length} ${rows.length === 1 ? "image" : "images"}`;
    } else if (canCollapse && !showAllImages) {
      results.textContent = `Showing ${verifiedCount} verified of ${rows.length}`;
    } else {
      results.textContent = `${rows.length} ${rows.length === 1 ? "image" : "images"}`;
    }
  }

  if (toggleBtn) {
    if (query || !canCollapse) {
      toggleBtn.hidden = true;
    } else {
      toggleBtn.hidden = false;
      toggleBtn.setAttribute("aria-expanded", String(showAllImages));
      toggleBtn.textContent = showAllImages
        ? `Show verified only (${verifiedCount}) ↑`
        : `Load more · show all ${rows.length} images (+${unverifiedCount}) ↓`;
    }
  }
}

if (filter) {
  filter.addEventListener("input", applyFilter);
  filter.addEventListener("search", applyFilter);
  filter.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && filter.value) {
      filter.value = "";
      applyFilter();
    }
  });
}

if (toggleBtn) {
  toggleBtn.addEventListener("click", () => {
    showAllImages = !showAllImages;
    applyFilter();
  });
}

if (document.getElementById("os-list")) {
  sortVerifiedFirst(document.getElementById("os-list"));
  applyFilter();
}

function updateMetricCard(label, value) {
  for (const dt of document.querySelectorAll("#metrics dt")) {
    if (dt.textContent === label && dt.nextElementSibling?.tagName === "DD") {
      dt.nextElementSibling.textContent = String(value);
      return;
    }
  }
}

function safeBootMap(raw) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return null;
  const clean = new Map();
  for (const [releaseId, modes] of Object.entries(raw)) {
    if (!/^[a-z0-9._-]{1,80}$/.test(releaseId)) continue;
    if (!modes || typeof modes !== "object" || Array.isArray(modes)) continue;
    const modeCounts = {};
    let hasPositive = false;
    for (const mode of COMPAT_MODES) {
      const val = modes[mode];
      if (Number.isSafeInteger(val) && val >= 1) {
        modeCounts[mode] = val;
        hasPositive = true;
      }
    }
    if (hasPositive) clean.set(releaseId, modeCounts);
  }
  return clean;
}

function applyLiveStats(data) {
  if (!data || data.v !== 2) return;
  const compatMap = safeBootMap(data.boot_compatibility);
  const tbody = document.getElementById("os-list");
  if (tbody && compatMap) {
    const existingRows = new Map();
    for (const row of tbody.querySelectorAll("tr[data-release-id]")) {
      existingRows.set(row.dataset.releaseId, row);
    }

    for (const [releaseId, modeCounts] of compatMap.entries()) {
      let row = existingRows.get(releaseId);
      if (!row) {
        row = document.createElement("tr");
        row.dataset.releaseId = releaseId;
        row.dataset.extra = "true";
        const th = document.createElement("th");
        th.scope = "row";
        th.textContent = releaseId;
        const badge = document.createElement("span");
        badge.className = "comm-tag";
        badge.textContent = "Community";
        th.appendChild(badge);
        row.appendChild(th);
        for (const mode of COMPAT_MODES) {
          const td = document.createElement("td");
          td.dataset.mode = mode;
          td.dataset.vmTested = "false";
          row.appendChild(td);
        }
        tbody.appendChild(row);
        existingRows.set(releaseId, row);
      }
      for (const mode of COMPAT_MODES) {
        const td = row.querySelector(`td[data-mode="${mode}"]`);
        if (!td) continue;
        renderCompatCell(td, td.dataset.vmTested === "true", modeCounts[mode] || 0);
      }
    }

    const catalogueRows = [...tbody.querySelectorAll("tr[data-release-id]")].filter(
      (r) => r.dataset.extra !== "true"
    );
    const extraRows = [...tbody.querySelectorAll("tr[data-extra='true']")];
    const families = new Set();
    const verifiedDistros = new Set();
    let verifiedImages = 0;

    for (const row of catalogueRows) {
      const dist = row.dataset.distribution;
      if (dist) families.add(dist);
      if (row.querySelector(".pass")) {
        verifiedImages++;
        if (dist) verifiedDistros.add(dist);
      }
    }
    let verifiedExtra = 0;
    for (const row of extraRows) {
      if (row.querySelector(".pass")) {
        verifiedExtra++;
      }
    }

    const totalVerified = verifiedImages + verifiedExtra;
    updateMetricCard("Boot-verified images", totalVerified);
    const summaryEl = document.querySelector(".catalogue-count");
    if (summaryEl && catalogueRows.length > 0) {
      let summary = `${counted(families.size, "distribution")} · ${counted(catalogueRows.length, "downloadable image")} · ${counted(verifiedImages, "image")} with verified boots across ${counted(verifiedDistros.size, "distribution")}`;
      if (verifiedExtra > 0) {
        summary += ` (+ ${counted(verifiedExtra, "community-reported image")})`;
      }
      summaryEl.textContent = summary;
    }
    sortVerifiedFirst(tbody);
    applyFilter();
  }

  for (const [key, label] of [
    ["sessions", "Sessions"],
    ["downloads", "OS downloads"],
    ["flashes", "USBs flashed"],
  ]) {
    const val = data[key];
    if (Number.isSafeInteger(val) && val >= 20) updateMetricCard(label, val);
  }
  const usbAvg = data.flash_avg_ms_by_usb;
  if (usbAvg && typeof usbAvg === "object") {
    if (Number.isSafeInteger(usbAvg.usb3) && usbAvg.usb3 > 0) {
      updateMetricCard("Avg flash (USB 3)", `${Math.floor(usbAvg.usb3 / 1000)}s`);
    }
    if (Number.isSafeInteger(usbAvg.usb2) && usbAvg.usb2 > 0) {
      updateMetricCard("Avg flash (USB 2)", `${Math.floor(usbAvg.usb2 / 1000)}s`);
    }
  }
}

if (document.getElementById("os-list")) {
  fetch(LIVE_STATS_URL, {
    credentials: "omit",
    referrerPolicy: "no-referrer",
  })
    .then((res) => (res.ok ? res.json() : null))
    .then((data) => {
      if (data) applyLiveStats(data);
    })
    .catch(() => {
      // Keep the verified static build-time snapshot when offline or blocked.
    });
}
