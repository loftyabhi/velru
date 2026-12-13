const stamp = document.querySelector("time");
if (stamp && Date.now() - Date.parse(stamp.dateTime) > 48 * 3600000) {
  document.querySelector("#fresh").prepend("Stale snapshot · ");
}

const dlBox = document.querySelector("[data-dl-box]");
if (dlBox) {
  const buttons = Array.from(dlBox.querySelectorAll("[data-dl-opt]"));
  const badge = dlBox.querySelector("[data-dl-detect]");
  const title = dlBox.querySelector("[data-dl-title]");
  const meta = dlBox.querySelector("[data-dl-meta]");
  const note = dlBox.querySelector("[data-dl-note]");
  const verify = dlBox.querySelector("[data-dl-verify]");
  const cta = dlBox.querySelector("[data-dl-cta]");

  const detectChoice = () => {
    const ua = navigator.userAgent || "";
    const plat = (navigator.userAgentData && navigator.userAgentData.platform) || navigator.platform || "";
    const arm = /arm64|aarch64/i.test(ua + " " + plat);
    if (/win/i.test(plat) || /windows/i.test(ua)) {
      return arm
        ? { key: "windows", label: "Detected: Windows ARM64 (requires x86_64 emulation; runtime unverified)" }
        : { key: "windows", label: "Recommended for Windows (x86_64)" };
    }
    if (/linux/i.test(plat) || (/linux/i.test(ua) && !/android/i.test(ua))) {
      if (arm) {
        return { key: "iso", label: "Detected: Linux ARM64 (USB creator requires x86_64 Linux or Windows)" };
      }
      if (/ubuntu|debian|mint|pop!_os|elementary|zorin|kali/i.test(ua)) {
        return { key: "linux-deb", label: "Recommended for Linux Debian / Ubuntu (x86_64)" };
      }
      return { key: "linux-portable", label: "Recommended for Linux (x86_64)" };
    }
    if (/mac/i.test(plat) || /macintosh|mac os x/i.test(ua)) {
      return { key: "iso", label: "Detected: macOS (USB creator needs Linux or Windows x86_64)" };
    }
    if (/android|iphone|ipad/i.test(ua)) {
      return { key: "iso", label: "Detected: Mobile device (download on a Linux or Windows x86_64 PC)" };
    }
    return { key: "linux-deb", label: "Select your installer format below" };
  };

  const selectOption = (btn, labelText) => {
    for (const item of buttons) {
      item.setAttribute("aria-pressed", item === btn ? "true" : "false");
    }
    if (badge && labelText) badge.textContent = labelText;
    if (title) title.textContent = btn.dataset.title || "";
    if (meta) meta.textContent = btn.dataset.meta || "";
    if (note) note.textContent = btn.dataset.note || "";
    if (verify) verify.textContent = btn.dataset.verify || "";
    if (cta) {
      cta.setAttribute("href", btn.dataset.url || "#download");
      cta.textContent = btn.dataset.cta || "Download →";
    }
  };

  const rec = detectChoice();
  const initial = buttons.find((b) => b.dataset.key === rec.key) || buttons[0];
  if (initial) {
    selectOption(initial, rec.label);
  }
  for (const btn of buttons) {
    btn.addEventListener("click", () => {
      const label = btn.dataset.key === rec.key ? rec.label : "Custom selection";
      selectOption(btn, label);
    });
  }
}
