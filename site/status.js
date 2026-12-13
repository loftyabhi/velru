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
