const gallery = document.querySelector(".gallery");
const filters = document.querySelector(".filters");
const dialog = document.querySelector("#screenshots dialog");
const shots = Array.from(gallery.querySelectorAll("a"));
let visible = shots;
let current = 0;

filters.hidden = false;
for (const button of filters.children) {
  button.addEventListener("click", () => {
    for (const option of filters.children) {
      option.setAttribute("aria-pressed", String(option === button));
    }
    const group = button.dataset.filter;
    for (const shot of shots) {
      shot.hidden = group !== "all" && group !== shot.dataset.group;
    }
    visible = shots.filter(shot => !shot.hidden);
  });
}

function showShot(index) {
  current = (index + visible.length) % visible.length;
  const shot = visible[current];
  const image = dialog.querySelector("img");
  image.src = shot.href;
  image.alt = shot.querySelector("img").alt;
  dialog.querySelector("strong").textContent = shot.querySelector("span").textContent;
  for (const button of dialog.querySelectorAll("[data-step]")) {
    button.hidden = visible.length === 1;
  }
}

for (const shot of shots) {
  shot.addEventListener("click", event => {
    if (!dialog.showModal || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    showShot(visible.indexOf(shot));
    dialog.showModal();
  });
}
dialog.addEventListener("click", event => {
  const step = event.target.dataset.step;
  if (step) showShot(current + Number(step));
  else if (event.target === dialog || event.target.matches("button")) dialog.close();
});
dialog.addEventListener("keydown", event => {
  if (event.key === "ArrowRight") showShot(current + 1);
  if (event.key === "ArrowLeft") showShot(current - 1);
});
