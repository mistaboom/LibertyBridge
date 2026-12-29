// The server supplies the same cumulative readings to both chart layouts.
function setupPace(card) {
  const plot = card.querySelector(".pace-plot");
  const tip = plot.querySelector(".pace-tip");
  const rows = JSON.parse(plot.dataset.markers);
  const last = rows.length - 1;
  const cursor = plot.querySelector(".pace-cursor");
  const actual = plot.querySelector(".pace-used");
  const expected = plot.querySelector(".pace-expected");
  let position = last;

  function show(index, hidden = false) {
    position = Math.max(0, Math.min(last, index));
    const {x, y, guide, label, used, target, delta} = rows[position];
    cursor.setAttribute("x1", x + "%");
    cursor.setAttribute("x2", x + "%");
    actual.setAttribute("cx", x + "%");
    actual.setAttribute("cy", y + "%");
    const lines = [label, "Used · " + used];
    if (expected) {
      expected.setAttribute("cx", x + "%");
      expected.setAttribute("cy", guide + "%");
      lines.push("Even pace · " + target, delta);
    }
    plot.setAttribute("aria-valuenow", position);
    plot.setAttribute("aria-valuetext", lines.join(", "));
    tip.hidden = hidden;
    tip.classList.toggle("on-right", Number(x) < 50);
    tip.classList.toggle("at-bottom", Number(y) < 50);
    lines.forEach((text, i) => { tip.children[i].textContent = text; });
  }

  if (last < 1) return;
  plot.tabIndex = 0;
  plot.setAttribute("role", "slider");
  plot.setAttribute("aria-label", "Billing cycle readings by date");
  plot.setAttribute("aria-valuemin", 0);
  plot.setAttribute("aria-valuemax", last);
  show(last, true);
  function select(event) {
    const box = plot.getBoundingClientRect();
    const pct = (event.clientX - box.left) * 100 / box.width;
    const distance = i => Math.abs(Number(rows[i].x) - pct);
    show(rows.reduce((best, _, i) => distance(i) <= distance(best) ? i : best, 0));
  }
  plot.addEventListener("pointermove", select);
  plot.addEventListener("pointerdown", select);
  plot.addEventListener("pointerleave", e => {
    if (e.pointerType !== "touch") show(last, true);
  });
  plot.addEventListener("blur", () => show(last, true));
  plot.addEventListener("focus", () => show(position));
  plot.addEventListener("lb:dismiss", () => show(last, true));
  plot.addEventListener("keydown", e => {
    const keys = {ArrowLeft: position - 1, ArrowDown: position - 1,
      ArrowRight: position + 1, ArrowUp: position + 1, Home: 0, End: last, Escape: last};
    if (!Object.hasOwn(keys, e.key)) return;
    e.preventDefault();
    show(keys[e.key], e.key === "Escape");
  });
}
document.querySelectorAll(".pace").forEach(setupPace);
document.addEventListener("lb:updated", event => {
  const card = event.detail.current.querySelector(".pace");
  if (card) setupPace(card);
});
document.addEventListener("pointerdown", event => {
  if (!event.target.closest(".pace-plot")) {
    document.querySelectorAll(".pace-plot").forEach(plot => plot.dispatchEvent(new Event("lb:dismiss")));
  }
});
