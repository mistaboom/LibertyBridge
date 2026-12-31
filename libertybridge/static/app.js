"use strict";
const byId = id => document.getElementById(id);
const back = byId("go-back");
if (back && history.length > 1) {
    back.hidden = false;
    back.addEventListener("click", () => history.back());
}

// Clearing a confirmation can also end a draft and let polling resume.
function clearPasswords(region) {
    const selector = "form[data-clear-password] input[type=password], input[data-confirm-operator]";
    for (const field of region.querySelectorAll(selector)) {
        if (!field.value) continue;
        field.value = "";
        field.dispatchEvent(new Event("input", {bubbles: true}));
    }
}

function resultPanel(title, message, kind = "error") {
    const box = byId("result-template").content.firstElementChild.cloneNode(true);
    box.dataset.kind = kind;
    box.setAttribute("role", kind === "error" ? "alert" : "status");
    box.querySelector("strong").textContent = title;
    box.querySelector("[data-result-text]").textContent = message;
    return box;
}

function bindResult(box, dismiss) {
    const close = box.querySelector("[data-dismiss]");
    close.hidden = false;
    close.addEventListener("click", dismiss);
}

// Keep validation and submission in sync with a select, including after a
// draft is reset. Retain the previous value if the user switches back.
function requireWhen(select, value, field) {
    const label = field.closest("label");
    function update() {
        label.hidden = field.disabled = select.value !== value;
        field.required = !field.disabled;
    }
    select.addEventListener("input", update);
    select.form.addEventListener("reset", () => queueMicrotask(update));
    update();
}

// On small screens the section list can fold away. Without JS all links stay visible.
const menu = document.querySelector(".menu-toggle");
if (menu) {
    // The collapsed menu repeats the current Inbox count. A review or poll
    // may replace the navigation without touching the toggle or its focus.
    const target = menu.getAttribute("aria-controls");
    function mirrorCount(nav) {
        menu.querySelector(".pending-count")?.remove();
        const badge = nav.querySelector(".pending-count");
        if (badge) menu.append(badge.cloneNode(true));
    }
    mirrorCount(byId(target));
    document.addEventListener("lb:updated", event => {
        if (event.detail.current.id === target) mirrorCount(event.detail.current);
    });
    menu.hidden = false;
    menu.addEventListener("click", () => {
        menu.setAttribute("aria-expanded", String(menu.getAttribute("aria-expanded") !== "true"));
    });
}
