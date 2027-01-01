"use strict";
const byId = id => document.getElementById(id);

// A link may name a card itself or a control inside several closed groups.
// Resolve only the exact ID. Never reopen cards on a background refresh.
function revealDisclosure() {
    if (!location.hash) return;
    let id;
    try {
        id = decodeURIComponent(location.hash.slice(1));
    } catch {
        return;
    }
    let group = byId(id)?.closest("details");
    while (group) {
        group.open = true;
        group = group.parentElement?.closest("details");
    }
}
revealDisclosure();
window.addEventListener("hashchange", revealDisclosure);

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
function updateCount(target, badge) {
    const previous = target.querySelector(".pending-count");
    if (!badge) previous?.remove();
    else if (!previous) target.append(badge.cloneNode(true));
    else if (!previous.isEqualNode(badge)) {
        previous.textContent = badge.textContent;
        previous.setAttribute("aria-label", badge.getAttribute("aria-label"));
    }
}

function liveBadge(count) {
    const badge = document.createElement("span");
    badge.className = "pending-count";
    badge.textContent = count;
    badge.setAttribute("aria-label", count + " pending alert" + (count === 1 ? "" : "s"));
    for (const target of document.querySelectorAll("[data-inbox-link], .menu-toggle, [data-admin-link]")) {
        updateCount(target, count ? badge : null);
        if (count && target.hasAttribute("data-admin-link")) target.querySelector(".pending-count").classList.add("admin-count");
    }
}

const menu = document.querySelector(".menu-toggle");
if (menu) {
    // Only the Inbox count changes on a same-page refresh. Keep the links,
    // the collapsed phone menu and their focus in place.
    const nav = byId(menu.getAttribute("aria-controls"));
    const inbox = nav.querySelector("[data-inbox-link]");
    updateCount(menu, inbox.querySelector(".pending-count"));
    nav.addEventListener("lb:before-update", event => {
        const badge = event.detail.current.querySelector(".pending-count");
        updateCount(inbox, badge);
        updateCount(menu, badge);
        event.preventDefault();
    });
    menu.hidden = false;
    menu.addEventListener("click", () => {
        menu.setAttribute("aria-expanded", String(menu.getAttribute("aria-expanded") !== "true"));
    });
}
