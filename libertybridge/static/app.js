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

// On small screens the section list can fold away. Without JS all links stay visible.
const menu = document.querySelector(".menu-toggle");
if (menu) {
    menu.hidden = false;
    menu.addEventListener("click", () => {
        menu.setAttribute("aria-expanded", String(menu.getAttribute("aria-expanded") !== "true"));
    });
}
