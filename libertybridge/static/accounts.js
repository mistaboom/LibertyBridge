"use strict";

// Unselected role fields must neither block validation nor submit credentials.
function setupRoleFields(form) {
    const role = form.querySelector("input[type=checkbox][name=administrator]");
    if (!role) return;
    const original = form.closest("[data-row]")?.dataset.role;
    function updateRole() {
        const selected = role.checked ? "administrator" : "crew";
        for (const fields of form.querySelectorAll("[data-for], [data-role-confirm]")) {
            const show = fields.dataset.for ? fields.dataset.for === selected : selected !== original;
            fields.hidden = fields.disabled = !show;
            if (!show) {
                for (const input of fields.querySelectorAll("input[type=password]")) input.value = "";
            }
        }
    }
    role.addEventListener("input", updateRole);
    form.addEventListener("reset", () => queueMicrotask(updateRole));
    updateRole();
}

const addAccount = document.querySelector("[data-add-account]");
if (addAccount) {
    setupRoleFields(addAccount);
    addAccount.noValidate = false;
}

function setupAllowance(panel) {
    const form = panel.querySelector("[data-allowance][novalidate]");
    if (!form) return;
    const {mode, amount} = form.elements;
    function updateAmount() {
        const custom = mode.value === "custom";
        amount.closest("label").hidden = !custom;
        amount.disabled = !custom;
        amount.required = custom;
    }
    mode.addEventListener("change", updateAmount);
    form.addEventListener("reset", () => queueMicrotask(updateAmount));
    updateAmount();
    setupRoleFields(form);
    form.noValidate = false;
}

document.addEventListener("lb:row", event => setupAllowance(event.target));

// Roster changes are immediate. Check usage only when balances are visible.
let lastBalances = Date.now();
document.addEventListener("lb:poll", event => {
    const region = event.target;
    if (!region.dataset.directoryRevision) return;
    const {headers} = event.detail;
    headers["X-Directory-Revision"] = region.dataset.directoryRevision;
    if (Date.now() - lastBalances >= 60000 &&
        region.querySelector('[data-row]:not([hidden]):not([data-status="pending"])')) {
        headers["X-Balance-Revision"] = region.dataset.balanceRevision;
        event.detail.onSuccess = () => { lastBalances = Date.now(); };
    }
});
