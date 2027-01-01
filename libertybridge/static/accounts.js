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
    requireWhen(mode, "custom", amount);
    setupRoleFields(form);
    form.noValidate = false;
}

document.addEventListener("lb:row", event => setupAllowance(event.target));

// The roster revision covers account details and controls. A balance-only
// check updates text and sort keys without touching even an open editor.
const liveAccounts = (() => {
    const directory = () => document.getElementById("directory-region");
    let lastBalances = Date.now();
    let pendingSort = false;
    const hasBalances = region => Boolean(region.querySelector('[data-row]:not([hidden]):not([data-status="pending"])'));
    let hiddenRegion;
    document.addEventListener("lb:filtered", event => {
        const region = directory();
        if (!region?.contains(event.target)) return;
        const revealed = hiddenRegion === region;
        hiddenRegion = hasBalances(region) ? null : region;
        // Pending skips ledger reads. Recheck a stale balance as soon as
        // the filter exposes it, even if the roster revision is unchanged.
        if (revealed && !hiddenRegion && Date.now() - lastBalances >= Number(region.dataset.poll)) {
            document.dispatchEvent(new CustomEvent("lb:balances-visible"));
        }
    });

    function resort(region) {
        if (!pendingSort || formViews.busy(region)) return;
        pendingSort = false;
        const table = region.querySelector("table");
        if (table.querySelector("th[aria-sort] [data-sort=used]")) {
            formViews.keepPosition(region, () => {
                table.dispatchEvent(new CustomEvent("lb:values", {detail: {field: "used"}}));
            });
        }
    }

    function prepare(headers) {
        const region = directory();
        if (!region) return;
        resort(region);
        headers["X-Directory-Revision"] = region.dataset.directoryRevision || "";
        if (formViews.busy(region)) headers["X-Directory-Busy"] = "1";
        if (Date.now() - lastBalances >= Number(region.dataset.poll) && hasBalances(region)) {
            headers["X-Balance-Revision"] = region.dataset.balanceRevision;
        }
    }

    function checked(headers, started) {
        // Aborted requests and transient failures must not postpone a retry.
        if (headers["X-Balance-Revision"]) lastBalances = started;
    }

    function apply(update) {
        const region = directory();
        if (!region || !update || document.hidden || formViews.saving) return false;
        if (update.html) return formViews.apply(region.id, update.html);
        const {revision, balances, zero} = update;
        if (!balances || !revision || !zero) throw Error("Invalid account balances");
        const empty = ["0", zero];
        let changed = false;
        for (const row of region.querySelectorAll("tbody[data-row]")) {
            const [raw, display] = balances[row.dataset.id] || empty;
            if (raw === row.dataset.used) continue;
            row.dataset.used = raw;
            const cell = row.querySelector(".used");
            if (cell.textContent !== display) cell.textContent = display;
            changed = true;
        }
        region.dataset.balanceRevision = revision;
        if (changed) {
            pendingSort = true;
            resort(region);
        }
        return changed || null;
    }

    return {prepare, checked, apply};
})();
