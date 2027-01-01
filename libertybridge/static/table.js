"use strict";

// Keep unexpanded forms out of the DOM. Clone the server's form once on first
// use and bind only values and text, never HTML. Without scripting the original
// link requests a server-rendered copy of those controls for the selected row.
function cloneRowControls(panel) {
    const link = panel.querySelector("[data-row-template]");
    if (!link) return;
    const data = panel.closest("tbody").dataset;
    const content = document.getElementById(link.dataset.rowTemplate).content.cloneNode(true);
    for (const input of content.querySelectorAll("[data-row-value]")) {
        input.value = data[input.dataset.rowValue] ?? "";
        // A discard must reset to this account's values, never the template's.
        if (input.options) {
            const selected = input.value;
            for (const option of input.options) option.defaultSelected = option.value === selected;
        } else input.defaultValue = input.value;
    }
    for (const label of content.querySelectorAll("[data-row-text]")) {
        label.textContent = data[label.dataset.rowText];
    }
    link.replaceWith(content);
}

function showRowControls(panel) {
    cloneRowControls(panel);
    panel.dispatchEvent(new CustomEvent("lb:row", {bubbles: true}));
}

// Only opt-in editors can survive a directory refresh. Keep their original
// revision for stale edits. Never transplant an approval or a deletion form.
function restoreEditors(previous) {
    for (const draft of previous.querySelectorAll("form[data-preserve][data-draft]:not([aria-busy])")) {
        const panel = document.getElementById(draft.closest(".expanded").id);
        if (!panel) continue;
        cloneRowControls(panel);
        const current = panel.querySelector("form[data-preserve]");
        if (!current || current.getAttribute("action") !== draft.getAttribute("action")) continue;
        clearPasswords(draft);
        if (!draft.hasAttribute("data-draft")) continue;
        current.replaceWith(draft);
    }
}

function editedField(input) {
    if (input.type === "checkbox" || input.type === "radio") return input.checked !== input.defaultChecked;
    if (input.options) {
        const initial = [...input.options].find(option => option.defaultSelected) || input.options[0];
        return input.value !== initial.value;
    }
    return input.validity.badInput || input.value !== input.defaultValue;
}

// Delay indexing until the first query. Most visits and background refreshes
// never need a copy of every account name, domain or MAC address.
function directorySearch(root) {
    const fields = (root.dataset.searchFields || "search").split(" ");
    const searchId = root.hasAttribute("data-search-id");
    const index = new Map();
    return (row, terms) => {
        if (!terms.length) return true;
        if (!index.has(row)) {
            index.set(row, fields.map(field => row.dataset[field]).join(" ").toUpperCase());
        }
        const text = index.get(row);
        return terms.every(term => text.includes(term) ||
            (searchId && (term === row.dataset.id || term === "#" + row.dataset.id)));
    };
}

// Natural ordering for names, literal ordering for fixed-width hex addresses.
// Share both collators across tables and subsequent refreshes.
const directoryCollators = new Map();
function orderRows(rows, button, ascending) {
    const field = button.dataset.sort;
    const numeric = button.hasAttribute("data-numeric");
    const natural = !button.hasAttribute("data-lexical");
    if (!numeric && !directoryCollators.has(natural)) {
        directoryCollators.set(natural, new Intl.Collator(undefined, {
            numeric: natural, sensitivity: "base"
        }));
    }
    const collator = directoryCollators.get(natural);
    // Read each DOM field once rather than on both sides of every comparison.
    const keys = rows.map(row => {
        const value = row.dataset[field];
        return {row, id: Number(row.dataset.id), key: numeric ? Number(value) : value};
    });
    keys.sort((a, b) => {
        const result = numeric ? a.key - b.key : collator.compare(a.key, b.key);
        const order = result || a.id - b.id;
        return ascending ? order : -order;
    });
    return keys;
}

function directoryRoot(region) {
    const selector = "[data-table], [data-list]";
    return region?.matches(selector) ? region : region?.querySelector(selector);
}

// Each tbody keeps a record and its forms together through sorting and filtering.
function setupTable(root, update = {}) {
    const tools = root.querySelector(".table-tools");
    if (!tools.hidden) return;
    const newFilter = update.switching && !root.querySelector("[data-expanded]");
    const previous = !newFilter && directoryRoot(update.previous);
    const table = root.querySelector("table");
    const rows = table ? Array.from(table.tBodies) : Array.from(root.querySelectorAll("[data-search]"));
    const search = tools.querySelector("[data-query]");
    const filters = Array.from(tools.querySelectorAll("[data-filter]"));
    const matches = directorySearch(root);
    const count = root.querySelector("[data-count]");
    // A preset or reset changes the results. It isn't a request to type.
    function focusResults() {
        count.closest('[role="status"]').focus({preventScroll: true});
    }
    const reset = root.querySelector("[data-reset]");
    const empty = root.querySelector("[data-empty]");
    const drafts = root.querySelector("[data-drafts]");
    const hiddenDrafts = "[data-row][hidden] [data-draft], .expanded[hidden] [data-draft]";
    function checkDrafts() {
        if (drafts) drafts.hidden = !table.querySelector(hiddenDrafts);
    }
    if (drafts) {
        table.addEventListener("input", event => {
            const form = event.target.form;
            if (!form) return;
            const fields = form.querySelectorAll("input:not([type=hidden]),select,textarea");
            form.toggleAttribute("data-draft", [...fields].some(editedField));
        });
        drafts.querySelector("[data-discard]").onclick = () => {
            for (const form of table.querySelectorAll(hiddenDrafts)) {
                form.reset();
                form.removeAttribute("data-draft");
            }
            checkDrafts();
        };
    }

    // Restore the view independently of any unsaved editors.
    const expanded = new Map();
    const sorted = (previous || root).querySelector("th[aria-sort] [data-sort]");
    if (previous) {
        search.value = previous.querySelector("[data-query]").value;
        for (const input of previous.querySelectorAll("[data-filter]")) {
            const filter = filters.find(control => control.name === input.name);
            if (filter) filter.value = input.value;
        }
        for (const button of previous.querySelectorAll("[data-expand][aria-expanded=true]")) {
            const panel = button.getAttribute("aria-controls");
            const open = button.closest("tbody").querySelector("details[open]");
            expanded.set(panel, open?.querySelector("summary")?.textContent);
        }
    }

    function filterRows() {
        const terms = search.value.trim().toUpperCase().split(/\s+/).filter(Boolean);
        const selected = filters.filter(input => input.value);
        // A preset may filter by a derived field, e.g. a pending name match.
        const criteria = selected.map(input => [
            input.selectedOptions[0].dataset.field || input.name, input.value
        ]);
        let visible = 0;
        for (const row of rows) {
            const hidden = !criteria.every(([key, value]) => row.dataset[key] === value) ||
                !matches(row, terms);
            if (hidden !== row.hidden) {
                if (hidden && row.querySelector("[data-draft]")) clearPasswords(row);
                row.hidden = hidden;
            }
            if (!hidden) visible++;
        }
        count.textContent = visible;
        empty.hidden = visible > 0;
        if (!visible) {
            const message = selected.length === 1 && !terms.length &&
                selected[0].selectedOptions[0].dataset.emptyText;
            empty.textContent = message || empty.dataset.default;
        }
        reset.hidden = !terms.length && !selected.length;
        for (const link of root.querySelectorAll("[data-preset]")) {
            if (selected.some(input => input.value === link.dataset.preset)) {
                link.setAttribute("aria-current", "page");
            } else link.removeAttribute("aria-current");
        }
        checkDrafts();
        root.dispatchEvent(new CustomEvent("lb:filtered", {bubbles:true}));
    }

    function sortRows(button, direction) {
        const header = button.closest("th");
        const ascending = direction ? direction === "ascending" :
            header.getAttribute("aria-sort") !== "ascending";
        // The directory arrives in the selected order. Avoid detaching
        // hundreds of rows on initial load or refresh if they already match.
        let cursor = table.tBodies[0];
        for (const {row} of orderRows(rows, button, ascending)) {
            if (cursor === row) cursor = cursor.nextElementSibling;
            else table.insertBefore(row, cursor);
        }
        table.querySelector("th[aria-sort]")?.removeAttribute("aria-sort");
        header.setAttribute("aria-sort", ascending ? "ascending" : "descending");
    }

    // Show all is a real link for server-side presets and a local operation
    // with scripting. A reset must not destroy a draft or reorder unrelated rows.
    reset.addEventListener("click", event => {
        if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
        event.preventDefault();
        if (reset.href) history.replaceState(null, "", reset.href);
        search.value = "";
        for (const filter of filters) filter.value = "";
        filterRows();
        focusResults();
    });
    tools.addEventListener("input", filterRows);
    tools.hidden = false;
    filterRows();
    if (newFilter && document.activeElement === document.body) focusResults();
    if (!table) return;
    for (const button of table.querySelectorAll("[data-expand]")) {
        const panel = document.getElementById(button.getAttribute("aria-controls"));
        const row = panel.closest("tbody");
        panel.hidden = row.hidden || !(expanded.has(panel.id) || (!update.background && row.hasAttribute("data-expanded")));
        if (!panel.hidden) {
            showRowControls(panel);
            // A role change can replace all of a row's disclosures.
            for (const details of panel.querySelectorAll("details")) {
                if (expanded.get(panel.id) === details.querySelector("summary")?.textContent) details.open = true;
            }
        }
        button.setAttribute("aria-expanded", String(!panel.hidden));
        button.hidden = false;
    }
    // Refreshed tables may retain drafts in collapsed editors.
    checkDrafts();
    table.addEventListener("click", event => {
        const button = event.target.closest("[data-expand]");
        if (!button) return;
        const panel = document.getElementById(button.getAttribute("aria-controls"));
        if (panel.hidden) showRowControls(panel);
        panel.hidden = !panel.hidden;
        if (panel.hidden) clearPasswords(panel);
        button.setAttribute("aria-expanded", String(!panel.hidden));
        checkDrafts();
    });
    for (const button of table.querySelectorAll("[data-sort]")) {
        button.disabled = false;
        button.addEventListener("click", () => sortRows(button));
        if (button.dataset.sort === sorted?.dataset.sort) {
            sortRows(button, sorted.closest("th").getAttribute("aria-sort"));
        }
    }
    table.addEventListener("lb:values", event => {
        const sorted = table.querySelector("th[aria-sort] [data-sort]");
        if (sorted?.dataset.sort === event.detail.field) {
            sortRows(sorted, sorted.closest("th").getAttribute("aria-sort"));
        }
    });
    table.addEventListener("submit", event => {
        for (const input of event.target.querySelectorAll("[data-copy-filter]")) {
            input.value = filters.find(control => control.name === input.dataset.copyFilter).value;
        }
    });
}

document.querySelectorAll("[data-table], [data-list]").forEach(root => setupTable(root));
document.addEventListener("lb:updated", event => {
    const {previous, current} = event.detail;
    const root = directoryRoot(current);
    if (!root) return;
    restoreEditors(previous);
    setupTable(root, event.detail);
});
