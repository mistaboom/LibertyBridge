"use strict";

// Keep unexpanded forms out of the DOM. Clone the server's form once on first
// use and bind only values and text, never HTML. Without scripting the original
// link requests a server-rendered copy of those controls for the selected row.
function cloneRowControls(panel) {
    const link = panel.querySelector('[data-row-template]');
    if (!link) return;
    const data = panel.closest('tbody').dataset;
    const content = document.getElementById(link.dataset.rowTemplate).content.cloneNode(true);
    for (const input of content.querySelectorAll('[data-row-value]')) {
        input.value = data[input.dataset.rowValue] ?? '';
        // A discard must reset to this account's values, never the template's.
        if (input.options) {
            const selected = input.value;
            for (const option of input.options) option.defaultSelected = option.value === selected;
        } else input.defaultValue = input.value;
    }
    for (const label of content.querySelectorAll('[data-row-text]')) {
        label.textContent = data[label.dataset.rowText];
    }
    link.replaceWith(content);
}

// Unselected role fields must neither block validation nor submit credentials.
function setupRoleFields(form) {
    const role = form.querySelector('input[type=checkbox][name=administrator]');
    if (!role) return;
    const original = form.closest('[data-row]')?.dataset.role;
    function updateRole() {
        const selected = role.checked ? 'administrator' : 'crew';
        for (const fields of form.querySelectorAll('[data-for], [data-role-confirm]')) {
            const show = fields.dataset.for ? fields.dataset.for === selected : selected !== original;
            fields.hidden = fields.disabled = !show;
            if (!show) {
                for (const input of fields.querySelectorAll('input[type=password]')) input.value = '';
            }
        }
    }
    role.addEventListener('input', updateRole);
    form.addEventListener('reset', () => queueMicrotask(updateRole));
    updateRole();
}

const addAccount = document.querySelector('[data-add-account]');
if (addAccount) {
    setupRoleFields(addAccount);
    addAccount.noValidate = false;
}

function showRowControls(panel) {
    cloneRowControls(panel);
    const form = panel.querySelector('[data-allowance][novalidate]');
    if (!form) return;
    const {mode, amount} = form.elements;
    function updateAmount() {
        const custom = mode.value === 'custom';
        amount.closest('label').hidden = !custom;
        amount.disabled = !custom;
        amount.required = custom;
    }
    mode.addEventListener('change', updateAmount);
    updateAmount();
    setupRoleFields(form);
    form.noValidate = false;
}

function editedField(input) {
    if (input.type === 'checkbox') return input.checked !== input.defaultChecked;
    if (input.options) {
        const initial = [...input.options].find(option => option.defaultSelected) || input.options[0];
        return input.value !== initial.value;
    }
    return input.validity.badInput || input.value !== input.defaultValue;
}

// Each tbody keeps a record and its forms together through sorting and filtering.
function setupTable(root, previous, background = false) {
    const tools = root.querySelector('.table-tools');
    if (!tools.hidden) return;
    const table = root.querySelector('table');
    const rows = Array.from(table.tBodies);
    const search = tools.querySelector('[data-query]');
    const filters = Array.from(tools.querySelectorAll('[data-filter]'));
    const fields = root.dataset.searchFields.split(' ');
    const searchId = root.hasAttribute('data-search-id');
    const searchText = new Map(rows.map(row => [
        row, fields.map(field => row.dataset[field]).join(' ').toUpperCase()
    ]));
    const count = root.querySelector('[data-count]');
    const reset = root.querySelector('[data-reset]');
    const empty = root.querySelector('[data-empty]');
    const drafts = root.querySelector('[data-drafts]');
    const hiddenDrafts = '[data-row][hidden] [data-draft], .expanded[hidden] [data-draft]';
    function checkDrafts() {
        if (drafts) drafts.hidden = !table.querySelector(hiddenDrafts);
    }
    if (drafts) {
        table.addEventListener('input', event => {
            const form = event.target.form;
            if (!form) return;
            const fields = form.querySelectorAll('input:not([type=hidden]),select,textarea');
            form.toggleAttribute('data-draft', [...fields].some(editedField));
        });
        drafts.querySelector('[data-discard]').onclick = () => {
            for (const form of table.querySelectorAll(hiddenDrafts)) {
                form.reset();
                form.querySelector('[data-row-value=quota]')?.dispatchEvent(new Event('change'));
                form.removeAttribute('data-draft');
            }
            checkDrafts();
        };
    }

    // Carry over the view only. Row contents and form values come from the server.
    const expanded = new Map();
    const sorted = (previous || root).querySelector('th[aria-sort] [data-sort]');
    if (previous) {
        search.value = previous.querySelector('[data-query]').value;
        for (const input of previous.querySelectorAll('[data-filter]')) {
            const filter = filters.find(control => control.name === input.name);
            if (filter) filter.value = input.value;
        }
        for (const button of previous.querySelectorAll('[data-expand][aria-expanded=true]')) {
            const panel = button.getAttribute('aria-controls');
            const open = button.closest('tbody').querySelector('details[open]');
            expanded.set(panel, open?.querySelector('summary')?.textContent);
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
            const text = searchText.get(row);
            const hidden = !terms.every(term => text.includes(term) ||
                (searchId && (term === row.dataset.id || term === '#' + row.dataset.id))) ||
                !criteria.every(([key, value]) => row.dataset[key] === value);
            if (hidden !== row.hidden) row.hidden = hidden;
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
        checkDrafts();
    }

    function sortRows(button, direction) {
        const header = button.closest('th');
        const ascending = direction ? direction === 'ascending' :
            header.getAttribute('aria-sort') !== 'ascending';
        const field = button.dataset.sort;
        const numeric = button.hasAttribute('data-numeric');
        // Sort fixed-width codes (e.g. hex addresses) character by character.
        const collator = new Intl.Collator(undefined, {
            numeric: !button.hasAttribute('data-lexical'), sensitivity: 'base'
        });
        rows.sort((left, right) => {
            const a = left.dataset[field], b = right.dataset[field];
            const result = numeric ? Number(a) - Number(b) : collator.compare(a, b);
            // Keep ties deterministic across refreshes.
            const order = result || Number(left.dataset.id) - Number(right.dataset.id);
            return ascending ? order : -order;
        });
        // The directory arrives in the selected order. Avoid detaching
        // hundreds of rows on initial load or refresh if they already match.
        let cursor = table.tBodies[0];
        for (const row of rows) {
            if (cursor === row) cursor = cursor.nextElementSibling;
            else table.insertBefore(row, cursor);
        }
        table.querySelector('th[aria-sort]')?.removeAttribute('aria-sort');
        header.setAttribute('aria-sort', ascending ? 'ascending' : 'descending');
    }

    filterRows();
    for (const button of table.querySelectorAll('[data-expand]')) {
        const panel = document.getElementById(button.getAttribute('aria-controls'));
        const row = panel.closest('tbody');
        panel.hidden = row.hidden || !(expanded.has(panel.id) || (!background && row.hasAttribute('data-expanded')));
        if (!panel.hidden) {
            showRowControls(panel);
            // A role change can replace all of a row's disclosures.
            for (const details of panel.querySelectorAll('details')) {
                if (expanded.get(panel.id) === details.querySelector('summary')?.textContent) details.open = true;
            }
        }
        button.setAttribute('aria-expanded', String(!panel.hidden));
        button.hidden = false;
    }
    // Refreshed tables may retain drafts in collapsed editors.
    checkDrafts();
    table.addEventListener('click', event => {
        const button = event.target.closest('[data-expand]');
        if (!button) return;
        const panel = document.getElementById(button.getAttribute('aria-controls'));
        if (panel.hidden) showRowControls(panel);
        panel.hidden = !panel.hidden;
        button.setAttribute('aria-expanded', String(!panel.hidden));
        checkDrafts();
    });
    for (const button of table.querySelectorAll('[data-sort]')) {
        button.disabled = false;
        button.addEventListener('click', () => sortRows(button));
        if (button.dataset.sort === sorted?.dataset.sort) {
            sortRows(button, sorted.closest('th').getAttribute('aria-sort'));
        }
    }
    table.addEventListener('submit', event => {
        for (const input of event.target.querySelectorAll('[data-copy-filter]')) {
            input.value = filters.find(control => control.name === input.dataset.copyFilter).value;
        }
    });
    // Links reset a server-side view. A local reset leaves draft forms intact.
    if (reset.matches('button')) reset.addEventListener('click', () => {
        search.value = '';
        for (const filter of filters) filter.value = '';
        filterRows();
        search.focus();
    });
    tools.addEventListener('input', filterRows);
    tools.hidden = false;
}

document.querySelectorAll('[data-table]').forEach(root => setupTable(root));
document.addEventListener('lb:updated', event => {
    const {previous, current, focused, background} = event.detail;
    const root = current.querySelector('[data-table]');
    if (!root) return;
    const newFilter = event.detail.switching && !root.querySelector('[data-expanded]');
    setupTable(root, newFilter ? null : previous.querySelector('[data-table]'), background);
    if (!focused) return;
    if (focused.matches('[data-query]')) {
        const search = root.querySelector('[data-query]');
        search.focus({preventScroll: true});
        search.setSelectionRange(focused.selectionStart, focused.selectionEnd);
    } else {
        const selector = focused.matches('[data-filter]') ? `[data-filter][name="${focused.name}"]` :
            focused.matches('[data-sort]') ? `[data-sort="${focused.dataset.sort}"]` :
            `[data-expand][aria-controls="${focused.getAttribute('aria-controls')}"]`;
        root.querySelector(selector)?.focus({preventScroll: true});
    }
});
