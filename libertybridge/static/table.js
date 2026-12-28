"use strict";

// Each tbody keeps a record and its forms together through sorting and filtering.
function setupTable(root, previous) {
    const tools = root.querySelector('.table-tools');
    if (!tools.hidden) return;
    const table = root.querySelector('table');
    const rows = Array.from(table.tBodies);
    const search = tools.querySelector('[data-query]');
    const filters = Array.from(tools.querySelectorAll('[data-filter]'));
    const fields = root.dataset.searchFields.split(' ');
    const count = root.querySelector('[data-count]');
    const reset = root.querySelector('[data-reset]');
    const empty = root.querySelector('[data-empty]');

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
            const details = button.closest('tbody').querySelector('details');
            expanded.set(button.getAttribute('aria-controls'), details?.open);
        }
    }

    function filterRows() {
        const terms = search.value.trim().toLowerCase().split(/\s+/).filter(Boolean);
        const selected = filters.filter(input => input.value);
        // A preset may filter by a derived field, e.g. a pending name match.
        const criteria = selected.map(input => [
            input.selectedOptions[0].dataset.field || input.name, input.value
        ]);
        let visible = 0;
        for (const row of rows) {
            const text = fields.map(field => row.dataset[field]).join(' ').toLowerCase();
            row.hidden = !terms.every(term => text.includes(term)) ||
                !criteria.every(([key, value]) => row.dataset[key] === value);
            if (!row.hidden) visible++;
        }
        count.textContent = visible;
        empty.hidden = visible > 0;
        if (!visible) {
            const message = selected.length === 1 && !terms.length &&
                selected[0].selectedOptions[0].dataset.emptyText;
            empty.textContent = message || empty.dataset.default;
        }
        reset.hidden = !terms.length && !selected.length;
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
        table.append(...rows);
        table.querySelector('th[aria-sort]')?.removeAttribute('aria-sort');
        header.setAttribute('aria-sort', ascending ? 'ascending' : 'descending');
    }

    filterRows();
    for (const button of table.querySelectorAll('[data-expand]')) {
        const panel = document.getElementById(button.getAttribute('aria-controls'));
        panel.hidden = !expanded.has(panel.id) || panel.closest('tbody').hidden;
        const details = panel.querySelector('details');
        if (details && expanded.get(panel.id)) details.open = true;
        button.setAttribute('aria-expanded', String(!panel.hidden));
        button.hidden = false;
        button.addEventListener('click', () => {
            panel.hidden = !panel.hidden;
            button.setAttribute('aria-expanded', String(!panel.hidden));
        });
    }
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
    const {previous, current} = event.detail;
    const root = current.querySelector('[data-table]');
    if (root) setupTable(root, event.detail.switching ? null : previous.querySelector('[data-table]'));
});
