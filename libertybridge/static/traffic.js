"use strict";

(() => {
    const control = () => document.getElementById("traffic-control");
    if (!control()) return;
    function closeOutside(event) {
        const picker = control().querySelector(".mode-picker");
        if (!picker.contains(event.target)) picker.open = false;
    }
    document.addEventListener("click", closeOutside);
    document.addEventListener("focusin", closeOutside);
    document.addEventListener("keydown", event => {
        if (event.key !== "Escape") return;
        const picker = control().querySelector(".mode-picker[open]");
        if (picker) {
            picker.open = false;
            picker.querySelector("summary").focus();
        }
    });
    // Remove secrets even when the user closes the menu without submitting.
    document.addEventListener("toggle", event => {
        const target = event.target;
        if (!target.matches("#traffic-control details") || target.open) return;
        target.querySelectorAll("input[type=password]").forEach(field => { field.value = ""; });
        target.querySelectorAll("details[open]").forEach(detail => { detail.open = false; });
        target.querySelectorAll(".form-result").forEach(result => result.remove());
    }, true);

    if (!window.fetch || !window.DOMParser || !window.AbortController) return;
    async function update() {
        const previous = control();
        if (document.hidden || previous.querySelector("details[open], [aria-busy]")) return;
        const portalStatus = document.getElementById("portal-status");
        const abort = new AbortController();
        const timeout = setTimeout(() => abort.abort(), 8000);
        try {
            const response = await fetch("/admin/traffic-status?section=" + encodeURIComponent(previous.dataset.section),
                {mode: "same-origin", cache: "no-store", redirect: "error", signal: abort.signal});
            if (!response.ok) throw Error();
            const doc = new DOMParser().parseFromString(await response.text(), "text/html");
            const next = doc.getElementById("traffic-control");
            if (!next || next.dataset.section !== previous.dataset.section) throw Error();
            // Keep unrelated drafts, an open confirmation and in-flight changes intact.
            if (!previous.isConnected || previous.querySelector("details[open], [aria-busy]")) return;
            const focused = previous.contains(document.activeElement);
            previous.replaceWith(next);
            if (focused) next.querySelector("summary").focus({preventScroll: true});
            // Refresh the saved prompt status without disturbing an operator's draft.
            const portal = doc.getElementById("portal-status");
            if (portal && portalStatus?.isConnected) portalStatus.replaceWith(portal);
            const totals = doc.getElementById("traffic-totals");
            if (totals) {
                const current = document.getElementById("traffic-totals");
                if (current?.querySelector(".service-summary[open]")) {
                    totals.querySelector(".service-summary")?.setAttribute("open", "");
                }
                if (!current?.contains(document.activeElement)) current?.replaceWith(totals);
            }
        } catch {
            previous.querySelector("[data-stale]").hidden = false;
        } finally {
            clearTimeout(timeout);
        }
    }
    setInterval(update, 10000);
})();
