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

    refreshViews.watch(10000, async signal => {
        const previous = control();
        const portalStatus = document.getElementById("portal-status");
        const current = document.getElementById("traffic-totals");
        const report = document.getElementById("upstream-report");
        const doc = await refreshViews.read(
            "/admin/traffic-status?section=" + encodeURIComponent(previous.dataset.section), {signal}
        );
        const next = doc.getElementById("traffic-control");
        if (!next || next.dataset.section !== previous.dataset.section) throw Error();
        // Keep unrelated drafts, an open confirmation and in-flight changes intact.
        if (!previous.isConnected) return;
        refreshViews.replace(report, doc.getElementById("upstream-report"));
        // Keep the incoming control intact for the equality check below.
        const label = next.querySelector("#upstream-label");
        refreshViews.replace(previous.querySelector("#upstream-label"), label?.cloneNode(true));
        if (previous.querySelector("details[open], [aria-busy]")) return;
        refreshViews.replace(previous, next, "summary");
        // Refresh the saved prompt status without disturbing an operator's draft.
        refreshViews.replace(portalStatus, doc.getElementById("portal-status"));
        const totals = doc.getElementById("traffic-totals");
        if (totals && current?.querySelector(".service-summary[open]")) {
            totals.querySelector(".service-summary")?.setAttribute("open", "");
        }
        refreshViews.replace(current, totals);
    }, () => {
        control().querySelector("[data-stale]").hidden = false;
        const report = document.getElementById("upstream-report");
        if (report) report.textContent = "Upstream status unavailable. Waiting for a fresh check.";
    });
})();
