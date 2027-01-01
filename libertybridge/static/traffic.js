"use strict";

const liveTraffic = (() => {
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

    // Use the same meter readings for the server-rendered chart and its cursor.
    function setupRates(plot, previous) {
        const bars = [...plot.querySelectorAll("rect[data-time]")];
        if (!bars.length) return;
        const cursor = plot.querySelector(".connection-cursor");
        const tip = plot.querySelector(".connection-tip");
        const last = bars.length - 1;
        const positions = bars.map(bar => bar.x.baseVal.value + bar.width.baseVal.value / 2);
        const widths = bars.map(bar => bar.width.baseVal.value);
        let index = last;
        function show(i, hide = false) {
            index = Math.min(last, Math.max(0, i));
            const {time, up, down} = bars[index].dataset;
            plot.dataset.selected = time;
            const values = [time + " UTC", "Down · " + down + " MB/s", "Up · " + up + " MB/s"];
            cursor.setAttribute("x1", positions[index]);
            cursor.setAttribute("x2", positions[index]);
            cursor.setAttribute("visibility", hide ? "hidden" : "visible");
            tip.hidden = hide;
            tip.classList.toggle("on-right", positions[index] < 50);
            tip.replaceChildren(...values.map(value => {
                const span = document.createElement("span");
                span.textContent = value;
                return span;
            }));
            plot.setAttribute("aria-valuenow", index);
            plot.setAttribute("aria-valuetext", values.join(", "));
        }
        function select(event) {
            const box = plot.getBoundingClientRect();
            const x = (event.clientX - box.left) * 100 / box.width;
            const distance = i => Math.abs(positions[i] - x);
            const nearest = positions.reduce((best, _, i) => distance(i) < distance(best) ? i : best, 0);
            // Never snap across a gap to an unrelated reading.
            show(nearest, distance(nearest) > widths[nearest] * 0.7 + 100 / box.width);
        }
        plot.setAttribute("role", "slider");
        plot.setAttribute("aria-valuemin", 0);
        plot.setAttribute("aria-valuemax", last);
        plot.tabIndex = 0;
        const saved = previous?.dataset.selected;
        const match = bars.findIndex(bar => bar.dataset.time === saved);
        show(match < 0 ? last : match, true);
        plot.addEventListener("pointerdown", select);
        plot.addEventListener("pointermove", select);
        plot.addEventListener("pointerleave", e => {
            if (e.pointerType !== "touch") show(last, true);
        });
        plot.addEventListener("focus", () => show(index));
        plot.addEventListener("blur", () => show(last, true));
        plot.addEventListener("keydown", e => {
            const keys = {ArrowLeft:index-1, ArrowDown:index-1, ArrowRight:index+1,
                ArrowUp:index+1, Home:0, End:last, Escape:last};
            if (!Object.hasOwn(keys, e.key)) return;
            e.preventDefault();
            show(keys[e.key], e.key === "Escape");
        });
    }
    function setupReport(current, previous, focused) {
        const range = previous?.querySelector(".connection-range input:checked")?.value;
        const radio = current.querySelector(`.connection-range input[value="${range}"]`);
        if (radio) radio.checked = true;
        for (const plot of current.querySelectorAll(".connection-rates")) {
            setupRates(plot, plot.dataset.pollFocus === focused?.dataset.pollFocus ? focused : null);
        }
    }
    setupReport(document);
    // Saving credit settings updates the full card, including the plotted rates.
    document.addEventListener("lb:updated", ({detail: {current, previous}}) => {
        if (current.id === "upstream") setupReport(current, previous);
    });

    function report(doc) {
        const previous = byId("upstream-report");
        const current = doc.getElementById("upstream-report");
        if (!previous || !current) return false;
        refreshViews.restoreDetails(previous, current);
        const focused = previous.querySelector("[data-poll-focus]:focus");
        const key = focused?.dataset.pollFocus;
        setupReport(current, previous, focused);
        refreshViews.replace(previous, current, key && `[data-poll-focus="${CSS.escape(key)}"]`);
        return current.isConnected;
    }

    function header(doc) {
        const previous = control();
        const next = doc.getElementById("traffic-control");
        if (!next || next.dataset.section !== previous.dataset.section) throw Error("Missing mode");
        for (const id of ["upstream-label", "portal-status", "credit-mode"]) {
            refreshViews.replace(byId(id), doc.getElementById(id));
        }
        // A new mode must never silently rewrite an open confirmation.
        if (previous.querySelector("details[open], [aria-busy]")) return false;
        refreshViews.replace(previous, next, "summary");
        return true;
    }

    function stale() {
        control().querySelector("[data-stale]").hidden = false;
        const label = byId("upstream-label");
        if (label) {
            label.dataset.state = "unknown";
            label.title = "Upstream status unavailable";
            label.textContent = "Unknown";
        }
        const report = byId("upstream-report");
        if (report) {
            report.setAttribute("data-stale", "");
            report.querySelector("[data-connection-stale]").hidden = false;
        }
    }

    return {header, report, stale};
})();
