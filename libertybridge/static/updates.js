"use strict";

// Installation outlives the portal process. Retry the status read across a
// restart, never the submission that requested the installation.
(() => {
    const panel = () => document.getElementById("software-updates");
    const pending = () => panel()?.querySelector("[data-update-progress]");
    let watching = false;
    function reconnect() {
        if (!pending()) return;
        const message = panel().querySelector("[data-update-message]");
        if (message) message.hidden = true;
        panel().querySelector("[data-reconnecting]").hidden = false;
    }
    async function poll(signal) {
        const previous = panel();
        if (pending()) {
            const doc = await refreshViews.read("/admin/update-status", {signal});
            const next = doc?.getElementById(previous.id);
            if (!next) throw Error("Missing update panel");
            if (previous.isConnected) {
                next.open = previous.open;
                if (!next.isEqualNode(previous)) {
                    const focused = previous.contains(document.activeElement);
                    previous.replaceWith(next);
                    if (focused) next.querySelector("summary").focus({preventScroll: true});
                }
            }
        }
        watching = Boolean(pending());
        return watching;
    }
    function watch() {
        if (watching || !pending()) return;
        watching = true;
        refreshViews.watch(3000, poll, reconnect);
    }
    // The portal can restart after acknowledging the POST but before the first
    // progress page loads. Replace the old action buttons with a safe GET.
    document.addEventListener("lb:refresh-error", event => {
        const form = event.target;
        const progress = form.querySelector("template[data-update-pending]");
        if (!progress || !panel()?.contains(form)) return;
        const focused = form.contains(document.activeElement);
        panel().querySelector("summary small").textContent = form.dataset.saved;
        panel().querySelector(":scope > .stack").replaceChildren(progress.content);
        reconnect();
        watch();
        if (focused) pending().focus({preventScroll: true});
        event.preventDefault();
    });
    document.addEventListener("lb:updated", watch);
    watch();
})();
