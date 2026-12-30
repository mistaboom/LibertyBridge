"use strict";

// Installation outlives the portal process. Retry the status read across a
// restart, never the submission that requested the installation.
(() => {
    const panel = () => document.getElementById("software-updates");
    const pending = () => panel()?.querySelector("[data-update-progress]");
    let watching = false;
    async function poll(signal) {
        const previous = panel();
        if (pending()) {
            const doc = await refreshViews.read("/admin/update-status", {signal});
            const next = doc?.getElementById(previous.id);
            if (!next) throw Error("Missing update panel");
            if (previous.isConnected) {
                previous.querySelector("[data-reconnecting]").hidden = true;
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
        refreshViews.watch(3000, poll, () => {
            if (pending()) panel().querySelector("[data-reconnecting]").hidden = false;
        });
    }
    document.addEventListener("lb:updated", watch);
    watch();
})();
