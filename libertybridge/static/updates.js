"use strict";

// Installation outlives the portal process. Retry the status read across a
// restart, never the submission that requested the installation.
(() => {
    if (!window.fetch || !window.DOMParser || !window.AbortController) return;
    const panel = () => document.getElementById("software-updates");
    let timer;
    function watch() {
        clearTimeout(timer);
        if (panel()?.querySelector("[data-update-progress]")) timer = setTimeout(poll, 3000);
    }
    async function poll() {
        const previous = panel();
        if (document.hidden || !previous?.querySelector("[data-update-progress]")) return watch();
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), 8000);
        try {
            const response = await fetch("/admin/update-status", {
                mode: "same-origin", redirect: "error", cache: "no-store", signal: controller.signal
            });
            if (!response.ok) throw Error();
            const doc = new DOMParser().parseFromString(await response.text(), "text/html");
            const next = doc.getElementById(previous.id);
            if (!next) throw Error();
            if (!previous.isConnected) return;
            previous.querySelector("[data-reconnecting]").hidden = true;
            next.open = previous.open;
            if (next.isEqualNode(previous)) return;
            const focused = previous.contains(document.activeElement);
            previous.replaceWith(next);
            if (focused) next.querySelector("summary").focus({preventScroll: true});
        } catch {
            previous.querySelector("[data-reconnecting]").hidden = false;
        } finally {
            clearTimeout(timeout);
            watch();
        }
    }
    document.addEventListener("lb:updated", event => {
        if (event.detail.current === panel()) watch();
    });
    watch();
})();
