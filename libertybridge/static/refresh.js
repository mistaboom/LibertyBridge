"use strict";

// Share only read requests. A timer must never retry a change to the appliance.
const refreshViews = (() => {
    const supported = Boolean(window.fetch && window.AbortController && window.DOMParser);

    async function read(url, {signal, headers} = {}) {
        const response = await fetch(url, {
            mode: "same-origin", cache: "no-store", redirect: "error", signal, headers
        });
        if (!response.ok) throw Error("Status unavailable");
        if (response.status === 204) return null;
        return new DOMParser().parseFromString(await response.text(), "text/html");
    }

    // Match expanded groups by stable IDs even when new rows arrive above them.
    function restoreDetails(previous, current) {
        for (const group of previous.querySelectorAll("details[data-remember-open][open]")) {
            const next = current.querySelector(`details[data-remember-open]#${CSS.escape(group.id)}`);
            if (next) next.open = true;
        }
    }

    // Replace a read-only fragment only when it changed and is still current.
    // Leave focused content alone unless the caller names a safe focus target.
    function replace(previous, current, focusTarget) {
        if (!previous?.isConnected || !current || previous.isEqualNode(current)) return;
        const focused = previous.contains(document.activeElement);
        if (focused && !focusTarget) return;
        previous.replaceWith(current);
        if (focused) current.querySelector(focusTarget)?.focus({preventScroll: true});
    }

    // Schedule the next check after the previous one settles. Re-resolve live
    // elements each time because a save may replace the entire section.
    function watch(interval, check, onError = () => {}, firstDelay = interval) {
        if (!supported) return;
        async function poll() {
            if (document.hidden) return setTimeout(poll, interval);
            const controller = new AbortController();
            const timeout = setTimeout(() => controller.abort(), 8000);
            let again = true;
            try {
                again = await check(controller.signal) !== false;
            } catch {
                again = onError() !== false;
            } finally {
                clearTimeout(timeout);
                if (again) setTimeout(poll, interval);
            }
        }
        setTimeout(poll, firstDelay);
    }

    return {read, replace, restoreDetails, watch};
})();

if (document.querySelector("[data-review-url]")) {
    refreshViews.watch(10000, async signal => {
        const previous = document.querySelector("[data-review-url]");
        if (!previous || previous.contains(document.activeElement)) return;
        const doc = await refreshViews.read(previous.dataset.reviewUrl, {signal});
        const current = doc?.getElementById(previous.id);
        refreshViews.replace(previous, current);
    });
}
