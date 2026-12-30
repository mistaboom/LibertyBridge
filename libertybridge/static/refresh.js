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

    // Schedule the next check after the previous one settles. Re-resolve live
    // elements each time because a save may replace the entire section.
    function watch(interval, check, onError = () => {}) {
        if (!supported) return;
        async function poll() {
            if (document.hidden) return setTimeout(poll, interval);
            const controller = new AbortController();
            const timeout = setTimeout(() => controller.abort(), 8000);
            let again = true;
            try {
                again = await check(controller.signal) !== false;
            } catch {
                onError();
            } finally {
                clearTimeout(timeout);
                if (again) setTimeout(poll, interval);
            }
        }
        setTimeout(poll, interval);
    }

    return {read, watch};
})();

if (document.querySelector("[data-review-url]")) {
    refreshViews.watch(10000, async signal => {
        const previous = document.querySelector("[data-review-url]");
        if (!previous || previous.contains(document.activeElement)) return;
        const doc = await refreshViews.read(previous.dataset.reviewUrl, {signal});
        const current = doc?.getElementById(previous.id);
        if (current && previous.isConnected && !previous.contains(document.activeElement) &&
            !previous.isEqualNode(current)) previous.replaceWith(current);
    });
}
