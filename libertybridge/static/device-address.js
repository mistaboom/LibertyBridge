"use strict";

// A hardware observation can arrive one meter interval after authentication.
(() => {
    const notice = document.getElementById("device-address");
    if (notice?.dataset.state !== "waiting" || !notice.firstElementChild) return;
    let attempts = 0;
    function retry() {
        if (++attempts < 6) return true;
        notice.textContent = "This connection could not be matched. Connect directly to onboard Wi-Fi and sign in again.";
        return false;
    }
    refreshViews.watch(1600, async signal => {
        if (!notice.isConnected) return false;
        const doc = await refreshViews.read("/device-address", {signal});
        const next = doc?.getElementById(notice.id);
        if (!next || next.dataset.state === "waiting") return retry();
        if (next.dataset.device !== notice.dataset.device) {
            document.getElementById("devices")?.dispatchEvent(
                new CustomEvent("lb:refresh", {bubbles: true})
            );
        }
        refreshViews.replace(notice, next);
        return false;
    }, retry, 1300);
})();
