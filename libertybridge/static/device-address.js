// A hardware observation can arrive one meter interval after authentication.
(() => {
    const notice = document.getElementById("device-address");
    if (notice?.dataset.state !== "waiting" || !window.fetch || !notice.firstElementChild) return;
    let attempts = 0;
    async function poll() {
        try {
            const response = await fetch("/device-address", {cache:"no-store", redirect:"error"});
            if (response.ok) {
                const doc = new DOMParser().parseFromString(await response.text(), "text/html");
                const next = doc.getElementById("device-address");
                if (next && next.dataset.state !== "waiting") {
                    if (next.dataset.device !== notice.dataset.device) {
                        document.getElementById("devices")?.dispatchEvent(
                            new CustomEvent("lb:refresh", {bubbles: true})
                        );
                    }
                    notice.replaceWith(next);
                    return;
                }
            }
        } catch { /* Allow a short interruption during sign-in. */ }
        if (++attempts < 6) setTimeout(poll, 1600);
        else notice.textContent = "This connection could not be matched. Connect directly to onboard Wi-Fi and sign in again.";
    }
    setTimeout(poll, 1300);
})();
