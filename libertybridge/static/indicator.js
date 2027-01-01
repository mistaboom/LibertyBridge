"use strict";

// Attach to an existing heading after scripting starts. The scheduler reports
// successful checks separately from changes that actually reached the page.
const liveIndicator = (() => {
    const motion = window.matchMedia("(prefers-reduced-motion: reduce)");

    function describe(icon, message) {
        icon.title = message;
        icon.setAttribute("aria-label", message);
    }

    function watch(target) {
        const heading = typeof target === "string" ? document.querySelector(target) : target;
        if (!heading) return null;
        let icon = heading.querySelector(":scope > .live-indicator");
        if (!icon) {
            icon = byId("live-icon").content.firstElementChild.cloneNode(true);
            describe(icon, "Automatic updates");
            // Replaced headings join the current turn instead of starting at zero.
            const elapsed = document.timeline?.currentTime ?? performance.now();
            icon.querySelector("svg").style.animationDelay = `-${elapsed}ms`;
            heading.append(icon);
        }
        return icon;
    }

    function checked(target, changed = false) {
        const icon = watch(target);
        if (!icon) return;
        icon.classList.remove("stale");
        icon.dataset.checked = new Date().toLocaleTimeString();
        describe(icon, "Last checked " + icon.dataset.checked);
        // A short turn on the path adds to the SVG's uninterrupted
        // rotation. Neither animation needs a JavaScript timer.
        if (changed && !motion.matches && !icon.closest("details:not([open])")) {
            icon.querySelector("path").animate?.([{transform: "rotate(0)"}, {transform: "rotate(1turn)"}],
                {duration: 650, easing: "ease-in-out"});
        }
    }

    function failed(target) {
        const icon = watch(target);
        if (!icon) return;
        icon.classList.add("stale");
        const last = icon.dataset.checked;
        describe(icon, "Updates delayed" + (last ? " · Last checked " + last : ""));
    }

    return {watch, checked, failed};
})();
