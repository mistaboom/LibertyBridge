"use strict";

// Without scripting every article is present and the same links are page anchors.
(() => {
    const root = document.querySelector(".tips");
    const links = Array.from(root.querySelectorAll("[data-guide]"));
    const guides = new Map(links.map(link => [link.hash, document.getElementById(link.dataset.guide)]));
    const first = links[0].hash;

    function show(hash, navigate) {
        if (!guides.has(hash)) return;
        const page = guides.get(hash);
        for (const [key, article] of guides) article.hidden = key !== hash;
        for (const link of links) {
            if (link.hash === hash) link.setAttribute("aria-current", "location");
            else link.removeAttribute("aria-current");
        }
        if (navigate) {
            page.focus({preventScroll: true});
            if (window.matchMedia("(max-width: 740px)").matches || page.getBoundingClientRect().top < 0) {
                page.scrollIntoView({block: "start"});
            }
        }
    }

    for (const page of guides.values()) {
        const toggle = page.querySelector("[data-expand]");
        const topics = Array.from(page.querySelectorAll(".guide-topic"));
        const expanded = () => topics.every(topic => topic.open);
        const label = () => { toggle.textContent = expanded() ? "Collapse all" : "Expand all"; };
        toggle.hidden = false;
        toggle.addEventListener("click", () => {
            const open = !expanded();
            for (const topic of topics) topic.open = open;
            label();
        });
        for (const topic of topics) topic.addEventListener("toggle", label);
        label();
    }

    root.addEventListener("click", event => {
        const link = event.target.closest("a");
        if (!link || event.defaultPrevented || event.button !== 0 || event.metaKey ||
            event.ctrlKey || event.shiftKey || event.altKey || !guides.has(link.getAttribute("href"))) return;
        event.preventDefault();
        if (location.hash !== link.hash) history.pushState(null, "", link.hash);
        show(link.hash, true);
    });
    window.addEventListener("hashchange", () => show(location.hash || first, true));
    show(guides.has(location.hash) ? location.hash : first, false);
})();
