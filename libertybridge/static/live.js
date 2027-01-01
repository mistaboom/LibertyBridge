"use strict";

// Each visible page has one read in flight. The server never sees a form
// action, a device registration request or a user-supplied account number.
(() => {
    const section = document.body.dataset.liveSection;
    const token = document.querySelector('form[action="/logout"] [name=csrf]')?.value;
    if (!section || !token || typeof formViews === "undefined" || !window.fetch || !window.AbortController || !window.DOMParser) return;
    const query = selector => document.querySelector(selector);
    const active = id => byId(id)?.open;
    const pageTitle = ".page-heading h1";
    const headings = {
        usage: "#balance-title", stats: "#usage-stats > summary h2",
        daily: "#usage-controls > summary h2",
        pace: "#cycle-title", ranking: "#usage-ranking > summary h2", totals: "#traffic-heading",
        inbox: pageTitle, accounts: pageTitle, history: "#alert-history > .line h2",
        updates: "#software-updates > summary h2", logs: "#logs > summary h2",
        upstream: "#upstream > summary h2", health: "#appliance-health > summary h2"
    };
    // Keep shared badges and review banners current without marking a
    // settings page as live. A saved budget can activate or retire a reading.
    function indicate(key, report = liveIndicator.watch) {
        const heading = headings[key] && query(headings[key]);
        if (!heading) return;
        if (key === "daily" && !query("#usage-controls .daily-usage")) {
            heading.querySelector(".live-indicator")?.remove();
            return;
        }
        report(heading);
    }
    function groups() {
        if (section === "overview") {
            const open = [];
            if (query(".pace-foot details[open]")) open.push("figures");
            if (query(".service-summary[open]")) open.push("services");
            return open;
        }
        return [...document.querySelectorAll("#inbox > details[open]")].map(el => el.id);
    }
    function schedule() {
        const jobs = {};
        if (query("[data-inbox-link], [data-admin-link]")) jobs.badge = 5;
        if (byId("traffic-control")) jobs.traffic = 5;
        if (byId("balance-title")) {
            jobs.usage = 5;
            if (active("usage-controls")) jobs.daily = 5;
            if (active("usage-stats")) jobs.stats = 10;
        }
        if (section === "overview") {
            jobs.overview = 5;
            jobs.pace = 10;
            if (active("usage-ranking")) jobs.ranking = 10;
            if (byId("traffic-totals")) jobs.totals = 5;
        }
        if (section === "inbox") jobs.inbox = 5;
        if (section === "people") jobs.accounts = 5;
        if (section === "alerts/history") jobs.history = 10;
        if (section === "alerts") jobs.review = 5;
        if (section === "status") {
            if (active("upstream")) jobs.upstream = 10;
            if (active("logs")) jobs.logs = 10;
            if (active("appliance-health")) jobs.health = 30;
            // While installing, updates.js owns the reconnect-safe progress read.
            if (!query("[data-update-progress]")) {
                jobs[active("software-updates") ? "updates" : "status_summary"] = 10;
            }
        }
        return jobs;
    }

    // Patch just the reading for summaries and editable cards. Controls,
    // validation messages, disclosure state and passwords stay in their DOM.
    function patch(selector, doc, source = selector) {
        const previous = query(selector);
        const current = doc.querySelector(source);
        if (!previous || !current) return null;
        const summary = previous.querySelector("summary:focus") && current.querySelector("summary");
        if (!summary && previous.contains(document.activeElement)) return false;
        if (previous.matches("details") && !current.querySelector("[data-update-progress]")) {
            current.open = previous.open;
        }
        // Preserve the last reading in closed, read-only subpanels. Opening
        // one fetches the latest figures immediately, even on a slow link.
        for (const group of [".pace-foot details", ".service-summary"]) {
            const before = previous.querySelector(group);
            const after = current.querySelector(group);
            if (!before || !after) continue;
            if (before.open) after.open = true;
            else after.replaceWith(before.cloneNode(true));
        }
        if (previous.isEqualNode(current)) return null;
        previous.replaceWith(current);
        if (summary) summary.focus({preventScroll:true});
        document.dispatchEvent(new CustomEvent("lb:updated", {detail:{previous, current, background:true}}));
        return true;
    }

    function apply(key, value) {
        if (key === "badge") {
            liveBadge(value.count);
            return true;
        }
        if (key === "accounts") return liveAccounts.apply(value);
        if (key === "inbox" || key === "history") {
            const id = key === "inbox" ? "inbox" : "alert-history";
            return formViews.apply(id, value.html);
        }
        const doc = new DOMParser().parseFromString(value.html, "text/html");
        switch (key) {
        case "traffic": return liveTraffic.header(doc);
        case "upstream": return liveTraffic.report(doc);
        case "usage":
            patch("#usage-notice", doc);
            patch("#usage-controls > summary > small", doc, "[data-live-budget]");
            return patch(".balance[aria-labelledby=balance-title]", doc);
        case "daily": return patch("[data-daily-amounts]", doc);
        case "stats": return patch("#usage-stats > .stack", doc);
        case "overview":
            if (!active("usage-ranking")) patch("#usage-ranking > summary small", doc);
            return patch("#overview-notices", doc);
        case "review": return patch("#review-banner", doc);
        case "ranking":
            patch("#usage-ranking > summary small", doc);
            return patch("#usage-ranking > .stack", doc);
        case "pace": return patch(".pace", doc);
        case "totals": return patch("#traffic-totals", doc);
        case "logs": return patch("#logs > .stack", doc);
        case "health": return patch("#appliance-health", doc);
        case "status_summary":
            if (!doc.querySelector("[data-update-progress]")) return patch("#software-updates > summary small", doc);
            return patch("#software-updates", doc);
        case "updates":
            if (formViews.busy(query("#software-updates > .stack")) ||
                query("#software-updates input:checked") || query("#software-updates input[type=password]")?.value) return false;
            return patch("#software-updates", doc);
        default: return false;
        }
    }

    const versions = {}, due = {};
    let timer, controller, revision = 0, failures = 0;
    let visible = "";
    function view() {
        return Object.keys(schedule()).join(",") + ":" + groups().join(",");
    }
    function arm(delay) {
        clearTimeout(timer);
        if (!document.hidden && !controller) timer = setTimeout(poll, delay);
    }
    function restart(reset = false, delay = 80) {
        revision++;
        controller?.abort();
        const jobs = schedule();
        visible = view();
        for (const key of Object.keys(jobs)) indicate(key);
        for (const key of Object.keys(due)) {
            if (reset || !(key in jobs) || key === "inbox") {
                delete due[key];
                delete versions[key];
            } else due[key] = 0;
        }
        arm(delay);
    }

    async function poll() {
        if (document.hidden || controller) return;
        if (formViews.saving) return arm(500);
        const now = Date.now();
        const jobs = schedule();
        const keys = Object.keys(jobs).filter(key => !due[key] || due[key] <= now + 150);
        if (!keys.length) {
            if (Object.keys(jobs).length) arm(Math.max(200, Math.min(...Object.keys(jobs).map(k => due[k])) - now));
            return;
        }
        const id = revision;
        const url = new URL("/live", location.origin);
        url.searchParams.set("section", section);
        url.searchParams.set("parts", keys.join(","));
        if (section === "inbox" || section === "overview") url.searchParams.set("open", groups().join(","));
        for (const key of ["ranking","status","account"]) {
            const value = new URL(location.href).searchParams.get(key);
            if (value) url.searchParams.set(key, value);
        }
        const headers = {"X-Live-Session":token,"X-Live-Revisions":JSON.stringify(versions)};
        if (keys.includes("accounts")) liveAccounts.prepare(headers);
        controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), 8000);
        let stop = false;
        try {
            const response = await fetch(url, {signal:controller.signal, mode:"same-origin",
                redirect:"error", cache:"no-store", headers});
            stop = [401,403,404].includes(response.status);
            if (!response.ok) throw Error();
            const data = response.status === 204 ? {} : await response.json();
            if (id !== revision || document.hidden || formViews.saving) return;
            const current = schedule();
            for (const key of keys) {
                if (!(key in current)) continue;
                const value = data[key];
                // An unchanged response confirms the current reading, including
                // an empty Pending queue. A deferred edit still needs a retry.
                const accepted = !value || apply(key, value) !== false;
                if (accepted && value?.v) versions[key] = value.v;
                const deferred = key === "accounts" && headers["X-Directory-Busy"] && !value;
                due[key] = now + jobs[key] * 1000;
                if (accepted && !deferred) {
                    if (key === "accounts") liveAccounts.checked(headers, now);
                    indicate(key, liveIndicator.checked);
                }
            }
            failures = 0;
            visible = view();
        } catch {
            if (id !== revision || document.hidden) return;
            failures++;
            for (const key of keys) indicate(key, liveIndicator.failed);
            if (keys.includes("traffic")) {
                liveTraffic.stale();
                delete versions.traffic;
                delete versions.upstream;
            }
        } finally {
            clearTimeout(timeout);
            controller = null;
            if (id !== revision) arm(80);
            else if (!stop && failures) {
                // Spread recovery after a common Wi-Fi outage.
                const delay = Math.min(30000, 2500 * 2 ** failures);
                arm(delay * (0.8 + Math.random() * 0.2));
            } else if (!stop) {
                const next = Object.keys(schedule()).map(key => due[key] || 0);
                if (next.length) arm(Math.max(500, Math.min(...next) - Date.now()));
            }
        }
    }

    document.addEventListener("toggle", event => {
        if (event.target.matches("details") && view() !== visible) restart();
    }, true);
    document.addEventListener("visibilitychange", () => restart(false, 80 + Math.random() * 700));
    window.addEventListener("pageshow", e => { if (e.persisted) restart(true); });
    document.addEventListener("lb:saved", () => restart(true));
    document.addEventListener("lb:balances-visible", () => restart());
    visible = view();
    for (const key of Object.keys(schedule())) indicate(key);
    // Spread synchronized page loads over a full interval.
    arm(700 + Math.random() * 4000);
})();
