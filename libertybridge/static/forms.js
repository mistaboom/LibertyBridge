"use strict";

// The server still owns validation, authorization and all policy decisions.
// A plain form submit remains available in browsers without these APIs.
const enhancedForms = Boolean(window.fetch && window.SubmitEvent && "submitter" in SubmitEvent.prototype &&
    window.URLSearchParams && window.AbortController && window.DOMParser);

(() => {
    if (!enhancedForms) return;

    const results = new WeakMap();
    const pending = new WeakMap();
    const toast = document.getElementById("saved-message");
    let timeout;
    let saving = false;

    // A save or a view switch can replace the queue. Don't let another
    // review start against the old rows while we wait for the fresh ones.
    function beginChange(source) {
        saving = true;
        source.setAttribute("aria-busy", "true");
        const waiting = [...document.querySelectorAll(
            "[data-wait-for-save] :is(button, input:not([type=hidden]), select, textarea):enabled"
        )].filter(control => !source.contains(control));
        for (const control of waiting) control.disabled = true;
        return () => {
            for (const control of waiting) control.disabled = false;
            source.removeAttribute("aria-busy");
            saving = false;
        };
    }

    // A link from another page can point straight to a collapsed group.
    function revealGroup() {
        const target = document.getElementById(location.hash.slice(1));
        const group = target?.closest("details[data-remember-open]");
        if (group) group.open = true;
    }
    revealGroup();
    window.addEventListener("hashchange", revealGroup);

    function notify(text) {
        clearTimeout(timeout);
        toast.textContent = text;
        timeout = setTimeout(() => { toast.textContent = ""; }, 4000);
    }

    function clearResult(form) {
        results.get(form)?.remove();
        results.delete(form);
    }

    function feedback(form, title, message, kind, status) {
        clearResult(form);
        const box = resultPanel(title, message, kind);
        const text = box.querySelector("[data-result-text]");
        if (status === 403 || status === 409) {
            const help = document.createElement("a");
            help.href = status === 403 ? "/" : location.href;
            if (status === 409) help.onclick = event => {
                event.preventDefault();
                location.reload();
            };
            help.textContent = status === 403 ? "Return to portal" : "Reload page";
            text.append(" ", help);
        }
        bindResult(box, () => {
            clearResult(form);
            const control = form.matches("a") ? form : form.querySelector("button:not([type=button])");
            control?.focus({preventScroll: true});
        });
        // Wide forms and table rows can reserve a specific place for the shared panel.
        const target = form.dataset.resultTarget && document.getElementById(form.dataset.resultTarget);
        if (target) target.append(box);
        else form.after(box);
        results.set(form, box);
        if (box.getBoundingClientRect().bottom > innerHeight && form.contains(document.activeElement)) {
            box.scrollIntoView({block: "nearest"});
        }
    }

    function showReceipt(html) {
        // Only the server-rendered receipt is shown. It is removed when dismissed.
        const dialog = document.createElement("dialog");
        dialog.className = "receipt";
        dialog.setAttribute("aria-label", "One-time password setup");
        const content = document.createElement("div");
        content.className = "stack";
        content.append(...new DOMParser().parseFromString(html, "text/html").body.children);
        const close = document.createElement("button");
        close.textContent = "Done";
        close.onclick = () => dialog.close();
        dialog.append(content, close);
        dialog.addEventListener("close", () => dialog.remove());
        const discard = () => dialog.remove();
        window.addEventListener("pagehide", discard, {once: true});
        dialog.addEventListener("close", () => window.removeEventListener("pagehide", discard));
        document.body.append(dialog);
        dialog.showModal();
    }

    // A filter may keep focus for the whole shift. Don't let that stop a queue
    // from updating, but leave open reviews, edits and confirmations alone.
    function busy(region) {
        if (!region) return false;
        const active = document.activeElement;
        return region.querySelector("[aria-busy], :active, [data-draft]") ||
            [...region.querySelectorAll(".form-result")].some(result => !result.closest("[hidden]")) ||
            region.querySelector(region.querySelector("[data-table]") ?
                "[data-row]:not([hidden]) [data-expand][aria-expanded=true]" :
                "details[open]:not([data-remember-open])") ||
            (region.contains(active) && !active.hasAttribute("data-poll-focus"));
    }

    // Only a background refresh may return focus to an editable field. Opt in
    // with a stable key within the refreshed region, never with a field value.
    function restorePollFocus(region, previous) {
        const key = previous.dataset.pollFocus;
        const next = region.querySelector(`[data-poll-focus="${CSS.escape(key)}"]`);
        if (!next) return;
        next.focus({preventScroll: true});
        if (previous.selectionStart != null) {
            next.setSelectionRange(previous.selectionStart, previous.selectionEnd);
        }
    }

    // Reading an expanded group doesn't pause polling. Only carry an unsent
    // note across a sibling action if the exact observation is still pending.
    function restoreGroups(previous, current) {
        for (const group of previous.querySelectorAll("details[data-remember-open][open]")) {
            const next = current.querySelector(`details[data-remember-open]#${CSS.escape(group.id)}`);
            if (next) next.open = true;
        }
        for (const note of previous.querySelectorAll("textarea[data-review-note]")) {
            if (!note.value || note.form.hasAttribute("aria-busy")) continue;
            const next = current.querySelector(`textarea[data-review-note="${CSS.escape(note.dataset.reviewNote)}"]`);
            if (next && next.form.elements.token.value === note.form.elements.token.value) {
                next.value = note.value;
                next.closest("details").open = note.closest("details").open;
            }
        }
    }

    // Only replace named regions from a fresh, same-origin GET. Leave drafts in
    // other panels alone and give complex controls a chance to restore their state.
    async function refresh(form, target, signal, {background = false, expected} = {}) {
        const region = form.closest("[data-refresh]");
        const canNavigate = !background && !expected;
        if (form.hasAttribute("data-navigate") || !region || target.pathname !== location.pathname) {
            if (canNavigate) location.assign(target);
            return;
        }
        const poll = {headers: {}};
        if (background) region.dispatchEvent(new CustomEvent("lb:poll", {bubbles: true, detail: poll}));
        const headers = poll.headers;
        const response = await fetch(target, {signal, mode: "same-origin", cache: "no-store", headers});
        if (response.redirected) {
            if (canNavigate) location.assign(response.url);
            return;
        }
        if (!response.ok) throw Error("Refresh failed");
        poll.onSuccess?.();
        if (response.status === 204) return;
        const doc = new DOMParser().parseFromString(await response.text(), "text/html");
        if (expected && !doc.getElementById(region.id)?.querySelector(expected)) return false;
        const switching = form.hasAttribute("data-switch");
        const replacements = region.dataset.refresh.split(" ").map(id => ({
            switching, background,
            previous: document.getElementById(id), current: doc.getElementById(id)
        }));
        // A newer save can finish before an older background response arrives.
        if (background && (!region.isConnected || saving || document.hidden ||
            replacements.some(({previous}) => busy(previous)))) return;
        if (doc.querySelector("[name=csrf]")?.value !== document.querySelector("[name=csrf]")?.value ||
            replacements.some(({previous, current}) => !previous || !current)) {
            // A changed session or agreement can replace the dashboard itself.
            if (canNavigate) location.assign(target);
            return;
        }

        const anchor = form.closest("[id]") || region;
        const top = anchor.getBoundingClientRect().top;
        const hadFocus = form.contains(document.activeElement);
        const scroll = window.scrollY;
        for (const detail of replacements) {
            const {previous, current} = detail;
            if (background && previous.isEqualNode(current)) continue;
            const before = new CustomEvent("lb:before-update", {detail, cancelable: true});
            if (!previous.dispatchEvent(before)) continue;
            if (previous.matches("details[open]")) current.open = true;
            restoreGroups(previous, current);
            const focused = background && previous.contains(document.activeElement) && document.activeElement;
            previous.replaceWith(current);
            document.dispatchEvent(new CustomEvent("lb:updated", {detail}));
            if (focused) restorePollFocus(current, focused);
        }
        if (background) {
            if (window.scrollY !== scroll) window.scrollTo(0, scroll);
            return;
        }
        if (switching) history.replaceState(null, "", target);
        document.querySelector("[data-saved-banner]")?.remove();
        if (form.isConnected && form.hasAttribute("data-reset-on-save")) form.reset();
        const updated = document.getElementById(anchor.id);
        if (updated?.getClientRects().length) {
            window.scrollBy(0, updated.getBoundingClientRect().top - top);
            if (hadFocus && !form.isConnected && document.activeElement === document.body) {
                const control = updated.querySelector("summary, button:enabled:not([hidden])");
                control?.focus({preventScroll: true});
            }
        } else if (window.scrollY !== scroll) {
            // A reviewed row can leave the filter entirely. WebKit may reset
            // the viewport to the top while swapping in the new directory.
            window.scrollTo(0, scroll);
        }
        return true;
    }

    // A newly verified browser can join an existing device while the dashboard is open.
    document.addEventListener("lb:refresh", event => {
        const region = event.target.closest("[data-refresh]");
        if (!region || region.querySelector("details[open]:not([data-remember-open])")) return;
        refresh(region, new URL(location.href), undefined, {background: true}).catch(() => {});
    });

    // Poll only named regions. Recheck for drafts when the response arrives.
    const interval = document.querySelector("[data-poll]")?.dataset.poll;
    if (interval !== undefined) {
        refreshViews.watch(Number(interval) || 15000, async signal => {
            const region = document.querySelector("[data-poll]");
            if (saving || !region || busy(region)) return;
            await refresh(region, new URL(location.href), signal, {background: true});
        });
    }

    document.addEventListener("toggle", event => {
        if (event.target.matches("details:not([open])")) clearPasswords(event.target);
    }, true);

    document.addEventListener("click", event => {
        const cancel = event.target.closest("a[data-cancel-review]");
        if (!cancel) return;
        event.preventDefault();
        const panel = cancel.closest("details");
        const form = panel.querySelector("form");
        clearResult(form);
        form.reset();
        panel.open = false;
        panel.querySelector("summary").focus();
    });

    function edited(event) {
        const form = event.target.form;
        if (!form) return;
        clearResult(form);
    }
    document.addEventListener("input", edited);
    document.addEventListener("change", edited);
    document.addEventListener("reset", event => clearResult(event.target));

    document.addEventListener("submit", async event => {
        const form = event.target;
        // Controls named action and method can shadow the form's DOM properties.
        const path = form.getAttribute("action");
        if (event.defaultPrevented || form.getAttribute("method") !== "post" || form.target ||
            !path || new URL(path, location.href).origin !== location.origin || path === "/logout" ||
            (path === "/admin/setup" && !window.HTMLDialogElement)) return;
        event.preventDefault();
        if (pending.has(form)) return;
        if (saving) {
            feedback(form, "Please wait", "Another change is still saving.", "error");
            return;
        }
        const body = new URLSearchParams(new FormData(form));
        clearPasswords(form);
        if (event.submitter?.name) body.append(event.submitter.name, event.submitter.value);
        const controller = new AbortController();
        const {signal} = controller;
        const timer = setTimeout(() => controller.abort("timeout"), 60000);
        const finish = beginChange(form);
        pending.set(form, controller);
        clearResult(form);
        let saved = false;
        try {
            const response = await fetch(path, {
                method: "POST", mode: "same-origin", redirect: "error", signal, body,
                headers: {Accept: "application/json"}
            });
            const result = await response.json();
            if (!form.isConnected || signal.aborted) return;
            if (!response.ok) {
                feedback(form, "Check this request", result.message, "error", response.status);
            } else {
                const target = new URL(result.location, location.href);
                if (!result.location || target.origin !== location.origin) throw Error("Invalid destination");
                saved = true;
                if (result.receipt) showReceipt(result.receipt);
                await refresh(form, target, signal);
                if (!result.receipt && target.pathname === location.pathname) {
                    notify(form.dataset.saved || "Changes saved");
                }
            }
        } catch {
            if (!form.isConnected || (signal.aborted && signal.reason !== "timeout")) return;
            // A dropped reply can hide a committed change. Check the exact
            // record once with a GET. Never replay the submission or discard
            // the form if the requested state cannot be verified.
            const status = event.submitter?.dataset.confirmStatus;
            if (status && !signal.aborted) {
                const id = CSS.escape(body.get("id"));
                const expected = `[data-row][data-id="${id}"][data-status="${CSS.escape(status)}"]`;
                const confirmed = await refresh(form, new URL(location.href), signal, {expected})
                    .catch(() => false);
                if (confirmed) {
                    notify(event.submitter.dataset.confirmed);
                    return;
                }
            }
            // A long-running operation can resume its own read-only status checks.
            if (saved && !form.dispatchEvent(new CustomEvent("lb:refresh-error", {
                bubbles: true, cancelable: true
            }))) return;
            feedback(form, saved ? "Saved" : "Couldn’t confirm this request",
                "Reload the page to check the latest state before submitting again.", "error", 409);
        } finally {
            clearTimeout(timer);
            pending.delete(form);
            finish();
        }
    });

    document.addEventListener("click", async event => {
        const link = event.target.closest("a[data-switch]");
        if (!link || event.defaultPrevented || event.button !== 0 || event.metaKey ||
            event.ctrlKey || event.shiftKey || event.altKey) return;
        event.preventDefault();
        if (saving) return;
        const finish = beginChange(link);
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 12000);
        try {
            await refresh(link, new URL(link.href), controller.signal);
        } catch {
            notify("Couldn’t load this view. Try again.");
        } finally {
            clearTimeout(timer);
            finish();
        }
    });

    const statusLink = document.querySelector("[data-check-status]");
    statusLink?.addEventListener("click", async event => {
        if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
        event.preventDefault();
        if (statusLink.getAttribute("aria-busy")) return;
        clearResult(statusLink);
        statusLink.setAttribute("aria-busy", "true");
        try {
            const response = await fetch(statusLink.href, {mode: "same-origin", cache: "no-store"});
            if (!response.ok) throw Error();
            const page = new DOMParser().parseFromString(await response.text(), "text/html");
            if (page.querySelector("[data-check-status]")) notify("Still waiting for approval");
            else location.assign(response.url);
        } catch {
            feedback(statusLink, "Status unavailable", "Check your connection and try again.", "error");
        } finally {
            statusLink.removeAttribute("aria-busy");
        }
    });
})();
