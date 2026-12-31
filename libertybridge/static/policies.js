"use strict";

// Fetch only server-rendered results. Saved changes still use forms.js, and
// every check is a normal POST if the browser lacks these APIs.
(() => {
    if (!enhancedForms) return;

    const bound = new WeakSet();
    function setupCheck(form) {
        if (bound.has(form)) return;
        bound.add(form);
        const preview = form.querySelector("[data-policy-preview]");
        const output = preview || document.getElementById("policy-test-results");
        const initial = output.cloneNode(true);
        const {rule, minimum} = form.elements;
        let timer, request;
        function cancel() {
            clearTimeout(timer);
            request?.abort();
            request = null;
            output.removeAttribute("aria-busy");
        }
        async function check(action, retries = 0) {
            cancel();
            if (!form.isConnected) return;
            const controller = new AbortController();
            request = controller;
            const {signal} = controller;
            const body = new URLSearchParams(new FormData(form));
            body.set("action", action);
            output.setAttribute("aria-busy", "true");
            const timeout = setTimeout(() => controller.abort("timeout"), 20000);
            try {
                const response = await fetch(form.getAttribute("action"), {
                    method: "POST", body, signal, mode: "same-origin", redirect: "error",
                    headers: preview ? {"X-Policy-Preview": "1"} : {}
                });
                const page = new DOMParser().parseFromString(await response.text(), "text/html");
                if (request !== controller || signal.aborted || !form.isConnected) return;
                const result = page.querySelector(preview ? "[data-policy-coverage]" : "#policy-test-results");
                if (!result) throw Error("Missing result");
                if (preview) output.replaceChildren(result);
                else output.replaceChildren(...result.childNodes);
                // Only an explicit Check lists can queue a new download.
                // Recheck local copies briefly while the updater is working.
                if (retries && output.querySelector("[data-pending]")) {
                    timer = setTimeout(() => check("preview", retries - 1), 2500);
                }
            } catch {
                if (request !== controller || !form.isConnected) return;
                const box = resultPanel("Check unavailable", "Try again or reload to check your session.");
                output.replaceChildren(box);
            } finally {
                clearTimeout(timeout);
                if (request === controller) {
                    request = null;
                    output.removeAttribute("aria-busy");
                }
            }
            const error = output.querySelector(".form-result");
            if (error) {
                // Several open policy rows can report invalid lists at once.
                error.removeAttribute("id");
                bindResult(error, () => error.remove());
            }
        }
        if (minimum) requireWhen(rule, "minimum", minimum);
        form.addEventListener("input", event => {
            if (["name", "enabled"].includes(event.target.name)) return;
            // Threshold edits only need a new coverage check to clear a
            // validation error or supersede an in-flight response.
            if (event.target.name === "threshold_kib" && !request && !output.querySelector(".form-result")) return;
            cancel();
            if (!preview) {
                output.replaceChildren();
                return;
            }
            output.textContent = "Checking local lists…";
            timer = setTimeout(() => check("preview"), 450);
        });
        form.addEventListener("submit", event => {
            if (preview && event.submitter?.value !== "fetch") return;
            event.preventDefault();
            if (preview) check("fetch", 6);
            else check("test");
        });
        form.addEventListener("reset", () => {
            cancel();
            output.replaceChildren(...initial.cloneNode(true).childNodes);
        });
        return cancel;
    }
    const cancelTest = setupCheck(document.querySelector("[data-policy-test]"));
    document.querySelectorAll("#new-policy [data-policy-editor]").forEach(setupCheck);
    // Cloning coverage results can be expensive. Only do it for editors
    // the operator actually opens, including a retry opened by the server.
    document.addEventListener("lb:row", event => {
        event.target.querySelectorAll("[data-policy-editor]").forEach(setupCheck);
    });
    document.addEventListener("lb:updated", event => {
        if (event.detail.current.id !== "policy-directory") return;
        cancelTest();
        document.getElementById("policy-test-results").replaceChildren();
    });
})();
