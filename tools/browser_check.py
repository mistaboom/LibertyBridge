"""Optional Playwright test against a temporary loopback-only copy of the portal."""

import os
import secrets
import socket
import tempfile
import threading
import time
import zipfile
from ipaddress import ip_network
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import uvicorn
from playwright.sync_api import sync_playwright

from libertybridge import (
    admins,
    inbox,
    policies,
    policy_events,
    policy_index,
    recent_usage,
    reset_requests,
    samples,
    state,
    updates,
    upstream,
    web,
)
from tools.browser_layout import check_layout

LAB_NETWORK = ip_network("10.0.0.0/24")


def login(page, username, password):
    form = page.locator('form[action="/login"]')
    form.locator("[name=username]").fill(username)
    form.locator("[name=password]").fill(password)
    form.get_by_role("button", name="Sign in").click()
    page.wait_for_url("**/dashboard")


def live_part(url, part):
    path = urlsplit(url)
    return path.path == "/live" and part in parse_qs(path.query).get("parts", [""])[0].split(",")


def check_live_indicator(page):
    assert not page.locator(".page-heading .live-indicator").count()
    marker = page.locator("#cycle-title > .live-indicator")
    assert marker.is_visible()
    assert marker.evaluate("""icon => {
        const title = icon.parentElement;
        const arrow = icon.querySelector("path");
        for (const turn of arrow.getAnimations()) turn.cancel();
        const idle = icon.querySelector("svg").getAnimations().length === 1 &&
            arrow.getAnimations().length === 0;
        liveIndicator.checked(title);
        const turns = arrow.getAnimations();
        liveIndicator.failed(title);
        const stale = icon.title.includes("delayed") && icon.classList.contains("stale") &&
            !arrow.getAnimations().length;
        liveIndicator.checked(title);
        return idle && turns.length === 1 && stale && !icon.classList.contains("stale");
    }""")
    page.emulate_media(reduced_motion="reduce")
    assert marker.evaluate("""icon => {
        liveIndicator.checked(icon.parentElement);
        return !icon.getAnimations({subtree: true}).length;
    }""")
    page.emulate_media(reduced_motion="no-preference")


def check_usage_polling(page):
    """Keep the balance current without requesting a closed card's contents."""
    view = page.context.browser.new_page(
        storage_state=page.context.storage_state(), viewport={"width": 320, "height": 740}
    )
    view.set_default_timeout(5000)
    view.clock.install()
    view.goto(page.url)
    marker = view.locator("#usage-stats > summary .live-indicator")
    for index, opened in enumerate((False, True, False)):
        if index:
            view.locator("#usage-stats > summary").click()
        marker.wait_for(state="visible" if opened else "hidden")
        with view.expect_response(lambda r: live_part(r.url, "usage")) as poll:
            view.clock.fast_forward(12000)
        response = poll.value
        assert response.status in (200, 204) and live_part(response.url, "stats") == opened
        assert not live_part(response.url, "daily")
        response.finished()
    view.locator("#usage-controls > summary").click()
    draft = view.locator("#daily-budget [name=reset_time]")
    draft.fill("23:58")
    with state.database(write=True) as db:
        previous = db.execute("SELECT mode FROM traffic_state").fetchone()[0]
        db.execute("UPDATE traffic_state SET mode='block'")
    try:
        with view.expect_response(lambda r: live_part(r.url, "daily")):
            view.clock.fast_forward(12000)
        view.locator("#usage-notice").filter(has_text="Internet access is off").wait_for()
        assert not view.locator("#usage-controls .live-indicator").count()
        assert draft.input_value() == "23:58" and draft.evaluate(
            "el => el === document.activeElement"
        )
    finally:
        with state.database(write=True) as db:
            db.execute("UPDATE traffic_state SET mode=?", (previous,))
    check_live_recovery(view)
    view.close()


def check_live_recovery(view):
    """A sleeping dashboard resumes safely and stops if its session is gone."""
    calls = []
    view.on("request", lambda r: calls.append(1) if live_part(r.url, "usage") else None)

    def visibility(hidden):
        view.evaluate(
            """hidden => {
                Object.defineProperty(document, 'hidden', {configurable:true, value:hidden});
                document.dispatchEvent(new Event('visibilitychange'));
            }""",
            hidden,
        )

    def next_status():
        with view.expect_response(lambda r: live_part(r.url, "usage")) as response:
            view.clock.fast_forward(15000)
        return response.value.status

    visibility(True)
    view.clock.fast_forward(95000)
    assert not calls
    view.route("**/live?*", lambda route: route.fulfill(status=503, body=""), times=1)
    visibility(False)
    assert next_status() == 503
    stale = view.locator("#balance-title .live-indicator.stale")
    stale.wait_for()
    assert next_status() in (200, 204)
    view.locator("#balance-title .live-indicator:not(.stale)").wait_for()
    view.context.clear_cookies()
    assert next_status() == 403
    stale.wait_for()
    count = len(calls)
    view.clock.fast_forward(75000)
    assert len(calls) == count


def check_cards(page, *, stacked=False):
    """Side-by-side cards share both edges. Stacked cards keep their own heights."""
    groups = page.locator(".grid").evaluate_all("""grids => grids.map(grid =>
        [...grid.querySelectorAll(':scope > .panel, :scope > .service')].map(card => {
            const {left, right, top, bottom} = card.getBoundingClientRect();
            return {left, right, top, bottom};
        })
    ).filter(cards => cards.length > 1)""")
    assert groups
    for cards in groups:
        for left, right in zip(cards, cards[1:]):
            if stacked:
                assert left["bottom"] < right["top"] and left["left"] == right["left"]
                assert left["right"] == right["right"]
            elif left["left"] < right["left"]:
                assert left["right"] < right["left"]
                assert left["top"] == right["top"] and left["bottom"] == right["bottom"], cards
        if not stacked:
            assert cards[0]["left"] < cards[1]["left"]
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")


def check_feedback(alert):
    """Feedback should fit its content and stay inside the surrounding panel."""
    alert.wait_for()
    assert alert.evaluate("""box => {
        const style = getComputedStyle(box);
        const content = Math.max(...Array.from(box.children, child => child.offsetHeight));
        const padding = parseFloat(style.paddingTop) + parseFloat(style.paddingBottom);
        return Math.abs(box.clientHeight - content - padding) < 2 &&
            box.getBoundingClientRect().bottom <= box.closest('.panel').getBoundingClientRect().bottom;
    }""")


def check_manual_device_form(page):
    page.locator("#devices > summary").click()
    editor = page.locator("#add-device")
    editor.locator("summary").click()
    editor.get_by_label("Device name").fill("Console")
    editor.get_by_label("Hardware MAC address").fill("02:00:5E:00:53:AB")
    editor.get_by_role("button", name="Add device").click()
    error = editor.locator("[role=alert]")
    check_feedback(error)
    assert "built-in hardware MAC" in error.inner_text()
    assert editor.get_by_label("Device name").input_value() == "Console"
    assert editor.get_by_label("Hardware MAC address").input_value() == "02:00:5E:00:53:AB"
    editor.get_by_label("Hardware MAC address").fill("00:00:5E:00:53:AB")
    error.wait_for(state="hidden")
    check_layout(page)
    editor.locator("summary").click()
    page.locator("#devices > summary").click()


def check_personal_chart(page, legend):
    assert page.locator(".pace-plot").is_visible()
    assert page.locator(".pace-dates span").first.is_visible()
    assert page.locator(".pace-dates span").last.is_visible()
    assert legend in page.locator(".pace-key").inner_text()
    line = page.locator(".pace-plan")
    assert [float(line.get_attribute(attr)) for attr in ("x1", "y1", "x2", "y2")] == [
        0,
        100,
        100,
        0,
    ]
    assert not page.locator(".pace-foot").count()
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")


def open_administration(page):
    page.wait_for_url("**/dashboard")
    page.get_by_text("Total usage", exact=False).wait_for()
    page.get_by_text("Unlimited", exact=True).wait_for()
    assert not page.locator("#usage-stats[open]").count()
    assert not page.locator("#usage-stats .live-indicator").is_visible()
    page.locator("#usage-stats > summary").click()
    page.locator("#usage-stats > summary .live-indicator").wait_for()
    check_personal_chart(page, "Standard allowance")
    page.locator('header a[href="/admin"]').click()
    page.wait_for_url("**/admin")
    page.get_by_role("heading", name="Overview").wait_for()


def correct_typed_signature(page, path, full_name, fields=None):
    form = page.locator(f'form[action="{path}"]')
    for key, value in (fields or {}).items():
        form.locator(f"[name={key}]").fill(value)
    consent = form.locator("[name=agree]")
    consent.check()
    typed = form.locator("[name=typed]")
    submit = form.locator("button:not([type=button])")
    original = page.url
    alert = form.locator("#signature-error.form-result[role=alert]")
    submit.click()
    alert.wait_for()
    assert full_name in alert.inner_text()
    typed.fill(full_name + "x")
    submit.click()
    alert.wait_for()
    assert page.url == original
    assert typed.evaluate("el => el === document.activeElement")
    assert typed.get_attribute("aria-invalid") == "true" and full_name in alert.inner_text()
    assert typed.input_value() == full_name + "x" and consent.is_checked()
    for key, value in (fields or {}).items():
        assert form.locator(f"[name={key}]").input_value() == value
    alert.get_by_role("button", name="Dismiss message").click()
    alert.wait_for(state="hidden")
    assert typed.evaluate("el => el === document.activeElement")
    assert typed.input_value() == full_name + "x" and consent.is_checked()
    submit.click()
    alert.wait_for()
    typed.fill(full_name)
    alert.wait_for(state="hidden")
    assert typed.get_attribute("aria-invalid") != "true"
    with page.expect_response(
        lambda r: r.url.endswith(path) and r.request.method == "POST"
    ) as sent:
        submit.click()
    assert sent.value.status == 200 and sent.value.request.resource_type == "fetch"
    page.wait_for_url("**/dashboard")


def exercise_overview(page):
    check_live_indicator(page)
    assert page.locator(".admin-nav a[aria-current]").inner_text().strip() == "Overview"
    assert page.locator(".admin-page h2").all_text_contents() == [
        "Billing cycle usage",
        "Crew usage ranking",
        "Live traffic this cycle",
    ]
    # Near the two-column breakpoint, some metric labels take a second line.
    page.set_viewport_size({"width": 750, "height": 900})
    page.locator(".menu-toggle").click()
    assert page.locator(".admin-nav").is_visible()
    for group in page.locator(".stats").all():
        values = group.locator(".number, strong").evaluate_all(
            "items => items.map(item => item.getBoundingClientRect().top)"
        )
        assert len(values) > 1 and max(values) - min(values) < 1, values
    page.set_viewport_size({"width": 1340, "height": 880})
    chart = page.locator(".pace-plot")
    tooltip = page.locator(".pace-tip")
    assert page.locator(".pace").get_attribute("data-source") == "recorded"
    if page.locator(".pace-plot[tabindex]").count():
        chart.hover()
        assert tooltip.is_visible()
        chart.press("Home")
        assert chart.get_attribute("aria-valuenow") == "0"
        chart.press("ArrowRight")
        assert chart.get_attribute("aria-valuenow") == "1"
        chart.press("Escape")
        assert not tooltip.is_visible()
        page.set_viewport_size({"width": 390, "height": 844})
        chart.tap()
        assert "Even pace" in tooltip.inner_text()
    page.get_by_text("Daily figures").click()
    assert page.locator(".pace-foot table").is_visible()
    assert page.get_by_role("columnheader", name="Difference").is_visible()
    assert not page.locator("#crew-preview").count()
    check_layout(page)
    page.set_viewport_size({"width": 1340, "height": 880})
    print("PASS  Administration navigation, recorded totals, keyboard and touch chart")


def check_upstream_header(page):
    """The connection belongs with the brand on both header layouts."""
    for width in (320, 355, 390, 768, 1024, 1340):
        page.set_viewport_size({"width": width, "height": 844})
        assert page.locator("header .ship").is_visible() == (width > 1000)
        assert page.locator("#traffic-control .upstream-link").count() == 0
        assert page.locator("header").evaluate("""header => {
            const box = name => header.querySelector(name).getBoundingClientRect();
            const brand = box(".brand"), ship = box(".ship"), label = box("#upstream-label");
            const center = box => (box.top + box.bottom) / 2;
            const picker = box(".mode-picker"), button = box(".admin-controls .button");
            return (ship.width ? ship : brand).right <= label.left &&
                Math.abs(center(brand) - center(label)) < 2 &&
                (picker.right > button.left || Math.abs(center(picker) - center(button)) < 2) &&
                getComputedStyle(header.querySelector("#upstream-label")).borderLeftWidth !== "0px";
        }"""), width


def exercise_updates(page, password):
    # This test never contacts a release server or queues real maintenance.
    now = int(time.time())
    outage = upstream.Incident(now - 150, now, 31, "unreachable", "network", {"network": 31})
    report = dict(
        uploaded=11_510_010,
        downloaded=981_504,
        potential=8_000_000,
        applied=3_000_000,
        seconds=24,
        polls=8,
        infrastructure_polls=1,
        legacy_polls=2,
        legacy_potential=1_200_000,
    )
    report["rows"] = [dict(full_name="Robin Example", username="robin-test", **report)]
    with (
        patch.object(updates, "status", return_value=updates.snapshot("idle")) as status,
        patch.object(updates, "request") as request,
        # Keep the synthetic meter healthy while two independent refresh timers run.
        patch.object(web.traffic, "STALE", 120),
        patch("libertybridge.outage_usage.compare", return_value=(report, {outage.first: report})),
        patch(
            "libertybridge.recent_usage.rates",
            return_value=[(now - i - 300, now - i, 0.2, 1.2) for i in range(86100, -1, -300)],
        ),
        patch(
            "libertybridge.outage_usage.rates",
            return_value=[
                (now - i - 3, now - i, 0.1, 0 if i < 150 else 1.5) for i in range(174, 0, -3)
            ],
        ),
        patch.object(
            upstream,
            "read",
            return_value=upstream.Report(
                now,
                now - 155,
                5,
                "unreachable",
                "network",
                (outage,),
                now - 170,
                {"network": 31, "ok": 4},
                tuple((now - i, "network" if i <= 150 else "ok") for i in range(170, -1, -5)),
                online_seconds=15,
                offline_seconds=150,
            ),
        ) as checks,
    ):
        with state.database(write=True) as db:
            db.execute("UPDATE traffic_state SET capture=?,controller=?", (int(time.time()),) * 2)
        page.locator(".admin-nav").get_by_role("link", name="Status").click()
        page.wait_for_url("**/admin/status")
        assert not page.locator(".page-heading .live-indicator").count()
        assert page.locator(".admin-page h2").all_text_contents() == [
            "Software updates",
            "Appliance health",
            "Upstream connectivity",
            "Logs",
        ]
        check_upstream_header(page)
        page.set_viewport_size({"width": 390, "height": 844})
        page.locator(".upstream-link").click()
        page.locator("#upstream-report").wait_for()
        assert "9.09% online · 24 h" in page.locator("#connection-details summary").inner_text()
        assert not page.locator("#connection-history").evaluate("el => el.open")
        day = page.locator('[data-range="day"]')
        assert day.is_visible()
        assert day.locator("rect[data-time]").count() == 288
        assert day.locator(".connection-marker").count() == 1
        assert not page.locator(".connection-checks").is_visible()
        daily = day.locator(".connection-rates")
        daily.tap()
        assert "1.200 MB/s" in daily.get_attribute("aria-valuetext")
        page.get_by_role("radio", name="3 min").check()
        assert not day.is_visible()
        assert page.locator(".connection-checks text").count() == 31
        chart = page.locator('[data-range="live"] .connection-rates')
        assert chart.is_visible()
        chart.press("Home")
        assert "1.500 MB/s" in chart.get_attribute("aria-valuetext")
        chart.press("End")
        assert "0.000 MB/s" in chart.get_attribute("aria-valuetext")
        chart.press("Escape")
        assert not chart.locator(".connection-tip").is_visible()
        page.locator("#exposure-total summary").click()
        assert "8.00 MB projected · 3.00 MB applied" in page.locator("#exposure-total").inner_text()
        assert "1.20 MB earlier" in page.locator("#exposure-total").inner_text()
        assert (
            "Infrastructure downloads excluded 1 interval"
            in page.locator("#exposure-total").inner_text()
        )
        settings = page.locator("#credit-settings")
        settings.locator("summary").click()
        selection = settings.get_by_role("combobox")
        assert selection.input_value() == "observe"
        selection.select_option("auto")
        draft = selection.element_handle()
        page.locator("#connection-history > summary").click()
        incident = page.locator("#connection-history .connection-incident")
        incident.locator(":scope > summary").click()
        assert "31 failed checks" in incident.inner_text()
        assert not incident.get_by_role("rowheader").is_visible()
        incident.get_by_text("By crew account", exact=True).click()
        assert incident.get_by_role("rowheader").is_visible()
        check_layout(page)
        # A changing advisory label must keep the mode control and disclosure intact.
        picker = page.locator(".mode-picker").element_handle()
        page.set_viewport_size({"width": 355, "height": 844})
        top = page.locator("header").bounding_box()
        checks.return_value = upstream.Report(now, now, 5, "online", "ok", (outage,))
        page.locator("#upstream-label[data-state=online]").wait_for(timeout=15000)
        assert page.locator("header").bounding_box() == top
        assert picker.evaluate("el => el.isConnected")
        assert page.locator("#upstream[open] [data-state=online]").is_visible()
        assert page.locator("#upstream-report details[open] table:visible").count() == 2
        assert incident.locator("summary:focus").count() == 1
        assert draft.evaluate("el => el.isConnected") and selection.input_value() == "auto"
        password_field = settings.locator("[name=password]")
        submit = settings.get_by_role("button", name="Save credit settings")
        password_field.fill(secrets.token_urlsafe())
        submit.click()
        check_feedback(settings.locator("[role=alert]"))
        assert selection.input_value() == "auto" and not password_field.input_value()
        assert page.locator("#credit-mode").inner_text() == "Observation only"
        password_field.fill(password)
        submit.click()
        page.locator("#credit-mode", has_text="Automatic outage credits").wait_for()
        assert selection.input_value() == "auto" and not password_field.input_value()
        assert "3.00 MB" in page.locator("#exposure-total summary").inner_text()
        assert incident.get_by_role("rowheader").is_visible()
        assert chart.is_visible()
        chart.press("Home")
        assert "1.500 MB/s" in chart.get_attribute("aria-valuetext")
        selection.select_option("observe")
        password_field.fill(password)
        submit.click()
        page.locator("#credit-mode", has_text="Observation only").wait_for()
        page.get_by_role("radio", name="24 h").check()
        assert day.is_visible()
        page.set_viewport_size({"width": 1340, "height": 880})
        page.locator(".admin-nav").get_by_role("link", name="Status").click()
        page.wait_for_url("**/admin/status")
        page.get_by_text("Logs", exact=True).click()
        panel = page.locator("#software-updates")
        panel.locator(":scope > summary").click()
        check_layout(page)

        # A live GET can arrive before the click. Only a submitted request
        # should put this isolated updater into the checking phase.
        def checking(action):
            assert action == "check"
            status.return_value = updates.snapshot("checking", "Checking for updates…")

        request.side_effect = checking
        panel.get_by_role("button", name="Check for updates").click()
        panel.locator("[data-update-progress]").wait_for()
        request.assert_called_once_with("check")
        status.return_value = updates.snapshot("available", version="1.2.3", size=2_000_000)
        page.set_viewport_size({"width": 390, "height": 844})
        ready = panel.locator("[name=confirm]")
        ready.check()
        field = panel.locator("[name=password]")
        field.fill(secrets.token_urlsafe())
        install = panel.get_by_role("button", name="Install update")
        install.click()
        check_feedback(panel.locator("[role=alert]"))
        assert not field.input_value(), "The confirmation must be cleared after a failed check"
        assert ready.is_checked() and page.evaluate(
            "document.documentElement.scrollWidth <= innerWidth"
        )
        request.assert_called_once_with("check")

        def started(*args):
            status.return_value = updates.snapshot("installing", version="1.2.3")

        def miss_read(path, *, times=1, part=None):
            def matches(url):
                return path in url and (not part or live_part(url, part))

            page.route(
                matches if part else "**" + path + "*",
                lambda route: route.abort("connectionreset"),
                times=times,
            )
            return page.expect_event(
                "requestfailed", lambda req: req.method == "GET" and matches(req.url), timeout=15000
            )

        submissions = 0

        def count_posts(req):
            nonlocal submissions
            if req.method == "POST":
                submissions += 1

        request.side_effect = started
        field.fill(password)
        page.on("request", count_posts)
        # The restart can race the first refresh after the accepted installation.
        # Keep the update endpoint offline until the slower mode poll also misses.
        with (
            miss_read("/admin/status?updates=1"),
            miss_read("/admin/update-status", times=None),
            miss_read("/live", part="traffic"),
        ):
            install.click()
        restarting = panel.get_by_text("The portal is restarting")
        restarting.wait_for()
        header = page.locator("#traffic-control [data-stale]")
        header.get_by_text("Portal restarting…").wait_for()
        assert page.locator("header #upstream-label").inner_text() == "Unknown"
        assert "Internet mode unconfirmed" not in header.inner_text()
        assert "Update failed" not in page.locator("body").inner_text()
        request.assert_called_with("install", "1.2.3", "monitor")
        verified = "Installed version 1.2.3. Portal and internet mode verified."
        status.return_value = updates.snapshot("installed", verified, version="1.2.3")
        page.unroute("**/admin/update-status*")
        panel.get_by_text(verified, exact=True).wait_for()
        page.remove_listener("request", count_posts)
        assert submissions == 1 and request.call_count == 2
        assert not restarting.is_visible()
        assert not header.get_by_text("Portal restarting…").is_visible()
        assert "Update failed" not in page.locator("body").inner_text()

        # A separate installation really does fail. Only its server result
        # should display the error panel, even when joining it mid-install.
        status.return_value = updates.snapshot("installing", version="1.2.4")
        page.reload()
        panel.locator("[data-update-progress]").wait_for()
        status.return_value = updates.snapshot("failed", "Simulated interruption.")
        alert = panel.locator("[role=alert]")
        check_feedback(alert)
        message = alert.inner_text()
        assert "Update failed" in message and "Simulated interruption." in message
        assert request.call_count == 2 and not panel.locator("[name=password]").count()
        assert page.url.endswith("/admin/status")
        page.set_viewport_size({"width": 1340, "height": 880})
    print("PASS  Admin update check, confirmation, restart recovery and verified failure feedback")


def check_url_lines(urls):
    """Long URLs stay on separate rows and scroll inside the field."""
    assert urls.get_attribute("wrap") == "off"
    assert urls.evaluate("""field => {
        const style = getComputedStyle(field);
        const visible = style.whiteSpace === "pre" && field.scrollHeight <= field.clientHeight;
        field.scrollLeft = field.scrollWidth;
        const scrolled = field.scrollLeft > 0;
        field.scrollLeft = 0;
        return visible && scrolled;
    }""")


def check_policy_edit(page, source):
    row = page.locator('tbody[data-name="Example policy"]')
    row.locator("[data-expand]").click()
    threshold = row.locator("[name=threshold_kib]")
    assert threshold.input_value() == "32"
    threshold.fill("48")
    row.locator("[name=rule]").select_option("any")
    row.locator("[name=urls]").fill(source)
    row.get_by_role("button", name="Save changes").click()
    row.locator(".policy-lists").filter(has_text="2").wait_for()
    assert threshold.input_value() == "48"
    assert row.locator("[name=urls]").input_value() == source

    # Verify the saved values in a separate, script-free session and exercise
    # a server-side retry without requesting any external list downloads.
    basic = page.context.browser.new_page(
        java_script_enabled=False,
        storage_state=page.context.storage_state(),
        viewport={"width": 390, "height": 844},
    )
    basic.set_default_timeout(5000)
    basic.goto(page.url)
    basic.locator("#domain-alerts > summary").click()
    fallback = basic.locator('tbody[data-name="Example policy"]')
    urls = fallback.locator("[name=urls]")
    assert urls.input_value() == source
    assert fallback.locator("[name=threshold_kib]").input_value() == "48"
    duplicate = source + "\n" + source
    urls.fill(duplicate)
    fallback.locator("[name=threshold_kib]").fill("50")
    fallback.get_by_role("button", name="Save changes").click()
    check_feedback(fallback.locator("[role=alert]"))
    assert urls.input_value() == duplicate
    check_url_lines(urls)
    assert fallback.locator("[name=threshold_kib]").input_value() == "50"
    check_layout(basic)
    basic.locator("#policy-test > summary").click()
    basic.locator("#policy-test [name=domain]").fill("cdn.example.org")
    basic.get_by_role("button", name="Test domain").click()
    basic.locator("#policy-test-results").get_by_text("Match", exact=True).wait_for()
    assert basic.locator("#policy-test [name=domain]").input_value() == "cdn.example.org"
    basic.close()


def exercise_policies(page):
    page.set_viewport_size({"width": 320, "height": 740})
    assert not page.locator(".pending-banner").count()
    assert not page.locator("#policy-catalog, #alert-details, [name^=known_]").count()
    assert not page.locator("#domain-alerts[open]").count()
    page.locator("#domain-alerts > summary").click()
    existing = page.locator("tbody[data-name=Adult]")
    existing.locator("[data-expand]").click()
    urls = existing.locator("[name=urls]")
    sources = urls.input_value().splitlines()
    assert len(sources) == 2 and all(url.startswith("https://") for url in sources)
    check_url_lines(urls)
    rule = existing.locator("[name=rule]")
    original = rule.input_value()
    rule.select_option("minimum")
    check_layout(page)
    rule.select_option(original)
    name = existing.locator("[name=name]")
    name.fill("Unsaved edit")
    page.locator("[data-query]").fill("No such policy")
    assert page.locator("[data-empty]").is_visible()
    assert page.locator("[data-drafts]").is_visible()
    page.locator("[data-reset]").click()
    assert page.locator(".table-summary [role=status]:focus").is_visible()
    assert name.input_value() == "Unsaved edit"
    assert page.locator(".page-heading h1").inner_text() == "Domain alerts"
    assert page.locator(".admin-page h2").all_text_contents() == [
        "Test a domain",
        "Domain policies",
    ]
    assert not page.locator("#warning-settings, #alert-history").count()
    editor = page.locator(".page-heading #new-policy")
    editor.locator("summary").click()
    editor.locator("[name=name]").fill("Example policy")
    threshold = editor.locator("[name=threshold_kib]")
    assert threshold.input_value() == "64"
    for invalid in ("", "0", "1.5", "1048577"):
        threshold.fill(invalid)
        assert not threshold.evaluate("field => field.validity.valid")
    threshold.fill("32")
    editor.locator("[name=manual]").fill("example.org")
    editor.locator("[data-policy-preview]").get_by_text("1 domain with this rule").wait_for()
    check_layout(page)
    editor.get_by_role("button", name="Save policy").click()
    page.locator(".policy-summary").filter(has_text="Example policy").wait_for()
    assert name.input_value() == "Unsaved edit"
    page.locator("[data-query]").fill("Example")
    assert page.locator("[data-count]").inner_text() == "1"
    page.locator("[data-discard]").click()
    page.locator("[data-reset]").click()
    assert name.input_value() == "Adult"
    check_policy_edit(page, sources[0])
    page.locator("#policy-test summary").click()
    page.locator("#policy-test [name=domain]").fill("cdn.example.org")
    page.locator("#policy-test button").click()
    page.locator("#policy-test-results").get_by_text("Match", exact=True).wait_for()
    check_layout(page)
    with state.database(write=True) as db:
        db.execute(
            "INSERT INTO policy(category,address,label) VALUES('network','192.0.2.0/24','Lab')"
        )
        index = policy_index.Index(policies.read(db))
        category, domain = index.match(b"cdn.example.org")
        event = ((0, "00:00:5e:00:53:01", "192.0.2.3"), category, "tls", domain, 70000)
        assert policy_events.record(db, state.config(db), [event], {}, policy_match=index.match)
        reset_requests.submit(db, state.config(db), {"username": "applicant"})
    # A new policy match should surface while a different policy is being edited.
    name.fill("Keep this edit")
    banner = page.locator(".pending-banner")
    banner.wait_for(timeout=15000)
    assert "1 policy alert" in banner.inner_text()
    assert name.input_value() == "Keep this edit"
    assert banner.bounding_box()["y"] < page.locator("[data-table]").bounding_box()["y"]
    name.fill("Adult")
    banner.click()
    page.wait_for_url("**/admin/inbox#policy-reviews")
    page.locator("#policy-reviews[open]").wait_for()
    assert page.locator('#policy-reviews a[href="/admin/alerts/history"]').is_visible()
    alert = page.locator(".transfer-row").filter(has_text="Example policy")
    confirm = alert.get_by_role("button", name="Mark reviewed for all admins")
    assert not confirm.is_visible()
    alert.locator("summary").click()
    alert.locator("[name=note]").fill("Discard this draft")
    alert.get_by_text("Cancel", exact=True).click()
    assert not confirm.is_visible()
    alert.locator("summary").click()
    assert not alert.locator("[name=note]").input_value()
    alert.locator("[name=note]").fill("Checked in the lab")
    # Reviewing a different stack must leave this pending observation and draft intact.
    # Simulate the summary-only response for a previously collapsed group.
    note = alert.locator("[name=note]").element_handle()
    page.locator("#password-resets > .stack").evaluate("body => body.replaceChildren()")
    page.locator("#password-resets > summary").click()
    dismiss = page.locator("#password-resets").get_by_role("button", name="Dismiss request")
    dismiss.wait_for()
    assert note.evaluate("el => el.isConnected && el.value === 'Checked in the lab'")
    dismiss.click()
    page.locator("#password-resets").wait_for(state="detached")
    assert alert.locator("[name=note]").input_value() == "Checked in the lab"
    assert confirm.is_visible()
    check_layout(page)
    confirm.click()
    alert.wait_for(state="detached")
    page.locator(".menu-toggle").click()
    page.locator(".admin-nav").get_by_role("link", name="Alert history").click()
    page.wait_for_url("**/admin/alerts/history")
    assert not page.locator(".pending-banner").count()
    page.locator("#alert-history").get_by_text("Checked in the lab").wait_for()
    page.set_viewport_size({"width": 1340, "height": 880})
    print("PASS  Policy URLs, thresholds, script-free retry, domain checks and shared reviews")


def exercise_inbox(page):
    page.set_viewport_size({"width": 320, "height": 740})
    assert not page.locator("#inbox > details[open]").count()
    shortcut = page.locator('#account-approvals a[href="/admin/people?status=pending"]')
    assert shortcut.is_visible()
    inbox_url = page.url
    shortcut.click()
    page.wait_for_url("**/people?status=pending")
    page.goto(inbox_url)
    assert page.locator('#device-conflicts a[href="/admin/network"]').is_visible()
    assert not page.locator('.admin-nav a[href="/admin/people"] .pending-count').count()
    badge = page.locator('.admin-nav a[href="/admin/inbox"] .pending-count')
    counts = page.locator("#inbox > details > summary .tag")
    total = sum(map(int, counts.all_text_contents()))
    assert total > counts.count() and int(badge.text_content()) == total
    menu = page.locator(".menu-toggle")
    repeated = menu.locator(".pending-count")
    assert repeated.is_visible() and int(repeated.text_content()) == total
    menu.click()
    assert repeated.is_hidden() and badge.is_visible()
    menu.click()
    check_layout(page)
    page.locator("#account-approvals > summary").press("Enter")
    page.locator("#device-conflicts > summary").click()
    assert page.locator("#inbox > details[open]").count() == 2
    check_layout(page)
    assert not page.locator("#warning-settings").count()
    settings = page.context.browser.new_page(storage_state=page.context.storage_state())
    settings.set_default_timeout(6000)
    settings.set_viewport_size({"width": 320, "height": 740})
    settings.goto(page.url.replace("/inbox", "/alerts/usage"))
    assert not settings.locator(".live-indicator").count()
    panel = settings.locator("#warning-settings")
    assert panel.locator(":scope > .panel form").count() == 2
    assert settings.locator(".page-heading h1").inner_text() == "Usage alerts"
    assert not settings.locator("#domain-alerts, #alert-history").count()
    check_layout(settings)
    assert panel.locator("[name=rapid_mode]").input_value() == "on"
    assert panel.locator("[name=percent]").input_value() == "80"
    assert panel.locator("[name=minutes]").input_value() == "60"
    rapid = panel.locator("[name=rapid_gb]")
    assert float(rapid.input_value()) == 2
    rapid.fill("0.125")
    conflict = page.locator("#device-conflicts form:has([name=first_seen]) button")
    conflict.first.click()
    page.locator("#device-conflicts[open] h2 .tag").filter(has_text="1").wait_for()
    assert int(badge.text_content()) == total - 1
    assert int(repeated.text_content()) == total - 1
    assert page.locator("#account-approvals[open]").is_visible()
    conflict.click()
    conflict.wait_for(state="detached")
    assert page.locator("#account-approvals[open]").is_visible()
    assert rapid.is_visible() and rapid.input_value() == "0.125"

    # Another tab keeps its own revision, including when JavaScript is unavailable.
    basic = page.context.browser.new_page(
        java_script_enabled=False, storage_state=page.context.storage_state()
    )
    basic.set_default_timeout(5000)
    basic.goto(inbox_url)
    assert basic.locator('#account-approvals a[href="/admin/people?status=pending"]').is_visible()
    basic.locator("#account-approvals > summary").click()
    assert basic.locator("#account-approvals article").is_visible()
    basic.goto(settings.url)
    fallback = basic.locator("#warning-settings")
    fallback.locator("[name=percent]").fill("95")
    with state.database(write=True) as db:
        person = db.execute(
            "SELECT person FROM accounts WHERE administrator='browser-check'"
        ).fetchone()[0]
        recent_usage.record(db, state.config(db), {person: (65_000_000, 70_000_000)})
    # Each card saves only its own values, even with an invalid sibling draft.
    percent = panel.locator("[name=percent]")
    percent.fill("101")
    save = panel.get_by_role("button", name="Save rapid use")
    save.click()
    settings.locator("#saved-message").filter(has_text="Rapid use settings saved").wait_for()
    assert percent.input_value() == "101"
    allowance = panel.get_by_role("button", name="Save allowance")
    allowance.click()
    check_feedback(panel.locator("#allowance [role=alert]"))
    percent.fill("88")
    panel.locator("[name=minutes]").fill("35")
    allowance.click()
    settings.locator("#saved-message").filter(has_text="Allowance settings saved").wait_for()
    assert panel.locator("[name=minutes]").input_value() == "35"
    page.reload()
    review = page.locator('#inbox form:has([value="rapid"]) button')
    assert not review.is_visible()
    page.locator("#rapid-use > summary").click()
    review.wait_for()
    assert page.locator('#inbox a[href="/admin/alerts/usage#rapid-use"]').is_visible()
    assert "135.00 MB used" in page.locator("#inbox").inner_text()
    assert rapid.is_visible() and rapid.input_value() == "0.125"
    # An already-open inbox should clear too, without losing its settings draft.
    other = page.context.browser.new_page(storage_state=page.context.storage_state())
    other.clock.install()
    other.goto(page.url)
    other.locator("#account-approvals > summary").click()
    other.locator("#rapid-use > summary").click()
    other_warning = other.locator('#inbox [value="rapid"]')
    assert other_warning.count() == 1
    review.click()
    review.wait_for(state="detached")
    other.clock.fast_forward(16000)
    other_warning.wait_for(state="detached", timeout=5000)
    assert other.locator("#account-approvals[open]").is_visible()
    assert panel.locator("[name=minutes]").input_value() == "35"
    other.close()
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")

    fallback.get_by_role("button", name="Save allowance").click()
    check_feedback(fallback.locator("[role=alert]"))
    assert fallback.locator("[name=percent]").input_value() == "95"
    fallback.get_by_text("Reload saved settings").click()
    assert fallback.locator("[name=percent]").input_value() == "88"
    assert fallback.locator("[name=rapid_gb]").input_value() == "0.125"
    assert not basic.locator('#inbox [value="rapid"]').count()
    fallback.locator("[name=near_mode]").select_option("off")
    fallback.get_by_role("button", name="Save allowance").click()
    basic.wait_for_url("**/usage?saved=1#allowance")
    assert not fallback.locator("[name=percent]").input_value()
    assert fallback.locator("[name=rapid_gb]").input_value() == "0.125"
    fallback.locator("[name=rapid_mode]").select_option("off")
    fallback.get_by_role("button", name="Save rapid use").click()
    basic.wait_for_url("**/usage?saved=1#rapid-use")
    basic.locator("[data-saved-banner]").wait_for()
    basic.locator(".admin-nav").get_by_role("link", name="Alert history").click()
    basic.wait_for_url("**/admin/alerts/history")
    history = basic.locator("#alert-history")
    assert "135.00 MB used" in history.inner_text() and "Checked in the lab" in history.inner_text()
    history.locator("[data-query]").wait_for(state="hidden")
    basic.close()

    panel.locator("[name=minutes]").fill("45")
    save.click()
    check_feedback(panel.locator("[role=alert]"))
    assert panel.locator("[name=minutes]").input_value() == "45"
    panel.get_by_text("Reload page").click()
    assert panel.locator("[name=rapid_mode]").input_value() == "off"
    assert not rapid.input_value() and not panel.locator("[name=percent]").input_value()
    settings.close()
    page.set_viewport_size({"width": 1340, "height": 880})
    print("PASS  Shared inbox reviews, drafts, stale edits and script-free warning settings")


def exercise_alert_history(page):
    page.locator(".admin-nav").get_by_role("link", name="Alert history").click()
    page.wait_for_url("**/admin/alerts/history")
    history = page.locator("#alert-history")
    assert history.locator("h2 > .live-indicator").is_visible()
    assert not page.locator(".page-heading .live-indicator").count()
    usage = history.get_by_text("135.00 MB used", exact=True)
    note = history.get_by_text("Checked in the lab", exact=True)
    assert usage.is_visible() and note.is_visible()
    assert not page.locator("#warning-settings, #domain-alerts, #alert-history form").count()
    check_layout(page)
    history.locator("[name=status]").select_option("pending")
    assert history.locator("[data-empty]").is_visible()
    history.locator("[name=status]").select_option("reviewed")
    assert usage.is_visible() and note.is_visible()
    history.locator("[data-query]").fill("Example policy")
    assert note.is_visible() and not usage.is_visible()
    history.locator("[name=kind]").select_option("rapid")
    assert history.locator("[data-empty]").is_visible()
    history.locator("[data-query]").fill("")
    assert usage.is_visible() and not note.is_visible()
    history.locator("[data-reset]").click()
    assert usage.is_visible() and note.is_visible()
    print("PASS  Shared domain and usage alert history, search, filtering and script-free access")


def exercise_rule_tables(page):
    bypass = page.locator("#bypass")
    networks = page.locator("#local-networks")

    def add_rule(section, label, address):
        form = section.locator(":scope > .stack > form")
        form.locator("[name=label]").fill(label)
        form.locator("[name=address]").fill(address)
        form.locator("button").click()
        if not section.evaluate("node => node.open"):
            section.locator(":scope > summary").click()
        section.get_by_role("rowheader", name=label, exact=True).wait_for()

    def labels():
        return bypass.locator("th[scope=row]:visible").all_text_contents()

    # 5A follows 50 in hex. A natural-number sort would compare 5 to 50.
    add_rule(bypass, "Backup server", "02:10:20:30:40:5A")
    networks.locator(":scope > summary").click()
    add_rule(networks, "Local services", "192.0.2.0/24")
    by_name = bypass.locator("[data-sort=label]")
    by_address = bypass.locator("[data-sort=address]")
    assert labels() == ["Backup server", "Test server"]
    by_name.click()
    assert labels() == ["Test server", "Backup server"]
    by_address.click()
    assert labels() == ["Test server", "Backup server"]
    by_address.click()
    assert labels() == ["Backup server", "Test server"]
    assert networks.locator("th[aria-sort=ascending] [data-sort=label]").count() == 1
    search = bypass.get_by_role("searchbox")
    search.fill("server 40:5a")
    assert labels() == ["Backup server"]
    assert networks.get_by_role("rowheader", name="Local services").is_visible()
    search.fill("no match")
    assert not labels() and bypass.locator("[data-empty]").is_visible()
    bypass.get_by_text("Show all").click()
    assert len(labels()) == 2

    page.set_viewport_size({"width": 320, "height": 740})
    search.fill("server")
    row = bypass.locator("tbody[data-label='Backup server']")
    row.locator("[data-expand]").tap()
    edit = row.locator("form:has([value=edit])")
    edit.locator("[name=label]").fill("Archive server")
    edit.locator("[name=address]").fill("bad")
    edit.locator("button").tap()
    row.locator("[role=alert]").wait_for()
    assert edit.locator("[name=label]").input_value() == "Archive server"
    check_layout(page)
    address = "02:10:20:30:40:01"
    edit.locator("[name=address]").fill(address)
    edit.locator("button").tap()
    updated = bypass.locator("tbody[data-label='Archive server']")
    updated.locator("[data-expand][aria-expanded=true]").wait_for()
    assert search.input_value() == "server" and labels() == ["Test server", "Archive server"]
    assert bypass.locator("th[aria-sort=descending] [data-sort=address]").count() == 1
    by_address.tap()
    assert labels()[0] == "Archive server"
    updated.get_by_text("Remove Archive server").click()
    updated.wait_for(state="detached")
    assert labels() == ["Test server"]
    page.set_viewport_size({"width": 1340, "height": 880})

    basic = page.context.browser.new_page(
        java_script_enabled=False,
        storage_state=page.context.storage_state(),
        viewport={"width": 390, "height": 844},
    )
    basic.set_default_timeout(5000)
    basic.goto(page.url)
    assert not basic.locator("[data-expand]:visible, [data-query]:visible").count()
    assert not basic.locator("#bypass[open]").count()
    basic.locator("#bypass > summary").click()
    assert basic.locator("#bypass [data-row] [name=label]").is_visible()
    basic.locator("#local-networks > summary").click()
    basic.get_by_text("Remove Local services", exact=True).click()
    basic.locator("#local-networks > summary").click()
    basic.get_by_text("No networks saved.", exact=True).wait_for()
    add_rule(basic.locator("#local-networks"), "Management", str(LAB_NETWORK))
    basic.get_by_text("Remove Management", exact=True).click()
    basic.locator("#rule-error").get_by_text(f"Keep {LAB_NETWORK[1]}", exact=False).wait_for()
    assert basic.locator(f"#local-networks input[name=address][value='{LAB_NETWORK}']").count()
    basic.close()
    print("PASS  Independent rule tables, hex sorting, search, mobile editing and HTML fallback")


def exercise_network(page, password):
    # Keep an unrelated draft in the same document throughout local changes.
    original = page.url
    assert not page.locator("#bypass[open], #local-networks[open]").count()
    page.locator("#network-draft > summary").click()
    draft = page.locator("[name=dns1]")
    draft.fill("192.0.2.42")
    prompts = page.locator("#captive-portal")
    prompts.locator(":scope > summary").click()
    choices = prompts.locator("select[name=mode]")
    assert choices.locator("option").all_inner_texts() == ["Off", "On for all devices"]
    assert not prompts.locator("[name=mac]").count()
    choices.select_option("on")
    prompts.locator("[name=password]").fill(password)
    prompts.get_by_role("button", name="Save captive portal settings").click()
    prompts.get_by_text("On for all devices · Inactive", exact=True).wait_for()
    assert not prompts.locator("[name=password]").input_value()
    choices.select_option("off")
    prompts.locator("[name=password]").fill(password)
    prompts.get_by_role("button", name="Save captive portal settings").click()
    prompts.locator("#portal-status").filter(has_text="Off").wait_for()
    assert page.url == original and draft.input_value() == "192.0.2.42"
    print("PASS  Network-wide prompts on and off, inactive in Monitor only")
    page.locator("#bypass > summary").click()
    add = page.locator("#bypass > .stack > form")
    add.locator("[name=label]").fill("Test server")
    add.locator("[name=address]").fill("invalid")
    add.locator("button").click()
    check_feedback(page.locator("#bypass [role=alert]"))
    assert add.locator("[name=label]").input_value() == "Test server"
    address = "02:10:20:30:40:50"
    add.locator("[name=address]").fill(address)
    add.locator("button").click()
    page.get_by_role("rowheader", name="Test server").wait_for()
    assert not page.locator("#simulator, [data-decision]").count()
    exercise_rule_tables(page)
    assert page.url == original and draft.input_value() == "192.0.2.42"
    print("PASS  Inline validation, retry and network draft preservation")


def exercise_account_editor(page, password):
    page.set_viewport_size({"width": 320, "height": 740})
    assert not page.locator('.admin-nav a[href="/admin/administrators"]').count()
    add = page.locator("#manual-account")
    add.locator("summary").click()
    assert add.locator("[name=verified]").is_visible()
    assert add.locator("[name=password]").is_disabled()
    first = add.locator("[name=first_name]")
    first.fill("Rowan")
    add.locator("[name=last_name]").fill("Test")
    add.locator("[name=username]").fill("rowan-test")
    add.locator("[name=administrator]").check()
    assert add.locator("[name=verified]").is_disabled()
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    initial = secrets.token_urlsafe()
    for field in ("password", "confirm"):
        add.locator(f"[name={field}]").fill(initial)
    add.locator("[name=current_password]").fill(password)
    add.get_by_role("button", name="Add account").click()
    row = page.locator("tbody[data-username=rowan-test]")
    row.wait_for()
    assert row.get_attribute("data-role") == "administrator"
    assert add.locator("[name=verified]").is_visible() and not first.input_value()
    add.locator("summary").click()
    page.select_option("select[name=role]", "administrator")
    assert not page.locator("[data-role=crew]:visible").count()
    page.select_option("select[name=role]", "")
    row.locator("button[data-expand]").click()
    edit = row.locator("form[data-allowance]")
    assert edit.locator("[name=first_name]").input_value() == "Rowan"
    assert not edit.locator("[name=username], [name=password]").count()
    admin = edit.locator("[name=administrator]")
    confirm = edit.locator("[name=current_password]")
    assert admin.is_checked() and confirm.is_hidden() and confirm.is_disabled()
    edit.locator("[name=middle_name]").fill("Jordan")
    edit.locator("[name=mode]").select_option("custom")
    edit.locator("[name=amount]").fill("3.5")
    admin.uncheck()
    confirm.fill(password)
    admin.check()
    assert confirm.is_disabled() and not confirm.input_value()
    admin.uncheck()
    confirm.fill(password)
    edit.get_by_text("Save changes", exact=True).click()
    page.locator(
        'tbody[data-username=rowan-test][data-role=crew][data-limit="3500000000"]'
    ).wait_for()
    assert "ROWAN JORDAN TEST" in row.inner_text()
    assert not admin.is_checked() and confirm.is_hidden()
    # The reloaded, lazily cloned editor belongs to this account.
    assert edit.locator("[name=middle_name]").input_value() == "Jordan"
    assert edit.locator("[name=last_name]").input_value() == "Test"
    admin.check()
    confirm.fill(password)
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    edit.get_by_text("Save changes", exact=True).click()
    page.locator(
        'tbody[data-username=rowan-test][data-role=administrator][data-limit="3500000000"]'
    ).wait_for()
    deletion = row.locator(".delete-account")
    deletion.locator("summary").click()
    deletion.locator("[name=confirm]").fill("rowan-test")
    deletion.locator("[name=password]").fill(password)
    deletion.locator("button").click()
    row.wait_for(state="detached")
    page.set_viewport_size({"width": 390, "height": 844})
    print(
        "PASS  Mobile account creation, role filtering, combined edits and administrator confirmation"
    )


def check_directory_navigation(page):
    menu = page.locator(".menu-toggle")
    nav = page.locator("#admin-tabs")
    assert nav.is_hidden()
    menu.tap()
    assert nav.get_by_role("heading").all_text_contents() == [
        "Operations",
        "Settings",
        "Alerts",
        "System",
    ]
    check_layout(page)
    target = page.locator(".pending-banner").get_attribute("href")
    nav.locator('a[href="/admin/inbox"]').tap()
    page.locator(f'main a[href="{target}"]').tap()
    page.wait_for_url("**/people?status=pending")
    assert not page.locator("input:focus").count()
    page.locator("[data-reset]").tap()

    # A phone keyboard can open even if a script immediately moves focus away.
    page.evaluate("""() => {
        window.enteredSearch = false;
        document.addEventListener('focusin', e => {
            if (e.target.matches('[data-query]')) window.enteredSearch = true;
        });
    }""")
    page.locator(".pending-banner").tap()
    page.wait_for_url("**/people?status=pending")
    assert page.locator("[name=status]").input_value() == "pending"
    results = page.locator(".table-summary [role=status]:focus")
    assert results.is_visible()
    page.locator("[data-reset]").tap()
    assert results.is_visible() and page.evaluate("window.enteredSearch === false")

    # Rotating the same phone should put both figures alongside the identity.
    def positions():
        return page.locator(".account-summary").first.evaluate(
            """row => ['th', '.used', '.allowance', '.record-controls'].map(
                key => row.querySelector(key).getBoundingClientRect().left)"""
        )

    name, used, allowance, actions = positions()
    assert name == used == allowance < actions
    page.set_viewport_size({"width": 844, "height": 390})
    name, used, allowance, actions = positions()
    assert name < used < allowance < actions
    page.set_viewport_size({"width": 390, "height": 844})


def check_phone_approval(page):
    """Keep a second open review and the phone menu steady through a slow save."""
    page.set_viewport_size({"width": 390, "height": 844})
    applicant = page.locator("tbody[data-username=applicant]")
    other = page.locator("tbody[data-username=test_pending]")
    other.locator("[data-expand]").tap()
    applicant.locator("[data-expand]").tap()
    verified = applicant.locator("form[action*=review] [name=verified]")
    verified.check()
    approve = applicant.get_by_role("button", name="Approve", exact=True)
    second = other.get_by_role("button", name="Approve", exact=True)
    unavailable = other.locator("[name=person]:disabled")

    # If the request never arrived, other active rows must not be mistaken
    # for this one. Keep the original form and the identity restrictions.
    page.route("**/admin/review", lambda route: route.abort("connectionreset"), times=1)
    approve.tap()
    applicant.get_by_role("alert").wait_for()
    assert verified.is_checked() and second.is_enabled() and unavailable.count() == 1

    # Drop the reply after the real approval commits. Only a GET may follow.
    posts = []
    waiting = []

    def lose_reply(route):
        posts.append(route.fetch().status)
        route.abort("connectionreset")

    def on_refresh(route):
        waiting.append(second.is_disabled() and other.locator("[data-expand]").is_disabled())
        route.continue_()

    page.route("**/admin/review", lose_reply)
    page.route("**/admin/people?status=pending", on_refresh, times=1)
    badge = page.locator(".menu-toggle .pending-count")
    count = int(badge.inner_text())
    nav = page.locator("#admin-tabs").element_handle()
    counter = badge.element_handle()
    approve.scroll_into_view_if_needed()
    before = page.evaluate("scrollY")
    approve.tap()
    page.locator("tbody[data-username=applicant][data-status=active]").wait_for(state="attached")
    page.unroute("**/admin/review", lose_reply)
    assert posts == [200] and waiting == [True] and second.is_enabled()
    assert page.locator("#saved-message").inner_text() == "Account is active"
    assert nav.evaluate("el => el.isConnected") and counter.evaluate("el => el.isConnected")
    assert int(badge.inner_text()) == count - 1
    assert badge.get_attribute("aria-label") == page.locator(
        "#admin-tabs .pending-count"
    ).get_attribute("aria-label")
    assert before > 0 and abs(page.evaluate("scrollY") - before) <= 1
    assert not page.locator("#directory-region [role=alert]").count()


def check_pending_indicator(page, *, deferred):
    """A checked, unchanged queue turns. A skipped read must stay idle."""
    marker = page.locator(".page-heading h1 > .live-indicator")
    marker.evaluate("""icon => {
        for (const turn of icon.querySelector("path").getAnimations()) turn.cancel();
        delete icon.dataset.checked;
    }""")
    with page.expect_response(lambda r: live_part(r.url, "accounts")) as poll:
        page.clock.fast_forward(11000)
    response = poll.value
    response.finished()
    headers = response.request.headers
    assert "x-balance-revision" not in headers
    assert ("x-directory-busy" in headers) == deferred
    assert response.status == 204 or (response.status == 200 and "accounts" not in response.json())
    if not deferred:
        page.locator(".page-heading .live-indicator[data-checked]").wait_for()
    assert marker.evaluate(
        'icon => Boolean(icon.querySelector("path").getAnimations().length)'
    ) == (not deferred)
    return response.status


def exercise_accounts(page, password):
    badge = page.locator('.admin-nav a[href="/admin/people"] .pending-count')
    banner = page.locator("a.pending-banner")
    duplicates = page.locator("a[data-preset=duplicates]")
    reset = page.locator("a[data-reset]")
    rows = page.locator("tbody[data-row]:visible")

    def usernames():
        return rows.evaluate_all("rows => rows.map(row => row.dataset.username)")

    assert not badge.count()
    assert "1 account pending approval" in banner.inner_text().lower()
    assert not duplicates.is_visible()
    assert not page.locator('form[action="/admin/test-crew"]').count()
    # Leave a filtered queue on a phone. An empty view should fill without
    # touching the page, including when the filter still has keyboard focus.
    queue = page.context.browser.new_page(
        storage_state=page.context.storage_state(),
        viewport={"width": 390, "height": 844},
        has_touch=True,
        is_mobile=True,
    )
    queue.set_default_timeout(5000)
    queue.clock.install()
    queue.goto(page.url)
    check_directory_navigation(queue)
    manage = queue.locator('tbody[data-username="browser-check"]')
    manage.locator("[data-expand]").click()
    assert manage.get_by_text("Change my password").is_visible()
    assert manage.locator("[data-allowance] input[type=checkbox]").is_disabled()
    password_editor = manage.locator("#change-password")
    password_editor.locator("summary").click()
    confirmation = password_editor.locator("input[data-confirm-operator]")
    confirmation.fill(secrets.token_urlsafe())
    queue.select_option("select[name=status]", "pending")
    assert not confirmation.input_value()
    assert not queue.locator("[data-drafts]").is_visible()
    queue.locator("[data-reset]").click()
    password_editor.locator("summary").click()
    # A real draft pauses updates, but a clean editor hidden by Pending must
    # not lock the queue. Discard only the hidden edits and keep the filters.
    manage.locator("[name=mode]").select_option("custom")
    manage.locator("[name=amount]").fill("3")
    queue.select_option("select[name=status]", "pending")
    check_pending_indicator(queue, deferred=True)
    queue.locator("[data-discard]").click()
    assert manage.locator("[name=mode]").input_value() == "unlimited"
    assert not queue.locator("[data-drafts]").is_visible()
    queue.locator("button[data-sort=username]").click()
    queue.locator("[data-query]").fill("test")
    queue.select_option("select[name=quota]", "standard")
    queue.locator("select[name=quota]").focus()
    assert not queue.locator("tbody[data-row]:visible").count()
    if check_pending_indicator(queue, deferred=False) != 204:
        # Shared badge or connectivity updates can yield 200 even while the
        # roster is unchanged. Exercise an empty acknowledgement as well.
        queue.route("**/live?*", lambda route: route.fulfill(status=204), times=1)
        assert check_pending_indicator(queue, deferred=False) == 204
    with state.database(write=True) as db:
        samples.create(db, state.config(db), "Local console")
    queue.clock.fast_forward(11000)
    arrived = queue.locator("tbody[data-username=test_pending]")
    arrived.wait_for()
    assert queue.locator("tbody[data-row]:visible").count() == 1
    assert queue.locator("[data-query]").input_value() == "test"
    assert queue.locator("select[name=status]").input_value() == "pending"
    assert queue.locator("select[name=quota]:focus").input_value() == "standard"
    assert queue.locator("th[aria-sort=ascending] [data-sort=username]").count() == 1
    # Force a fresh document on the next check while the user selects text.
    query = queue.locator("[data-query]")
    query.focus()
    query.evaluate("el => el.setSelectionRange(1, 3)")
    queue.locator("[data-directory-revision]").evaluate("el => delete el.dataset.directoryRevision")
    queue.clock.fast_forward(11000)
    queue.locator("[data-directory-revision]").wait_for()
    assert query.evaluate("""el => document.activeElement === el &&
        el.selectionStart === 1 && el.selectionEnd === 3""")
    arrived.locator("button[data-expand]").click()
    confirmed = arrived.locator("form[action*=review] [name=verified]")
    confirmed.check()
    # Simulate a stale displayed value with a sibling review in progress.
    # The balance refresh must patch the cell without detaching the review.
    standard = queue.locator("tbody[data-username=test_standard]")
    used = standard.get_attribute("data-used")
    review = confirmed.element_handle()
    standard.evaluate("""row => {
        row.dataset.used = "0";
        row.querySelector(".used").textContent = "";
        row.closest("[data-balance-revision]").dataset.balanceRevision = "0";
    }""")
    # Leaving Pending should not make visible balances wait a full cycle.
    with queue.expect_response(lambda r: live_part(r.url, "accounts")) as balances:
        queue.select_option("select[name=status]", "")
        queue.locator("[data-query]").focus()
        queue.clock.fast_forward(500)
    assert "x-balance-revision" in balances.value.request.headers
    queue.locator(f'tbody[data-username=test_standard][data-used="{used}"]').wait_for()
    assert standard.locator(".used").text_content() == state.volume(int(used))
    assert review.evaluate("el => el.isConnected && el.checked")
    queue.close()
    print("PASS  Background account checks, pending filters, sorting and open review")
    page.reload()
    page.evaluate("window.sameDirectory = true")
    page.locator("tbody[data-username=test_pending]").wait_for()
    assert page.url.endswith("/admin/people")
    assert not badge.count()
    assert "2 accounts pending approval" in banner.inner_text().lower()
    assert rows.count() == 9
    assert not page.locator("select[name=status] [value=denied]").count()
    assert not page.locator('tbody[data-username="browser-check"] .delete-account').count()

    # Plain links render only the requested account's controls without JS.
    basic = page.context.browser.new_page(
        java_script_enabled=False, storage_state=page.context.storage_state()
    )
    basic.set_default_timeout(5000)
    basic.goto(page.url + "?status=pending")
    add = basic.locator("#manual-account")
    add.locator("summary").click()
    assert add.locator("[name=current_password]").is_hidden()
    add.locator("[name=administrator]").check()
    assert (
        add.locator("[name=current_password]").is_visible()
        and not add.locator("[name=verified]").is_visible()
    )
    add.locator("summary").click()
    applicant = basic.locator("tbody[data-username=applicant]")
    applicant.get_by_text("Review request", exact=True).click()
    assert "status=pending" in basic.url
    assert applicant.get_by_text("Approve", exact=True).is_visible()
    assert applicant.locator(
        "form[action*=review] [name=id]"
    ).input_value() == applicant.get_attribute("data-id")
    basic.locator("a[data-reset]").click()
    basic_custom = basic.locator("tbody[data-username=test_custom]")
    basic_custom.get_by_text("Manage account", exact=True).click()
    assert basic_custom.locator("select[name=mode]").input_value() == "custom"
    assert basic_custom.locator("input[name=amount]").input_value() == "12.5"
    for preset in ("unlimited", "standard", "custom"):
        basic_custom.locator("select[name=mode]").select_option(preset)
        basic_custom.get_by_label("Custom GB").wait_for(
            state="visible" if preset == "custom" else "hidden"
        )
    deletion = basic_custom.locator(".delete-account")
    deletion.locator("summary").click()
    deletion.locator("[name=confirm]").fill("test_unlimited")
    deletion.locator("[name=password]").fill(password)
    deletion.locator("button").click()
    check_feedback(deletion.locator("[role=alert]"))
    assert deletion.locator("[name=confirm]").input_value() == "test_unlimited"
    assert not deletion.locator("[name=password]").input_value()
    assert basic.locator(".delete-account[open]").count() == 1
    basic.close()

    # The applicant has no match. The two Rileys have different middle names.
    assert not page.locator("tbody[data-username=applicant] .duplicate-flag").count()
    summary = page.locator("tbody[data-username=test_pending] .account-summary")
    assert summary.locator("[data-expand]").get_attribute("aria-expanded") == "false"
    flag = summary.locator(".duplicate-flag")
    assert flag.is_visible() and "possible duplicate" in flag.inner_text().lower()
    match = summary.inner_text().lower()
    assert "test_standard" in match and "active" in match
    # A preset replaces the directory, but the other editor keeps its draft and
    # cannot transfer a password to the refreshed view.
    ordinary = page.locator('tbody[data-username="test_standard"]')
    ordinary.locator("[data-expand]").click()
    first_name = ordinary.locator("[name=first_name]")
    first_name.fill("Pending edit")
    ordinary.locator(".delete-account summary").click()
    ordinary.locator(".delete-account input[type=password]").fill(secrets.token_urlsafe())
    duplicates.press("Enter")
    page.wait_for_url("**/people?status=duplicates")
    assert page.locator("[data-drafts]").is_visible()
    assert usernames() == ["test_pending"]
    assert duplicates.get_attribute("aria-current") == "page"
    assert page.locator(".table-summary [role=status]:focus").is_visible()
    reset.click()
    assert duplicates.get_attribute("aria-current") is None
    page.wait_for_url("**/people")
    assert rows.count() == 9
    ordinary.locator("[data-expand]").click()
    assert first_name.input_value() == "Pending edit"
    assert not ordinary.locator(".delete-account input[type=password]").input_value()
    ordinary.locator("[data-expand]").click()
    page.locator("[data-discard]").click()
    assert first_name.input_value() == "Riley"

    # Compare raw byte counts, including zeros and single- and double-digit GB totals.
    used = page.locator("th:has(button[data-sort=used])")
    totals = rows.evaluate_all("rows => rows.map(row => Number(row.dataset.used))")
    assert len(set(totals)) > 2
    directions = set()
    for _ in range(2):
        used.locator("button").click()
        direction = used.get_attribute("aria-sort")
        directions.add(direction)
        actual = rows.evaluate_all("rows => rows.map(row => Number(row.dataset.used))")
        assert actual == sorted(totals, reverse=direction == "descending")
    assert directions == {"ascending", "descending"}

    search = page.locator("input[type=search]")
    number = page.locator("tbody[data-username=applicant]").get_attribute("data-id")
    search.fill("#" + number)
    assert usernames() == ["applicant"]
    search.fill("#" + number + "000")
    assert not usernames()
    search.fill("straße")
    assert usernames() == ["applicant"]
    assert "SAMPLE STRASSE APPLICANT" in rows.first.inner_text()
    search.fill("RILEY")
    assert set(usernames()) == {"test_standard", "test_pending"}
    page.select_option("select[name=status]", "active")
    assert usernames() == ["test_standard"]
    page.select_option("select[name=quota]", "custom")
    assert not usernames()
    search.fill("test_cust")
    assert usernames() == ["test_custom"]

    # The banner must replace conflicting filters and order requests oldest first.
    banner.click()
    page.wait_for_url("**/people?status=pending")
    assert page.locator(".table-summary [role=status]:focus").is_visible()
    assert usernames() == ["applicant", "test_pending"]
    assert (
        page.locator("th:has(button[data-sort=created])").get_attribute("aria-sort") == "ascending"
    )
    check_phone_approval(page)
    assert page.url.endswith("/admin/people?status=pending")
    assert not badge.count()
    assert "1 account pending approval" in banner.inner_text().lower()
    assert usernames() == ["test_pending"]

    first = rows.first
    matches = first.locator(".match-list")
    assert matches.is_visible()
    details = matches.inner_text()
    assert "RILEY ALEX TEST" in details and "test_standard" in details
    assert first.locator("[name=person]:disabled").count() == 1
    assert first.locator("[name=person][value=new]").evaluate("el => el.validity.valueMissing")
    check_layout(page)
    assert "frees the username test_pending" in first.inner_text()
    assert not first.locator(".delete-account").count()
    first.get_by_text("Deny request", exact=True).click()
    banner.wait_for(state="hidden")
    assert not badge.count() and not usernames()
    assert not duplicates.is_visible()
    reset.click()
    page.wait_for_url("**/people")
    assert rows.count() == 8
    assert not duplicates.is_visible() and not flag.is_visible()
    assert page.locator("tbody[data-username=applicant]").get_attribute("data-status") == "active"
    assert not page.locator("tbody[data-username=test_pending]").count()
    # A new crew member defaults to Standard. A draft must not block either preset.
    approved = page.locator("tbody[data-username=applicant]")
    approved.locator("button[data-expand]").click()
    mode = approved.locator("select[name=mode]")
    amount = approved.get_by_label("Custom GB")
    assert mode.input_value() == "standard"
    assert amount.is_hidden() and amount.is_disabled()
    mode.select_option("custom")
    assert amount.is_visible() and amount.is_enabled()
    amount.fill("-1")
    for preset in ("unlimited", "standard"):
        mode.select_option(preset)
        assert amount.is_hidden() and amount.is_disabled()
        assert amount.evaluate("input => input.form.checkValidity()")
    mode.select_option("custom")
    assert amount.input_value() == "-1"
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    suspended = page.locator("tbody[data-username=test_suspended]")
    suspended.locator("button[data-expand]").click()
    assert suspended.locator(".delete-account [name=previous]").input_value() == "suspended"
    assert not suspended.locator(".delete-account[open]").count()
    custom = page.locator("tbody[data-username=test_custom]")
    assert not custom.locator("form").count()
    custom.locator("button[data-expand]").click()
    assert custom.locator("select[name=mode]").input_value() == "custom"
    assert custom.locator("input[name=amount]").input_value() == "12.5"
    assert custom.locator("[name=id]").evaluate_all(
        "ids => ids.every(input => input.value === input.closest('tbody').dataset.id)"
    )
    assert (
        "DEVON LEE TEST (test_custom)"
        in custom.locator("form[action='/admin/setup']").text_content()
    )
    other = page.locator("tbody[data-username=test_unlimited]")
    other.locator("button[data-expand]").click()
    assert other.locator("select[name=mode]").input_value() == "unlimited"
    assert other.get_by_label("Custom GB").is_hidden()
    assert custom.get_by_label("Custom GB").is_visible()
    assert not other.locator("input[name=amount]").input_value()
    assert (
        "KAI TEST (test_unlimited)" in other.locator("form[action='/admin/setup']").text_content()
    )
    assert (
        other.locator(".delete-account [data-row-text=username]").text_content() == "test_unlimited"
    )
    search.fill("test_custom")
    page.select_option("select[name=status]", "active")
    used.locator("button").click()
    direction = used.get_attribute("aria-sort")
    custom.locator("input[name=amount]").fill("15")
    custom.get_by_text("Save changes", exact=True).click()
    page.locator("tbody[data-username=test_custom][data-limit='15000000000']").wait_for()
    assert page.evaluate("window.sameDirectory")
    assert used.get_attribute("aria-sort") == direction and usernames() == ["test_custom"]
    assert (
        custom.locator("input[name=amount]").is_visible() and search.input_value() == "test_custom"
    )
    assert page.locator("select[name=status]").input_value() == "active"
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    # Recovery is a private, dismissible receipt. Do not navigate away or keep it in the DOM.
    custom.get_by_text("Help with password setup").click()
    recovery = custom.locator("form[action='/admin/setup']")
    recovery.locator("input[name=verified]").check()
    recovery.locator("button").click()
    page.locator("dialog #setup-code").wait_for()
    assert "DEVON LEE TEST · test_custom" in page.locator("dialog h2").inner_text()
    page.get_by_role("button", name="Done").click()
    page.locator("#setup-code").wait_for(state="detached")
    assert page.evaluate("window.sameDirectory") and usernames() == ["test_custom"]
    # The confirmation belongs to this cloned row, even after sorting and refresh.
    deletion = custom.locator(".delete-account")
    assert not deletion.evaluate("panel => panel.open")
    deletion.locator("summary").click()
    assert deletion.locator("[name=id]").input_value() == custom.get_attribute("data-id")
    assert deletion.locator("[name=previous]").input_value() == "active"
    assert deletion.locator("[data-row-text=username]").inner_text() == "test_custom"
    custom.locator("[name=amount]").fill("16")
    confirm = deletion.locator("[name=confirm]")
    confirm.fill("test_unlimited")
    deletion.locator("[name=password]").fill(password)
    submit = deletion.get_by_role("button", name="Permanently delete account")
    submit.click()
    error = deletion.locator("[role=alert]")
    check_feedback(error)
    assert confirm.input_value() == "test_unlimited"
    assert custom.locator("[name=amount]").input_value() == "16"
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
    confirm.fill("test_custom")
    error.wait_for(state="hidden")
    deletion.locator("[name=password]").fill(password)
    submit.click()
    custom.wait_for(state="detached")
    assert page.evaluate("window.sameDirectory") and not usernames()
    assert other.count() == 1
    assert amount.input_value() == "-1", "Saving a different row must keep this draft"
    search.fill("")
    page.select_option("select[name=status]", "")
    exercise_account_editor(page, password)
    print(
        "PASS  Account filters, approval and denial, setup receipt, mobile deletion and script-free errors"
    )


def exercise_guides(browser, url):
    page = browser.new_page(viewport={"width": 1280, "height": 850}, has_touch=True)
    page.set_default_timeout(4000)
    errors, requests = [], []
    page.on("pageerror", lambda exc: errors.append(str(exc)))
    page.on("request", lambda request: requests.append(request.url))
    page.goto(url + "/tips")
    check_layout(page)
    assert all(resource.startswith(url + "/") for resource in requests)
    page.evaluate("window.sameGuidePage = true")
    requests.clear()
    page.context.set_offline(True)
    page.locator("[data-guide=iphone]").click()
    article = page.locator("#iphone")
    assert not article.locator(".guide-topic[open]").count()
    assert article.get_by_text("Turn off iCloud Backup", exact=True).is_visible()
    article.get_by_role("button", name="Expand all").click()
    assert "Back Up This iPhone" in article.inner_text()
    assert "Automatically Download" in article.inner_text()
    assert "Saved to iCloud" in article.inner_text()
    check_layout(page)
    article.locator('a[href="#media"]').click()
    assert page.locator("#media").is_visible()
    page.go_back()
    article.get_by_role("button", name="Collapse all").click()
    assert not article.locator(".guide-topic[open]").count()
    page.set_viewport_size({"width": 320, "height": 740})
    for guide in page.locator("[data-guide]").all():
        guide.tap()
        key = guide.get_attribute("data-guide")
        current = page.locator(".guide-page:visible")
        assert current.count() == 1 and current.get_attribute("id") == key
        assert current.bounding_box()["y"] < 35
        current.get_by_role("button", name="Expand all").tap()
        assert not current.locator(".guide-topic:not([open])").count()
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        current.locator(".guide-back").tap()
        assert page.locator("#guides").bounding_box()["y"] < 35
    assert page.evaluate("window.sameGuidePage") and not errors and not requests, (errors, requests)
    page.context.set_offline(False)
    page.goto("about:blank")
    page.goto(url + "/tips#games")
    assert page.locator("#games").is_visible()
    page.locator("#games summary").filter(has_text="Steam").click()
    page.get_by_text("Only update this game when I launch it", exact=True).wait_for()
    page.close()
    basic = browser.new_page(java_script_enabled=False, viewport={"width": 390, "height": 844})
    basic.set_default_timeout(4000)
    basic.goto(url + "/tips#mac")
    assert basic.locator(".guide-page:visible").count() == basic.locator("[data-guide]").count()
    assert not basic.locator("[data-expand]:visible").count()
    basic.locator("[data-guide=iphone]").click()
    assert basic.locator("#iphone").bounding_box()["y"] < 35
    assert "Low Data Mode" in basic.locator("#iphone").inner_text()
    basic.close()
    print("PASS  Offline device guides, touch, history, direct links and script-free navigation")


def check_pending_approval(page):
    page.get_by_role("heading", name="Pending approval").wait_for()
    warning = page.locator(".panel.attention")
    assert "Bring your ID" in warning.locator(":scope > h2").inner_text()
    assert "Request #" in warning.inner_text()
    assert warning.locator("[data-check-status]").is_visible()


def check_agreement_publish(page):
    """One script-free publish updates both fields and preserves existing receipts."""
    basic = page.context.browser.new_page(
        java_script_enabled=False,
        storage_state=page.context.storage_state(),
        viewport={"width": 390, "height": 844},
    )
    basic.set_default_timeout(5000)
    basic.goto(page.url)
    basic.locator(".admin-nav").get_by_role("link", name="Agreement").click()
    form = basic.locator("form:has([name=publish])")
    vessel, body = form.locator("[name=vessel]"), form.locator("[name=body]")
    assert vessel.bounding_box()["y"] < body.bounding_box()["y"]
    version = int(form.locator("[name=version]").input_value())
    receipt = basic.locator("#receipts a[download]").first
    original = receipt.get_attribute("href")
    vessel.fill("Test vessel")
    body.fill("Short")
    form.locator("[name=publish]").check()
    form.get_by_role("button").click()
    check_feedback(basic.locator("#agreement-error"))
    assert vessel.input_value() == "Test vessel" and body.input_value() == "Short"
    check_layout(basic)
    body.fill("Sample agreement for a test vessel.")
    form.locator("[name=publish]").check()
    form.get_by_role("button").click()
    basic.wait_for_url("**/admin/agreement?saved=1")
    assert int(form.locator("[name=version]").input_value()) == version + 1
    assert basic.locator("header .ship").inner_text() == "Test vessel"
    assert body.input_value() == "Sample agreement for a test vessel."
    assert receipt.get_attribute("href") == original
    basic.close()
    print("PASS  Combined vessel and agreement publishing, script-free retry and prior receipts")


def exercise(browser, url):
    exercise_guides(browser, url)
    admin = browser.new_page(viewport={"width": 1340, "height": 880}, has_touch=True)
    mobile = browser.new_page(viewport={"width": 390, "height": 844}, has_touch=True)
    errors = []
    for page in (admin, mobile):
        page.set_default_timeout(5000)
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.goto(url)
    check_layout(admin)
    mobile.get_by_role("link", name="Set or reset password").click()
    mobile.locator("#reset-request summary").click()
    check_layout(mobile)
    mobile.goto(url)
    light = mobile.locator("header").evaluate("el => getComputedStyle(el).backgroundColor")
    mobile.emulate_media(color_scheme="dark")
    assert mobile.locator("header").evaluate("el => getComputedStyle(el).backgroundColor") != light
    mobile.get_by_text("Create account", exact=True).click()
    crew_password = secrets.token_urlsafe()
    for key, value in dict(
        first_name="Sample",
        middle_name="Straße",
        last_name="Applicant",
        username="applicant",
        password=crew_password,
        confirm=crew_password,
    ).items():
        mobile.fill(f"[name={key}]", value)
    mobile.check("[name=agree]")
    mobile.check("[value=drawn]")
    check_layout(mobile)
    mobile.get_by_text("Sign and request").click()
    prompt = mobile.locator("#draw-error.form-result[role=alert]")
    prompt.wait_for()
    prompt.get_by_role("button", name="Dismiss message").tap()
    prompt.wait_for(state="hidden")
    mobile.locator("canvas").tap()
    mobile.get_by_text("Sign and request").click()
    prompt.wait_for()
    assert mobile.locator("[name=password]").input_value() == crew_password
    assert mobile.url.endswith("/join") and mobile.locator("[name=agree]").is_checked()
    loc = mobile.locator("canvas")
    loc.scroll_into_view_if_needed()
    box = loc.bounding_box()
    x, y = box["x"] + 12, box["y"] + 55
    mobile.mouse.move(x, y)
    mobile.mouse.down()
    for dx, dy in [(20, -40), (40, 0), (120, -30), (200, 0)]:
        mobile.mouse.move(x + dx, y + dy, steps=8)
    mobile.mouse.up()
    prompt.wait_for(state="hidden")
    # Correct server-side validation in place without losing the drawn signature.
    mobile.fill("[name=last_name]", "Applicant😀")
    mobile.get_by_text("Sign and request").click()
    name_error = mobile.locator("form[action='/join'] + [role=alert]")
    name_error.wait_for()
    assert "last name" in name_error.inner_text()
    assert mobile.locator("[name=password]").input_value() == crew_password
    assert mobile.locator("[name=agree]").is_checked()
    mobile.fill("[name=last_name]", "Applicant")
    name_error.wait_for(state="hidden")
    mobile.get_by_text("Sign and request").click()
    check_pending_approval(mobile)
    mobile.get_by_text("Check status", exact=True).click()
    mobile.get_by_text("Still waiting for approval").wait_for()
    check_layout(mobile)

    password = secrets.token_urlsafe()
    with state.database(write=True) as db:
        admins.bootstrap(
            db,
            dict(
                first_name="Test",
                last_name="Operator",
                username="browser-check",
                password=password,
                confirm=password,
            ),
        )
    login_form = admin.locator("form[action='/login']")
    login_form.locator("[name=username]").fill("browser-check")
    login_form.locator("[name=password]").fill(secrets.token_urlsafe())
    login_form.get_by_role("button", name="Sign in").click()
    admin.locator(".login [role=alert]").wait_for()
    assert (
        admin.url == url + "/"
        and login_form.locator("[name=username]").input_value() == "browser-check"
    )
    with state.database(write=True) as db:
        db.execute(
            "UPDATE traffic_state SET capture=unixepoch(),controller=unixepoch(),management_address=?",
            (str(LAB_NETWORK[1]),),
        )
    login(admin, "browser-check", password)
    badge = admin.locator('header a[href="/admin"] .pending-count')
    assert badge.is_visible() and badge.get_attribute("aria-label") == "1 pending alert"
    admin.locator("header .mode-switch").click()
    admin.locator(".mode-options details summary").last.click()
    confirmation = admin.locator(".mode-options details[open] input[type=password]")
    check_layout(admin)
    confirmation.fill(secrets.token_urlsafe())
    confirmation.press("Escape")
    admin.locator(".mode-picker[open]").wait_for(state="detached")
    assert not any(
        admin.locator(".mode-options input[type=password]").evaluate_all(
            "fields => fields.map(f => f.value)"
        )
    )
    open_administration(admin)
    exercise_overview(admin)
    exercise_updates(admin, password)
    for section in ("plan", "agreement", "patrol", "network", "site", "alerts", "inbox", "people"):
        if section == "inbox":
            with state.database(write=True) as db:
                for mac in ("02:10:20:30:40:50", "02:10:20:30:40:51"):
                    inbox.observe(db, {(0, mac, str(LAB_NETWORK[i])) for i in (5, 6)}, {mac}, ())
        result = admin.goto(url + "/admin/" + section)
        assert result.status == 200
        if section in ("inbox", "people"):
            assert admin.locator(".page-heading h1 > .live-indicator").is_visible()
        else:
            assert not admin.locator(".live-indicator").count(), section
        if section == "agreement":
            admin.locator("#receipts > summary").click()
            query = admin.locator("#receipts [data-query]")
            query.fill("No receipt matches this")
            assert admin.locator("#receipts [data-empty]").is_visible()
            query.fill("applicant sample")
            assert admin.locator("#receipts [data-count]").inner_text() == "1"
            admin.locator("#receipts [data-reset]").click()
            assert not query.input_value()
        if section == "patrol":
            assert not admin.locator("#receipts").count()
            admin.locator("#close-patrol > summary").click()
            assert "Started" in admin.locator("#close-patrol").inner_text()
        if section == "plan":
            zone = admin.locator("[name=zone]")
            original = zone.input_value()
            zone.fill("Invalid/Zone")
            admin.get_by_text("Save data plan").click()
            alert = admin.locator("#calculator [role=alert]")
            check_feedback(alert)
            check_cards(admin)
            admin.set_viewport_size({"width": 390, "height": 844})
            check_feedback(alert)
            check_cards(admin, stacked=True)
            assert zone.input_value() == "Invalid/Zone"
            zone.fill(original)
            alert.wait_for(state="hidden")
            admin.set_viewport_size({"width": 1340, "height": 880})
        if section == "network":
            exercise_network(admin, password)
        if section == "alerts":
            exercise_policies(admin)
        if section == "inbox":
            exercise_inbox(admin)
            exercise_alert_history(admin)
        if section == "site":
            admin.evaluate("window.sameSitePage=true")
            assert not admin.locator("[name=vessel]").count()
            admin.locator("#add-service > summary").click()
            add = admin.locator(".service-editor:has([value=add])")
            for name in ("Library", "News"):
                add.locator("[name=title]").fill(name)
                add.locator("[name=url]").fill("https://" + name.lower() + ".example.test/")
                add.get_by_text("Add service", exact=True).click()
                admin.get_by_text(name + ".example.test", exact=False).first.wait_for()
            add.locator("[name=title]").fill("Unsaved draft")
            admin.get_by_role("button", name="Move News up").click()
            admin.get_by_text("1. News · Edit").wait_for()
            assert (
                admin.evaluate("window.sameSitePage")
                and add.locator("[name=title]").input_value() == "Unsaved draft"
            )
        if section == "plan":
            admin.evaluate("window.samePlanPage=true")
            admin.fill("[name=reserve]", "140")
            admin.get_by_text("Save data plan").click()
            check_feedback(admin.locator("#calculator [role=alert]"))
            assert admin.input_value("[name=reserve]") == "140"
            admin.fill("[name=reserve]", "20")
            assert "28.57" in admin.locator("#per-user").inner_text()
            admin.get_by_text("Save data plan").click()
            admin.locator("#saved-message").filter(has_text="Changes saved").wait_for()
            assert admin.evaluate("window.samePlanPage")
            admin.fill("[name=reserve]", "25")
            assert "26.78" in admin.locator("#per-user").inner_text()
        check_layout(admin)
    exercise_accounts(admin, password)
    mobile.get_by_role("button", name="Sign out").click()
    login(mobile, "applicant", crew_password)
    assert mobile.locator("main h1").inner_text() == "Sample Straße Applicant"
    check_usage_polling(mobile)
    assert not mobile.locator("#services[open]").count()
    mobile.locator("#services > summary").tap()
    check_cards(mobile, stacked=True)
    mobile.set_viewport_size({"width": 820, "height": 900})
    check_cards(mobile)
    mobile.set_viewport_size({"width": 390, "height": 844})
    mobile.evaluate("window.sameCrewPage = true")
    assert mobile.locator("#services[open] .service").first.is_visible()
    assert not mobile.locator("#devices[open], #usage-stats[open], #usage-controls[open]").count()
    assert mobile.locator('header a[href="/tips"]').is_visible()
    mobile.locator("#usage-stats > summary").tap()
    check_personal_chart(mobile, "Even pace")
    mobile.locator("#usage-stats > summary").tap()
    check_manual_device_form(mobile)
    controls = mobile.locator("#usage-controls > summary")
    controls.tap()
    assert not controls.locator(".live-indicator").count()
    budget = mobile.locator("#daily-budget")
    budget.get_by_label("Use a daily budget").check()
    budget.locator("[name=reset_time]").fill("17:35")
    budget.locator("[name=zone]").select_option("America/Anchorage")
    budget.get_by_role("button", name="Save daily budget").click()
    controls.get_by_text("left today", exact=False).wait_for()
    controls.locator(".live-indicator").wait_for()
    assert mobile.get_by_label("Daily budget used").is_visible()
    assert budget.locator("[name=reset_time]").input_value() == "17:35"
    assert budget.locator("[name=zone]").input_value() == "America/Anchorage"
    assert not mobile.locator("#devices[open]").count()
    check_layout(mobile)
    controls.tap()
    assert budget.is_hidden() and "17:35" in controls.inner_text()
    assert not controls.locator(".live-indicator").is_visible()
    mobile.locator("#devices > summary").tap()
    mobile.locator("#devices details[data-device] > summary").first.tap()
    mobile.get_by_text("Pause internet", exact=True).click()
    mobile.get_by_text("Resume internet", exact=True).wait_for()
    assert mobile.evaluate("window.sameCrewPage")
    check_layout(mobile)
    assert not mobile.locator('a[href="/admin"], #traffic-control').count()
    assert mobile.request.get(url + "/admin").status == 403
    assert not mobile.get_by_role("heading", name="Overview").count()
    admin.goto(url + "/admin/agreement")
    assert admin.evaluate("document.documentElement.scrollWidth <= innerWidth")
    admin.locator("#receipts > summary").click()
    admin.locator("#search").fill("straße")
    assert "SAMPLE STRASSE APPLICANT" in admin.locator("[data-search]:visible").inner_text()
    with admin.expect_download() as receipt:
        admin.get_by_text("Download PDF", exact=False).first.click()
    assert receipt.value.path().read_bytes().startswith(b"%PDF-")
    admin.goto(url + "/admin/patrol")
    admin.get_by_text("Review and close patrol", exact=True).click()
    admin.fill("input[name=label]", "Test cruise")
    admin.fill("input[name=confirm]", "END PATROL")
    admin.get_by_text("End patrol and save ZIP", exact=True).click()
    admin.wait_for_url("**/patrol?saved=1")
    admin.locator("#archives > summary").click()
    with admin.expect_download() as bundle:
        admin.get_by_text("Download ZIP", exact=True).click()
    with zipfile.ZipFile(bundle.value.path()) as archive:
        assert not archive.testzip()
        assert len([p for p in archive.namelist() if p.endswith(".pdf")]) == 6
        assert "patrol.sqlite3" in archive.namelist()
    admin.get_by_text("Verify or delete archive").click()
    check_layout(admin)
    admin.fill("[name=confirm]", "DELETE")
    admin.fill("[name=current_password]", password)
    admin.get_by_text("Delete this ZIP", exact=True).click()
    admin.get_by_text("Completed patrols will appear", exact=False).wait_for()
    admin.goto(url + "/admin/alerts/history")
    assert admin.locator("#alert-history").is_visible()
    assert not admin.locator("#alert-history [data-search], #alert-history [data-query]").count()
    check_layout(admin)
    admin.goto(url + "/admin")
    admin.get_by_role("link", name="My usage", exact=True).click()
    # The agreement and private-address notices must both precede the balance.
    with patch.object(web.traffic, "device_status", return_value="private"):
        admin.reload()
    warnings = admin.locator(".panel.attention")
    assert warnings.count() == 2
    assert admin.locator(".panel.attention > h2").count() == 2
    assert admin.locator("#device-address .attention").count() == 1
    assert warnings.last.bounding_box()["y"] < admin.locator(".balance").bounding_box()["y"]
    check_layout(admin)
    admin.get_by_text("Review and sign agreement", exact=True).click()
    correct_typed_signature(admin, "/accept", "Test Operator")
    admin.get_by_text("Your devices", exact=True).wait_for()
    check_manual_device_form(admin)
    admin.locator("#services > summary").click()
    check_cards(admin, stacked=True)
    admin.set_viewport_size({"width": 1340, "height": 880})
    open_administration(admin)
    assert admin.evaluate("document.documentElement.scrollWidth <= innerWidth")
    # The previous patrol is closed. A new applicant can now try the typed path.
    mobile.goto(url + "/join")
    new_password = secrets.token_urlsafe()
    fields = dict(
        first_name="Jordan",
        middle_name="Kai",
        last_name="Example",
        username="typed-applicant",
        password=new_password,
        confirm=new_password,
    )
    basic = browser.new_page(java_script_enabled=False)
    basic.set_default_timeout(5000)
    basic.goto(url + "/join")
    for key, value in fields.items():
        basic.locator(f"[name={key}]").fill(value)
    basic.locator("[name=agree]").check()
    basic.locator("[name=typed]").fill("Jordan Kai Exampl")
    basic.get_by_text("Sign and request").click()
    fallback = basic.locator("#signature-error.form-result[role=alert]")
    fallback.wait_for()
    assert "Jordan Kai Example" in fallback.inner_text()
    assert not fallback.locator("button").is_visible()
    check_layout(basic)
    assert basic.locator("[name=agree]").is_checked()
    assert all(not basic.locator(f"[name={key}]").input_value() for key in ("password", "confirm"))
    basic.close()
    correct_typed_signature(mobile, "/join", "Jordan Kai Example", fields)
    check_pending_approval(mobile)
    mobile.get_by_role("button", name="Sign out").click()
    login(mobile, "typed-applicant", new_password)
    check_pending_approval(mobile)
    mobile.get_by_text("Check status", exact=True).click()
    mobile.get_by_text("Still waiting for approval").wait_for()
    pending = mobile.locator("main").inner_text()
    assert "Bring your ID" in pending and "Test Operator" in pending
    assert "browser-check" not in pending
    # A normal approval clears the last request without navigating the admin away.
    admin.goto(url + "/admin/people?status=pending")
    request = admin.locator("tbody[data-username=typed-applicant]")
    request.locator("[data-expand]").click()
    request.locator("form[action*=review] [name=verified]").check()
    request.get_by_role("button", name="Approve", exact=True).click()
    admin.get_by_text("No requests waiting for review.", exact=True).wait_for()
    assert admin.url.endswith("/admin/people?status=pending")
    assert admin.locator("#saved-message").inner_text() == "Changes saved"
    mobile.locator("[data-check-status]").tap()
    mobile.get_by_role("heading", name="Jordan Kai Example").wait_for()
    check_agreement_publish(admin)
    check_layout(mobile)
    assert not errors, errors
    print("PASS  Phone, tablet, landscape and desktop layouts across public, crew and admin views")
    print(
        "PASS  Typed and drawn signature panels, renewal, script-free signup fallback and approval contacts"
    )
    print(
        "PASS  Shared login, crew access restrictions, approvals, test users, PDF and ZIP "
        "downloads, archive deletion and administrator dashboard round trip"
    )


def main():
    if os.geteuid() == 0 or not __debug__:
        raise SystemExit("Run as a regular user with Python assertions enabled.")
    with (
        tempfile.TemporaryDirectory() as work,
        patch.dict(os.environ, LIBERTYBRIDGE_DATA=work),
        socket.socket() as sock,
    ):
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        server = uvicorn.Server(
            uvicorn.Config(
                web.app,
                host="127.0.0.1",
                port=port,
                access_log=False,
                proxy_headers=False,
                log_level="warning",
            )
        )
        worker = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        worker.start()
        try:
            for _ in range(120):
                if server.started:
                    break
                time.sleep(0.05)
            if not server.started:
                raise RuntimeError("No test server")
            with sync_playwright() as pl:
                b = pl.chromium.launch(
                    headless=True, executable_path=os.environ.get("LB_TEST_CHROMIUM")
                )
                try:
                    exercise(b, f"http://127.0.0.1:{port}")
                finally:
                    b.close()
        finally:
            server.should_exit = True
            worker.join(10)


if __name__ == "__main__":
    main()
