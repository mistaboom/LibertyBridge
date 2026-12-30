"""Responsive checks for the current portal view, including unsaved form state."""

# Small phones, wider phones, portrait and landscape tablets, and desktop.
_VIEWPORTS = (
    (320, 640),
    (390, 844),
    (640, 360),
    (768, 1024),
    (844, 390),
    (1024, 768),
    (1152, 864),
    (1440, 900),
    (1920, 1080),
)

# Check the rendered boxes, not individual breakpoints. Text inputs and textareas
# can scroll their own values (including long policy URLs) inside their borders.
_MEASURE = """() => {
    const root = document.documentElement;
    const problems = [];
    const measure = document.createElement('canvas').getContext('2d');
    if (root.scrollWidth > root.clientWidth)
        problems.push('page width ' + root.scrollWidth);
    for (const el of document.querySelectorAll(
        'main, header, footer, .bar, .hero, .panel, .grid, .actions, .table-tools, ' +
        'h1, h2, label, summary, a, button, input, select, textarea'
    )) {
        const rect = el.getBoundingClientRect();
        if (!rect.width || !rect.height) continue;
        const name = el.localName + (el.id ? '#' + el.id : el.name ? '[name=' + el.name + ']' :
            el.classList.length ? '.' + el.classList[0] : '');
        const field = el.matches('input:not([type=checkbox], [type=radio]), textarea, select');
        const style = getComputedStyle(el);
        const size = parseFloat(style.fontSize);
        if (rect.left < -1 || rect.right > root.clientWidth + 1)
            problems.push(name + ' outside viewport');
        if (!field && el.clientWidth && el.scrollWidth > el.clientWidth + 1)
            problems.push(name + ' overflow ' + (el.scrollWidth - el.clientWidth) + 'px');
        if (size < (field ? 16 : 12))
            problems.push(name + ' font ' + size + 'px');
        // A native select can truncate its label without changing scrollWidth.
        if (el.selectedOptions?.length) {
            measure.font = style.font;
            const space = el.clientWidth - parseFloat(style.paddingLeft) - parseFloat(style.paddingRight);
            const arrow = style.appearance === 'none' ? 0 : 14;
            if (measure.measureText(el.selectedOptions[0].text).width + arrow > space + 1)
                problems.push(name + ' truncated selection');
        }
        if (field && rect.width < size * 5)
            problems.push(name + ' too narrow ' + Math.round(rect.width) + 'px');
    }
    return [...new Set(problems)];
}"""


def check_layout(page):
    """Resize in place, then restore the scenario's original viewport."""
    # An HTML retry can expose its feedback before the stylesheets finish loading.
    page.wait_for_load_state("load")
    original = page.viewport_size
    problems = {}
    try:
        for width, height in _VIEWPORTS:
            page.set_viewport_size({"width": width, "height": height})
            if issues := page.evaluate(_MEASURE):
                problems[f"{width}x{height}"] = issues
    finally:
        page.set_viewport_size(original)
    assert not problems, (page.evaluate("location.pathname"), problems)
