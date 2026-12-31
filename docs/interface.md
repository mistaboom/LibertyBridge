# Portal interface guide

Start with the [Accounts](accounts-preview.png) and [Domain alerts](policy-preview.png) examples. Both use the same page heading, review card and table. Their editors have different permissions, actions and validation.

## Adding a view

- Keep each navigation group as a heading and each page focused on one task. Register the page in `libertybridge/admin_pages.py`. Keep authentication and access checks in the web handler. Prepare the view in a section function and load page-specific assets in `templates/admin.html`.
- Use `page_heading` and `disclosure` from `templates/sections.html`. Put a creation form in the heading when the page adds records. Supply one descriptive heading per page. Use `reading` for a label and value, with an optional warning, link or element ID.
- Use the color, type, spacing and control variables in `static/app.css`. Keep the admin layout in `admin.css` and shared directory rules in `table.css`. Account and policy editors have their own stylesheets. The dashboard and Overview share the chart and ranking styles. Pair status colors with text that explains the state.
- For an actionable queue, use the same `ReviewLink` in the initial page and the refresh response. Include `review_banner.html` above the directory even at zero so new work can appear. Link directly to the filtered queue or Inbox section.
- Render the Inbox badge with `pending_count`. The Administration link on My usage and Data tips shows the total when an administrator loads the page. The collapsed navigation button mirrors the Inbox count when the navigation refreshes. Keep these counts out of public and crew views.

## Serving and updating components

Use `load` from `templates/assets.html` for styles and deferred scripts, or `usage()` for the shared charts and rankings. Use `asset_urls['mark.svg']` for a versioned image. The portal reads public CSS, JS and SVG files in `static/` once at startup. Restart a local development server after editing them. Each changed file gets a new URL based on its contents. Existing unversioned links still work. Only matching versioned assets get a long browser cache lifetime. Portal pages and status responses remain uncached.

Keep imported Jinja macros free of top-level rendering. For example, `traffic_panels.html` defines reusable panels and `traffic_status.html` assembles only the panels needed by a status request. Rendering content in the imported template would also build it when a caller needed just one macro.

## Directories and forms

Use `directory` from `templates/table.html` for sortable records. Each column supplies its data key, heading, sort type and initial direction. Give each record a stable ID and keep its summary and editor in one table body. Use raw numbers for sorting and the shared volume filters for display. Use `data_amounts.py` for editable amounts so display rounding never changes a saved limit.

The caller supplies the toolbar, rows and content after the table. Use `search`, `filter`, `summary`, `expand`, `details` and `empty` for those parts. Use `list_tools` for a simple searchable list such as signed agreements. For a filtered list, combine `search`, `filter` and `summary` as in Alert history. Only mark the list with `data-list` when it contains controls. Preserve a usable HTML action for every row before enabling browser controls.

Use the directory’s available width for layout. Below the full table width, headers become sort controls. Label numeric cells with `data-label` so figures keep their meaning beside the name or stacked below it. Use `choices` with native radio buttons for long alternatives such as identity matches. Short alternatives can use a select.

Use `identity.html` for names, usernames, passwords and administrator confirmation. Use `select_field` from `fields.html` for fixed choices and `toggle` for On or Off. Pass the saved or retried selection explicitly. When a choice makes another input mandatory, `requireWhen(select, value, field)` updates visibility, validation and submission together, including after a form reset. Keep the server checks and HTML fallback.

Render correctable errors with `feedback.html`. In `form_retries.py`, allowlist fields that can be returned to the browser. Keep passwords, setup codes and other secrets out of responses.

Name the regions a successful save can replace with `data-refresh`. Only opt ordinary row editors into `data-preserve`. Retain their original revision so concurrent changes can be detected. Approval and deletion always need fresh controls. Bind expensive editors on `lb:row` when the table exposes them. Load these listeners before `table.js` so an initially open row also works.

Use `refreshViews.watch` and `refreshViews.read` for read-only polling. Return `false` from the check or its error handler to stop. Use `refreshViews.replace` for a read-only fragment. It skips detached or unchanged content and leaves focused content alone unless given a safe focus selector. Leave active reviews and draft fields alone.

When a preset replaces a directory or a filter is cleared, focus its result count. A background refresh can restore focus to the control the user was already using. Give each such control a stable `data-poll-focus` key unique within the refreshed region. Keep editors out of this set so polling pauses during changes.

## Checks

Use the repository's EditorConfig settings and run `ruff format --check .` and `ruff check .` with a development copy of Ruff. Regenerate the offline indexes with their existing tools. Ruff is optional on the development machine and the appliance does not need it.

Run `python3 -B -m unittest discover -s tests` and `python3 -B -m tools.browser_check` from the checkout. Use `check_layout` from `tools/browser_layout.py` on representative states, including expanded panels. It checks phone, landscape, tablet and desktop widths, then restores the original viewport. Exercise keyboard navigation, light and dark colors, empty lists, conflicting edits and HTML fallbacks. Use synthetic identities and isolated storage. See [Software and tests](../README.md#software-and-tests) for dependencies and the virtual bridge lab.
