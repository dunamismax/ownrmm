# The console's design

How the operator console looks, and the rules that keep it readable in both themes. The colours are in [web/src/lib/design/tokens.css](../web/src/lib/design/tokens.css), the components in [web/src/lib/design/kit.css](../web/src/lib/design/kit.css), and the `/style` page of the console shows every one of them in the theme chosen there. The mark, the wordmark and the artwork are in [brand/](brand/README.md).

Started by `P1.8a` (2026-12-13) with the tokens, the themes and the first components. A step that adds a component adds it to `kit.css`, to `/style` and to this file in one commit.

Contents:

1. [Seeing it](#1-seeing-it)
2. [Themes](#2-themes)
3. [Colour tokens](#3-colour-tokens)
4. [Contrast](#4-contrast)
5. [Type, shape and space](#5-type-shape-and-space)
6. [Components](#6-components)
7. [Rules](#7-rules)
8. [What is checked, and where](#8-what-is-checked-and-where)
9. [What remains](#9-what-remains)

## 1. Seeing it

From `web/`, with the packages installed:

```sh
pnpm build && pnpm preview        # then open http://127.0.0.1:4197/style
```

The page needs no server behind it. The switch at its top holds the page to the light or the dark theme, or lets it follow the system again. It is the same page the browser tests measure.

## 2. Themes

There is one set of tokens. Each is declared once, on one line, with a light and a dark value:

```css
--accent: light-dark(#2056ed, #81a6ff);
```

- **Which value applies** is decided by the page's `color-scheme`. `:root` declares `light dark`, so the console follows the operator's system setting. An operator who chooses a theme sets `data-theme="light"` or `data-theme="dark"` on `<html>`, which narrows `color-scheme` to that one.
- **The choice** is one of `system`, `light` and `dark` (`web/src/lib/design/theme.ts`, shown by `ThemeSwitch.svelte`). `light` and `dark` are kept in the browser's local storage under `ownrmm.theme`; `system` removes the entry. It is a preference of that browser and is never sent to the server. A browser that refuses storage still gets the theme until the page is left.
- **No flash of the other theme.** `web/static/theme.js` is loaded from `<head>` as a classic script and applies a stored choice before the first paint. It is a file because the Content-Security-Policy allows no inline script ([security.md](security.md#7-response-headers)).
- **No `dark:` variant and no second stylesheet.** A component names a token and is right in both themes. The one thing that asks which theme is in force is an image drawn once for each: the classes `only-light` and `only-dark` in `kit.css` show the right one, as `Wordmark.svelte` does.

## 3. Colour tokens

The light and dark surface, text and accent colours are the brand's ([brand/README.md](brand/README.md#the-palette)). The status colours were chosen for this file and measured as [section 4](#4-contrast) shows.

| Token | Light | Dark | Used for |
| --- | --- | --- | --- |
| `--surface` | `#ffffff` | `#0c1529` | The page |
| `--surface-raised` | `#f6f9ff` | `#131f3a` | Panels, table headings and quiet buttons |
| `--surface-sunken` | `#eef3fc` | `#091022` | Text fields and code |
| `--ink` | `#101a34` | `#f1f5ff` | Text |
| `--muted` | `#495973` | `#b7c6e1` | Secondary text, hints and offline status |
| `--line` | `#dbe3f1` | `#2a3c5b` | Dividers between rows and around panels: decoration only |
| `--line-strong` | `#7183a3` | `#6b80a6` | The edge of a control, which must be seen to find it |
| `--accent` | `#2056ed` | `#81a6ff` | Links, the focus ring, the primary button and information |
| `--accent-strong` | `#1743c4` | `#a5c0ff` | The accent under the pointer |
| `--on-accent` | `#ffffff` | `#0c1529` | Text on the accent |
| `--accent-soft` | `#e4ecff` | `#1b2d57` | A selected row and an information badge |
| `--ok` | `#0f6b3c` | `#5fd39a` | Healthy status |
| `--ok-soft` | `#e1f5ea` | `#0f2e24` | The background of a healthy badge |
| `--warn` | `#8a5200` | `#f2b65c` | A warning |
| `--warn-soft` | `#fff1d6` | `#33250c` | The background of a warning badge |
| `--critical` | `#b3261e` | `#ff8f85` | An error, a critical status and the destructive button |
| `--critical-soft` | `#fde8e6` | `#3a1519` | The background of a critical badge |
| `--on-critical` | `#ffffff` | `#2a0a0a` | Text on the destructive button |

In a component, a token is a custom property (`var(--accent)`) or a utility of the same name (`bg-accent`, `text-accent`, `border-accent`). Tailwind's own palette is switched off in `web/src/app.css`, so a utility cannot name a colour that is not in this table.

## 4. Contrast

Every pairing of tokens a component may make, with its contrast ratio as WCAG 2.2 defines it (relative luminance, then `(L1 + 0.05) / (L2 + 0.05)`). Text needs 4.5:1 (success criterion 1.4.3). What must be seen to find or operate a control, such as the edge of a text field, needs 3:1 (1.4.11). A ratio is rounded down to two places, so a figure here never reads better than the colours are.

| Pairing | Light | Dark | Needs |
| --- | --- | --- | --- |
| `ink` on `surface` | 17.22 | 16.66 | 4.5 |
| `ink` on `surface-raised` | 16.33 | 14.97 | 4.5 |
| `ink` on `surface-sunken` | 15.46 | 17.35 | 4.5 |
| `ink` on `accent-soft` | 14.54 | 12.33 | 4.5 |
| `ink` on `ok-soft` | 15.13 | 13.39 | 4.5 |
| `ink` on `warn-soft` | 15.42 | 13.64 | 4.5 |
| `ink` on `critical-soft` | 14.64 | 14.79 | 4.5 |
| `surface` on `ink` | 17.22 | 16.66 | 4.5 |
| `muted` on `surface` | 7.09 | 10.54 | 4.5 |
| `muted` on `surface-raised` | 6.72 | 9.47 | 4.5 |
| `muted` on `surface-sunken` | 6.37 | 10.98 | 4.5 |
| `accent` on `surface` | 5.80 | 7.64 | 4.5 |
| `accent` on `surface-raised` | 5.50 | 6.87 | 4.5 |
| `accent` on `surface-sunken` | 5.21 | 7.96 | 4.5 |
| `accent` on `accent-soft` | 4.90 | 5.66 | 4.5 |
| `accent-strong` on `surface` | 7.96 | 10.02 | 4.5 |
| `accent-strong` on `surface-raised` | 7.55 | 9.01 | 4.5 |
| `on-accent` on `accent` | 5.80 | 7.64 | 4.5 |
| `on-accent` on `accent-strong` | 7.96 | 10.02 | 4.5 |
| `ok` on `surface` | 6.58 | 9.75 | 4.5 |
| `ok` on `surface-raised` | 6.24 | 8.77 | 4.5 |
| `ok` on `surface-sunken` | 5.91 | 10.16 | 4.5 |
| `ok` on `ok-soft` | 5.78 | 7.84 | 4.5 |
| `warn` on `surface` | 6.38 | 10.06 | 4.5 |
| `warn` on `surface-raised` | 6.05 | 9.04 | 4.5 |
| `warn` on `surface-sunken` | 5.73 | 10.48 | 4.5 |
| `warn` on `warn-soft` | 5.72 | 8.23 | 4.5 |
| `critical` on `surface` | 6.53 | 8.24 | 4.5 |
| `critical` on `surface-raised` | 6.19 | 7.40 | 4.5 |
| `critical` on `surface-sunken` | 5.87 | 8.58 | 4.5 |
| `critical` on `critical-soft` | 5.55 | 7.31 | 4.5 |
| `on-critical` on `critical` | 6.53 | 8.30 | 4.5 |
| `line-strong` on `surface` | 3.83 | 4.55 | 3.0 |
| `line-strong` on `surface-raised` | 3.63 | 4.09 | 3.0 |
| `line-strong` on `surface-sunken` | 3.44 | 4.74 | 3.0 |

- **A pairing that is not in this table is not used.** A component that needs one adds it to `PAIRS` in `web/src/lib/design/contrast.ts` first, and the tests then measure it in both themes.
- **`line` is decoration.** It divides rows and outlines panels, and is under 3:1 on purpose. It never marks the edge of something an operator must find: that is `line-strong`. A test holds `line` out of the pairings.
- **The focus ring** is `accent`, 2 pixels wide and 2 pixels clear of the control, on `surface`, `surface-raised` and `surface-sunken`. Those three pairings are in the table at the level of text, above the 3:1 a focus indicator needs.
- **Status is never colour alone** (1.4.1). A badge carries its word, a link is underlined, and an invalid field has an error in words.

## 5. Type, shape and space

- **Fonts are the system's own.** `--font-sans` is `ui-sans-serif, system-ui, -apple-system, 'Segoe UI', sans-serif` and `--font-mono` is `ui-monospace, 'SF Mono', 'Cascadia Mono', Menlo, Consolas, monospace`. No font file is shipped or fetched, so no request leaves the console's origin for one.
- **Sizes** are in `rem`, from the reader's own setting: 2rem for a page title, 1.25rem for a section heading, 1rem for body text and what is typed into a field, 0.875rem in tables and on buttons, 0.8125rem for a hint or an error, and 0.75rem in a badge. Nothing is smaller.
- **Numbers that are compared** (counts, sizes, times, versions) use `font-variant-numeric: tabular-nums` and are right-aligned, so a column does not jitter as values change. `.numeric` does both in a table.
- **Identifiers** (a device's name is not one; a UUID, a hash, a version, a path is) are set in `--font-mono`.
- **Corners** are `--radius-control` (0.375rem) on a control and `--radius-panel` (0.625rem) on a panel or a table's frame. A badge is a pill.
- **Space** is Tailwind's scale, in steps of 0.25rem.
- **A control is at least 2.5rem tall** (2rem inside the theme switch), above the 24 pixels WCAG 2.2 asks of a target (2.5.8).

## 6. Components

Each is a class in `kit.css` and is shown on `/style`.

| Component | Classes | Notes |
| --- | --- | --- |
| Button | `button`, with `button-primary` or `button-danger` | One primary action on a view. The plain button is the quiet one. A destructive button says what it destroys. `disabled` is the attribute, not a class |
| Field | `field` around a `label`, an `input`, `select` or `textarea` (optional `code-input`), then `field-hint` or `field-error` | The label is above and always visible. An error is words, joined to the input with `aria-describedby`, and the input carries `aria-invalid="true"`, which thickens its edge in `critical` |
| Status badge | `badge`, with `badge-ok`, `badge-warn`, `badge-critical` or `badge-info` | The plain badge is for offline and unknown. The word is the status |
| Panel | `panel` | A raised surface with a decorative edge |
| Table | `data-table` inside `table-scroll` | `table-scroll` is a `role="region"` with a name and `tabindex="0"`, so a table too wide for a phone scrolls inside it and the keyboard can reach it. Row headings are `th scope="row"`. A selected row carries `aria-selected="true"` |
| Theme switch | `ThemeSwitch.svelte` | Three radio buttons in a `fieldset`, operated with the arrow keys |
| Wordmark | `Wordmark.svelte` | The drawing for the theme in force |
| Notice | `notice`, with `notice-ok`, `notice-warn`, `notice-critical` or `notice-info` | Status or error banner in words; uses `role="status"` or `role="alert"` |
| Secret box | `secret-box` around `.secret-value` | Monospace display on `surface-sunken` for a one-time setup token or pending TOTP seed |
| Dialog | `dialog` on a native `<dialog>` | Modal prompt (such as step-up), opened with `showModal()` so Escape and focus trapping work natively |
| Navigation link | `nav-link` | Top-bar link; `aria-current="page"` highlights the active route |
| Skip link | `skip-link` | Visually hidden until `:focus-visible`, then pinned top-left in `on-accent` on `accent` to bypass the top bar to `#main-content` |
| Checkbox | `check` around an `input[type="checkbox"]` | Labelled checkbox with a 2.5rem target height |
| Tabs | `tabs` (`role="tablist"`) around `tab` (`role="tab"`) | Section switcher; `aria-selected="true"` marks the active tab |
| Key-value grid | `kv-grid` on `<dl>` with `kv-item`, `kv-label` (`<dt>`) and `kv-value` (`<dd>`) | Responsive structured metadata layout for device and inventory details |
| Code block | `code-block` on `<pre>` | Read-only monospace block on `surface-sunken` for script bodies and structured text (`tabindex="0"` when scrollable) |
| Job output log | `output-log` with `output-stderr` | Scrollable, keyboard-focusable (`tabindex="0"`) monospace plain-text viewer for live and stored script output; stderr carries an explicit text prefix beside `critical` on `surface-sunken` |
| Terminal | `TerminalView.svelte` (`P4.3`) | The view of one interactive terminal, with styles of its own because nothing else has them: a grid of text in `--font-mono` on `surface-sunken`, in the seven kinds of text and six grounds of [terminal.md](spec/terminal.md), RT-60. It sizes itself to its place and scrolls inside itself. The text field that holds the keyboard shows the focus ring on the whole frame, and itself only while an input method composes |

## 7. Rules

1. **A colour is a token.** No hexadecimal colour, `rgb()` or named colour appears in a component, a page or a utility class.
2. **No inline style.** The Content-Security-Policy refuses a `style` attribute and a `<style>` element, and the build fails on a `style:` directive. A size or colour that depends on data is an SVG attribute or one of a fixed set of classes.
3. **Text from an endpoint or the server is text.** No `{@html}`: the build fails on one.
4. **Everything works by keyboard,** in the order it reads, with a visible focus ring. Nothing removes `outline` without replacing it.
5. **Motion is optional.** The kit has none yet. A component that adds some turns it off under `prefers-reduced-motion: reduce`.
6. **Nothing is fetched from another origin:** no font, icon set, image or script.
7. **Fixtures are synthetic.** A device, site or person shown on `/style` or in a test does not exist.

## 8. What is checked, and where

| Check | Where |
| --- | --- |
| `tokens.css` declares exactly the tokens the kit names, each as two six-digit colours | `web/src/lib/design/tokens.spec.ts` (`pnpm test`) |
| Every pairing of [section 4](#4-contrast) meets its minimum in both themes, from the values in `tokens.css` | The same file |
| The tables of sections 3 and 4 are what `tokens.css` gives, row for row | The same file. It fails when this document and the stylesheet differ |
| `theme.js` and `theme.ts` use the same key, attribute and values | `web/src/lib/design/theme.spec.ts` |
| In each of the five browser projects and both themes, every pairing on `/style` resolves to the colours of `tokens.css` and meets its minimum, as the browser computed them | `web/e2e/style.e2e.ts` (`pnpm e2e`) |
| `/style`, `/`, `/setup`, and all authenticated console routes (including all 7 device inventory tabs, script editor, live job output, and both audit chains) pass axe's WCAG 2.2 AA rules in both themes, work by keyboard alone, reflow at 320px/640px, and emit no console error, inline script/style, or foreign request | `web/e2e/style.e2e.ts`, `web/e2e/placeholder.e2e.ts`, `web/e2e/accessibility.e2e.ts`, `web/e2e/rollouts-flows.e2e.ts` (`/rollouts`), [docs/console-accessibility.md](console-accessibility.md) |
| A chosen theme overrides the system's, survives a reload, and `System` gives the page back to the system | `web/e2e/style.e2e.ts` |
| No built page or stylesheet holds an inline script or style or reaches another origin | `web/scripts/check-csp.js`, the last step of `pnpm build` |

## 9. What remains

- **The owner has not reviewed the kit.** `P1.8a` built it for that review.
- **The core Phase 1 console pages are built.** `P1.8b` added sign-in, operator setup, operator management, account factor management, audit log, navigation, notices, secret boxes, checkboxes and modal dialogs; `P1.8c` added sites, enrollment tokens, the live fleet and tenant device tables, tenant software search, the device detail and inventory viewer, tenant archiving, tabs and key-value grids; `P1.8d` added the tenant and global script libraries, job creation and cancellation, live `ownrmm.operator.v1` job output streaming, auditor output restriction, code blocks and job output logs.
- **No icons.** The kit has no icon set. One is chosen when a page needs an icon, drawn as SVG in the repository, and recorded in `licenses/`.
- **WCAG 2.2 AA audit complete (`P1.8`, 2026-12-15).** Keyboard focus (including `.skip-link`), 200%/400% zoom reflow (`640px`/`320px`), contrast in both themes, error associations, live status announcements, and a live Windows 11 Pro `26H2` lab VM run are recorded in [docs/console-accessibility.md](console-accessibility.md).
- **A destructive button's hover** is an underline, not a second colour: the palette has one `critical`.
