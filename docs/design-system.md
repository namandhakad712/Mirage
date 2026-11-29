---
layout: doc
title: "Design System"
description: "The docs site's own design language: tokens, themes, type scale, components, motion and the accessibility guarantees every page inherits."
category: project
order: 10
---

This page documents the site's own design system — the one set of tokens
every page, every component and both themes draw from. It exists for the
same reason the engine's signal table does: when the values are published
and singular, drift is visible.

## Color tokens

Two themes, one token set. Every value below is the real value in
`assets/css/main.css`; the swatch is the token itself.

### Surfaces and structure

| Token | Dark | Light | Role |
| --- | --- | --- | --- |
| `--bg` | #0a0f1a | #f6f8fb | Page background |
| `--surface` | #111a2c | #ffffff | Cards, panels, tables |
| `--surface-2` | #16213a | #eef2f8 | Raised fills |
| `--border` | #1e2a40 | #dde4ee | Hairlines |
| `--border-strong` | #2b3a57 | #c3cee0 | Emphasized edges |

### Text

| Token | Dark | Light | Role |
| --- | --- | --- | --- |
| `--text` | #dce5f2 | #253248 | Body |
| `--text-strong` | #f2f6fc | #131c2e | Headings |
| `--muted` | #8fa0b8 | #5a6b85 | Secondary |
| `--faint` | #74889f | #5f7089 | Fine print, labels |

### Brand and verdicts

| Token | Dark | Light | Role |
| --- | --- | --- | --- |
| `--accent` | #45d6c4 | #0a7a70 | Links, active marks |
| `--accent-strong` | #6ff0dd | #086862 | Hover, emphasis |
| `--amber` | #f0b45c | #b0731d | Cautions, tripwires |
| `--verdict-pass` | #55c98a | #1e8e5a | observe |
| `--verdict-tag` | #e3c95d | #9a7d14 | tag |
| `--verdict-decoy` | #45d6c4 | #0d9488 | decoy_route |
| `--verdict-throttle` | #ef9f5a | #c06a1c | throttle |
| `--verdict-ban` | #f07d7d | #c93d3d | ban |

## Accessibility guarantees

Contrast is a checked property, not a hope. Text-role tokens must clear
WCAG AA (4.5:1 for body-size text) on their theme's `--bg`, and the two
tokens that once failed were corrected rather than argued with:

- Light `--accent` is **#0a7a70** — 4.9:1 on `#f6f8fb`. The previous
  #0d9488 measured 3.52:1 and failed every prose link in light mode.
- `--faint` is **#74889f** dark (5.26:1 on #0a0f1a) and **#5f7089**
  light (4.74:1 on #f6f8fb); the previous light value measured 2.90:1.

Beyond color: every interactive control is reachable by keyboard, the
mobile menu opens exactly one menu (the drawer on doc pages, the dropdown
elsewhere) with `aria-expanded` tracking it, Escape closes whichever is
open, and focus is never trapped by the search overlay.

## Typography

One sans stack (`--font-sans`: system UI stack) and one mono stack
(`--font-mono`) — no webfont downloads, no layout shift. The scale:

| Token | Size | Use |
| --- | --- | --- |
| `--text-xs` | 12px | Eyebrows, kickers, fine print |
| `--text-sm` | 13.5px | Dense UI: sidebar, TOC, tables, card body |
| `--text-base` | 15px | Body |
| `--text-md` | 17px | Subheads, emphasized body |
| larger | 22–34px | Section titles, hero |

Labels and code use the mono stack at 11–12px with letterspacing; body
never drops below 12px anywhere on the site.

## Components

The vocabulary is small on purpose: cards (`.card`, hairline border on
`--surface`), tables (the site's own stripe + dark-header pattern),
chips and badges (verdict colors, one per rung), buttons (`.btn-primary`
on `--accent`, `.btn-ghost` on hairlines), and the doc shell (sidebar +
content + right-hand TOC at desktop; single column with one drawer at
≤880px). Decorative elements never carry meaning alone — a verdict color
always sits next to its word.

## Motion

Motion follows three rules, and the WebGL hero is the reference
implementation:

1. **It never gates content.** The page is complete with JavaScript off;
   the entrance animation sets initial states only after GSAP is
   confirmed loaded, so a failed script renders a complete, still page.
2. **It respects `prefers-reduced-motion`.** Reduced-motion users get
   one static frame of the hero — a composed frame, not a broken one —
   and no entrance or scroll animation at all.
3. **It stops when unwatched.** The hero pauses when scrolled out of
   view or when the tab is hidden; a context loss degrades to the
   static mark and never recovers mid-session.

The hero itself is raw WebGL (no library): a rotating octahedron
wireframe with a flat-shaded core and drifting dust, drawn with design
tokens re-read on theme change. The entrance and scroll reveals are
GSAP — vendored, not CDN'd: the unmodified `gsap@3.13.0` dist file ships
in `assets/js/vendor/` with its license banner intact, because the site
loads nothing from third parties, ever.

## Dependency policy

Zero runtime dependencies on third parties is a standing rule, and the
one exception (GSAP) is a vendored copy inside the repository, served
from the same origin as everything else, with its license file header
preserved. The site makes no external font, script, analytics or image
requests; every asset it uses is in the tree.
