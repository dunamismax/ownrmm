# OwnRMM's brand assets

The mark, the wordmark and the artwork of the public site, the console and the README. Every SVG here is drawn by [draw.mjs](draw.mjs): plain shapes, with no font, no `<style>` and no script, so each renders the same everywhere and is allowed as an image by the site's and the console's Content-Security-Policy.

## The idea

The mark is a ring with a gap at the upper right and a dot in the gap. The ring is the server you own, and the *O* of OwnRMM; the mint dot is an agent, online and healthy. The artwork shows the architecture: managed computers around the server, each connecting out to it (the agent never listens), the console above and PostgreSQL below. A mint dot is a healthy device, an amber dot one that needs attention, and a grey dot with a dashed line one that is offline.

## The files

| File | What it is | Used in |
| --- | --- | --- |
| `favicon.svg` | The mark on a navy tile | `site/static/`, `web/static/` |
| `icon-maskable.svg`, `icon-512.png` | The tile, full bleed, with the mark inside the safe zone | `apple-touch-icon.png` (180 px) is rendered from it into both `static/` directories |
| `mark-light.svg`, `mark-dark.svg` | The mark alone, for light and dark backgrounds | Anywhere the mark stands alone |
| `wordmark-light.svg`, `wordmark-dark.svg` | *OwnRMM*, its letters drawn as paths | The site's heading |
| `hero-light.svg`, `hero-dark.svg` | The fleet, the console and the database | The site's header |
| `banner-light.svg`, `banner-dark.svg` | The wordmark beside a small fleet | The top of the README |
| `social-card.svg`, `social-card.png` | 1200 × 630 link preview | GitHub's social preview, uploaded by hand under the repository's settings; the site's `og:image`, copied into `site/static/` |

`favicon.ico` (16, 32 and 48 px) and `apple-touch-icon.png` are written straight into `site/static/` and `web/static/`, and `social-card.png` is copied into `site/static/`. Each light and dark pair is chosen by the reader's colour scheme with `<picture>` and `prefers-color-scheme`, which needs no script.

## The palette

| Name | Light | Dark |
| --- | --- | --- |
| Ink | `#1b2433` | `#e8edf5` |
| Tile (the mark's background, both schemes) | `#18212f` | `#18212f` |
| Healthy (mint) | `#14935f` | `#3ddc97` |
| Attention (amber) | `#b8730a` | `#f5b84a` |
| Console and database (blue) | `#2f6fd6` | `#6ea8fe` |
| Line | `#c6cfdb` | `#34415a` |

The console's own tokens are `P1.8`'s to set, in `docs/design.md`; when they exist, these move to match them.

## Drawing them again

Change `draw.mjs`, never a file it writes, then from the repository root:

```sh
node docs/brand/draw.mjs
```

It needs Node (the version in `site/.node-version`), `rsvg-convert` (librsvg) and ImageMagick's `magick`. The social card's text is set in JetBrains Mono, which must be installed for `rsvg-convert` to find it; no font is committed, and nothing else uses one. Check the result by eye, in both schemes, before committing every file it changed.

## Licenses

Every shape here is original to OwnRMM and released under its [MIT License](../../LICENSE). The one third-party work is the font whose glyphs are rendered into `social-card.png`, recorded in [licenses/brand.md](../../licenses/brand.md).
