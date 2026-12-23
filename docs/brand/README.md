# OwnRMM's brand assets

[draw.mjs](draw.mjs) draws the assets for the public site, console and README. Its SVGs are made of shapes, with no scripts, stylesheets or fonts. Only the source for the social card uses a font. The site serves that card as a PNG.

## The mark

Three blue facets form an open cube around a hexagonal centre. The gaps separate the facets even at favicon size. The illustration puts the same mark on the server, with four managed computers connected to it: two small machines, a laptop and a workstation. The blue lines represent connections, and carry no information about device health.

## The files

| File | What it is | Used in |
| --- | --- | --- |
| `favicon.svg` | The white mark on a blue tile | `site/static/`, `web/static/` |
| `icon-maskable.svg`, `icon-512.png` | The tile, full bleed, with the mark inside the safe zone | `apple-touch-icon.png` (180 px) is rendered from it into both `static/` directories |
| `mark-light.svg`, `mark-dark.svg` | The mark alone, for light and dark backgrounds | Anywhere the mark stands alone |
| `wordmark-light.svg`, `wordmark-dark.svg` | *OwnRMM*, its letters drawn as paths | The headers of the site and the console |
| `hero-light.svg`, `hero-dark.svg` | The server and four managed computers | The site introduction |
| `banner-light.svg`, `banner-dark.svg` | The wordmark beside the same illustration | The top of the README |
| `social-card.svg`, `social-card.png` | 1200 × 630 link preview | GitHub's social preview, uploaded by hand under the repository's settings; the site's `og:image`, copied into `site/static/` |
| `console-light.png`, `console-dark.png` | The console's device list with made-up machines | The site and the README; copied into `site/static/` |
| `compliance-light.png`, `compliance-dark.png` | The console's Defender compliance table with made-up machines | The site; copied into `site/static/` |

`favicon.ico` (16, 32 and 48 px) and `apple-touch-icon.png` are written straight into `site/static/` and `web/static/`, and `social-card.png` is copied into `site/static/`. Each light and dark pair is chosen by the reader's colour scheme with `<picture>` and `prefers-color-scheme`, which needs no script.

## The palette

| Name | Light | Dark |
| --- | --- | --- |
| Wordmark text | `#101a34` | `#f1f5ff` |
| Mark | `#2056ed` | `#81a6ff` |
| Icon background | `#2056ed` | `#2056ed` |
| Banner background | `#f6f9ff` | `#0c1529` |
| Grid | `#adc3ed` | `#415780` |
| Connections | `#567ff9` | `#659aff` |

The console's colour tokens start from these text, accent and background colours and add the rest: [design.md](../design.md#3-colour-tokens) lists every token, and `web/src/lib/design/tokens.css` holds them.

## Drawing them again

Change `draw.mjs`, never a file it writes, then from the repository root:

```sh
node docs/brand/draw.mjs
```

It needs Node (the version in `site/.node-version`), `rsvg-convert` (librsvg) and ImageMagick's `magick`. The social card's text is set in JetBrains Mono, which must be installed for `rsvg-convert` to find it; no font is committed, and nothing else uses one. Check the result by eye, in both schemes, before committing every file it changed.

## Taking the console's pictures again

[console.mjs](console.mjs) photographs the built console and answers its requests with made-up data. No server, database or real machine is involved. Run it when the device or compliance page changes, from the repository root:

```sh
(cd web && pnpm install --frozen-lockfile && pnpm build) && node docs/brand/console.mjs
```

It needs the Chromium that `web/` installs for Playwright, and `magick`. The tenant, machines and people in it are invented. Keep it that way: a real hostname never goes in a picture. If what a picture shows changes, change its `alt` text on the site too, and in the README for the device list.

## Licenses

Every shape here is original to OwnRMM and released under its [MIT License](../../LICENSE). The one third-party work is the font whose glyphs are rendered into `social-card.png`, recorded in [licenses/brand.md](../../licenses/brand.md).
