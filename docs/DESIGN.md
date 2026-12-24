# Design system

Dark and monochrome, taken from the design mockup.

## Where things live

- **Tokens:** the `:root` block of `crates/exosphere-web/ui/app.css`. Colour, type, spacing, radius, control size, shadow and motion values are defined there.
- **Components:** the class rules under it, and typed builders in `ui/src/ds.ts` (`ds.button`, `ds.pill`, `ds.field`).

## Components

| Component | Variants | Use |
|---|---|---|
| Button `.btn` | `go` (primary), `danger`, `sm` | One primary per view. `danger` for actions that destroy. |
| Pill `.pill` | `ok`, `warn`, `bad` | State, always written in words. |
| Field `.fld` + `.inp` | | Every input has a label. |
| Card `.card`, header `.ch`, body `.pad` | `.pane` (scrolls) | Grouping. Do not nest cards; use `.sub`. |
| Dialog `.dialog` | `ds.confirm`, `ds.ask` | Every confirmation and short question. Never the browser popups. |
| Table `.tbl`, tabs `.tabs`, chip `.chip` | | Lists, sections, filters. |

## Layout

`.wrap` (1280px at most) holds `.grid`: content plus a `--sidebar` column. Below 1100px it becomes one column; below 760px padding tightens.

`index.html` is edited by hand; it is no longer generated from the mockup export. Shared layout classes start with `u-`.

## Rules

1. No raw colour outside `:root` (a test checks this). Use the space and radius tokens too.
2. Every control keeps its focus ring, and touch screens get 44px targets.
3. Motion uses `--fast` and `--ease`, and stops under reduced motion.
4. To add a variant: use existing tokens, add the class, add it to `ds.ts` and this table.

## TypeScript

Edit `ui/src/`, then run `npm ci && npm run build` in `ui/`. Commit the compiled `.js`: building the panel needs only Rust. CI fails if the two differ. The compiler runs in strict mode. Shapes of server data are in `ui/src/types.d.ts`; `$`, `el` and `api` still return `any`, so data from them is not checked.

## No inline styles

The security policy refuses `style="…"` and `style.cssText`; add a class. Setting one property from a script (`el.style.width`) still works. Some pixel sizes in the `u-` classes are not yet tokens.
