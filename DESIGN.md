# Vericull: Design System Contract (`Refero 4e3b4717-84c8-4599-baaf-a343c3d619b6`)

Grounded in the Refero style specification `https://styles.refero.design/style/4e3b4717-84c8-4599-baaf-a343c3d619b6` (*"Warm parchment atelier lit by embers"*).

## 1. Non-Negotiable Visual Rules (`check_site.mjs` Enforced)

1. **Warm Paper Neutral Hierarchy (No `#ffffff` or `#000000` Fills or Text; Shadow Alpha Excepted)**:
   - Canvas (Level 1): `#f7f7f4` (**Parchment**)
   - Card & Workbench Surface (Level 2): `#f2f1ed` (**Bone**)
   - Elevated / Secondary Button / Gate Tile (Level 3): `#e6e5e0` (**Linen**)
   - Hairline Rule / Divider (Level 4): `#cdcdc9` (**Stone**) and `color-mix(in oklab, #26251e 8%, transparent)`
   - Primary Text & Primary Filled CTA: `#26251e` (**Ink**) with `#f7f7f4` text
   - Secondary Body / Table Text: `#62625b` (**Driftwood**)
   - Muted Labels / Icons / CLI Prompt (`$`): `#5e5d59` (**Ash**), Captions: `#666665` (**Mist**)
   - The three text greys were darkened on 2026-11-14 so that body-size text reaches WCAG AA 4.5:1 on Parchment, Bone and Linen. Before the change they measured 3.50 (`#84847e`), 4.06 (`#7a7974`) and 2.41 (`#a1a19f`) on Parchment. Driftwood now matches the secondary text of Vericull NTSB.
2. **Chromatic Restraint**:
   - `#f54e00` (**Ember**): Rules, borders, and small decorative marks **ONLY**; never used as a button background, card fill, or large surface. Text in this hue (inline links, eyebrow emphasis) uses `#b33f0a` (**Ember Text**).
   - `#c08532` (**Amber**), `#34785c` (**Forest**), `#1f8a65` (**Verdant**), `#cf2d56` (**Crimson**): Reserved strictly for in-workbench mockup actions and verification tags (`CONFIRMED`, `REJECTED`) as fills and borders. Text in these hues uses `#865d23` (**Amber Text**), `#1a7254` (**Verdant Text**), and `#bd294f` (**Crimson Text**), each 4.5:1 or better on the three paper grounds.
   - `::selection`: `#8BC4F8`.
3. **4px Paper-Cut Geometry**:
   - `border-radius: 4px` on every button, card, input, terminal snippet, and workbench container (`8px` allowed only on modal dialogs if any; no `rounded-2xl` cards). No `999px` pill shapes except three named navigation controls introduced on 2026-11-14: the sticky glass pill bar (`.site-nav--glass`), its Menu button, and the EN | KR switch inside the Menu panel. Every pill rule sits in the "Glass pill bar" block of `site.css` and turns off when `NAV_GLASS = False`. Concentric-curve and quiet-depth criteria: nested curves stay concentric, one edge language leads and depth stays quiet, controls in one row share a height, reduced motion keeps meaning, an overlay closes on Escape and returns focus.
   - No gradients, no neon glows, and no glassmorphism outside the navigation bar while `NAV_GLASS = True`. Product workbench depth uses warm double-layer paper shadow (black alpha excepted from the `#000000` fill/text rule): `0 28px 70px rgba(0, 0, 0, 0.14), 0 14px 32px rgba(0, 0, 0, 0.10), 0 0 0 1px rgba(38, 37, 30, 0.08)`.
4. **Whisper-Weight Typography (`font-weight: 400` on ALL Headings)**:
   - UI & Display Sans: Self-hosted OFL `Public Sans` (`Pretendard` subset on `/ko/`), weight `400` on every `h1`, `h2`, `h3`, `h4` with progressively tighter tracking:
     - `72px` display: `line-height: 1.1`, `letter-spacing: -0.03em`
     - `36px` heading-lg: `line-height: 1.2`, `letter-spacing: -0.02em`
     - `26px` heading: `line-height: 1.25`, `letter-spacing: -0.012em`
     - `22px` heading-sm: `line-height: 1.3`, `letter-spacing: -0.005em`
     - `14px` body-sm / nav / CTA: `line-height: 1.5`, `letter-spacing: 0.01em`
   - Editorial Serif: Self-hosted OFL `EB Garamond` (`17px–19px`, weight `400`, `line-height: 1.45`) on editorial lead paragraphs and section subheadings, kept away from UI buttons and navigation.
   - Technical Monospace: Self-hosted OFL `Red Hat Mono` (`12px–13px`, `tabular-nums`) on all byte spans, FNV-1a64/SHA-256 digests, CLI commands, file tabs, and metadata tags.
