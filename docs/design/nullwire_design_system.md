---
name: "NullWire — Precision Privacy Design System"
description: "Minimalist, calm, deep AMOLED dark-mode design system for a zero-storage, end-to-end encrypted messenger."
---

## Overview

NullWire is a private, zero-storage, end-to-end encrypted messenger for close friends. The interface embodies calm, precision privacy-first engineering—inspired by Linear, Signal, and Teenage Engineering. It avoids cyberpunk clichés, neon glows, and visual noise in favor of deep AMOLED surfaces, crisp 1px hairline borders, disciplined typographic hierarchy, and unmistakable cryptographic status signals.

## Colors

The palette is built on a deep AMOLED dark ground (`#090A0C`) with two restrained tonal elevation steps (`#121418` and `#191C22`) separated by crisp 1px `#242830` hairline borders. Functional accents are strictly semantic: muted emerald (`#22C55E`) for verified E2EE states, active relay telemetry, and primary compose actions; warm amber (`#F59E0B`) for queued or offline peer transfers.

- **Primary (Verified Emerald):** `#22C55E` — reserved for verified E2EE shields, active relay indicators, unread counts, and the primary compose action. Paired with `#090A0C` foreground text/icons.
- **Warning (Queued Amber):** `#F59E0B` — reserved for offline/queued peer states.
- **Surfaces & Borders:** `#090A0C` canvas, `#121418` elevated bars/inputs, `#191C22` subtle avatars/cards, `#242830` 1px hairline dividers.
- **Text:** `#F4F5F7` primary off-white text, `#8E95A2` secondary muted text.

```yaml
colors:
  primary: "#22C55E"
  on-primary: "#090A0C"
  primary-container: "#0F291A"
  on-primary-container: "#6BFF8F"
  warning: "#F59E0B"
  on-warning: "#090A0C"
  warning-container: "#2A1B05"
  on-warning-container: "#FFB95F"
  danger: "#EF4444"
  on-danger: "#090A0C"
  surface: "#090A0C"
  surface-video: "#0D1014"
  surface-sidebar: "#0F1115"
  surface-elevated: "#121418"
  surface-card: "#191C22"
  surface-active-row: "#191D24"
  surface-segment-active: "#1F242D"
  qr-frame: "#FFFFFF"
  on-qr-frame: "#090A0C"
  bubble-incoming: "#161920"
  bubble-outgoing: "#142B22"
  on-surface: "#F4F5F7"
  on-surface-muted: "#8E95A2"
  outline: "#242830"
  outline-desktop: "#22262E"
  outline-subtle: "#1A1D24"
  outline-outgoing: "#1E4635"
  outline-pip: "#2D333D"
  member-sky: "#38BDF8"
```

## Typography

NullWire pairs **Inter** for clean, neutral UI copy with **JetBrains Mono** (using `tabular-nums`) for timestamps, relay latency telemetry, file sizes, and cryptographic status tags.

```yaml
typography:
  headline-lg:
    fontFamily: "Inter"
    fontSize: 20px
    fontWeight: 600
    lineHeight: 26px
    letterSpacing: -0.3px
  title-md:
    fontFamily: "Inter"
    fontSize: 15px
    fontWeight: 600
    lineHeight: 20px
    letterSpacing: -0.15px
  body-md:
    fontFamily: "Inter"
    fontSize: 14px
    fontWeight: 400
    lineHeight: 20px
    letterSpacing: 0px
  body-sm:
    fontFamily: "Inter"
    fontSize: 13px
    fontWeight: 400
    lineHeight: 18px
    letterSpacing: 0px
  label-md:
    fontFamily: "Inter"
    fontSize: 12px
    fontWeight: 500
    lineHeight: 16px
    letterSpacing: 0px
  label-sm:
    fontFamily: "Inter"
    fontSize: 11px
    fontWeight: 500
    lineHeight: 14px
    letterSpacing: 0.1px
  mono-md:
    fontFamily: "JetBrains Mono"
    fontSize: 12px
    fontWeight: 500
    lineHeight: 16px
    letterSpacing: 0px
    fontFeature: "'tnum' 1"
  mono-sm:
    fontFamily: "JetBrains Mono"
    fontSize: 11px
    fontWeight: 500
    lineHeight: 14px
    letterSpacing: 0.2px
    fontFeature: "'tnum' 1"
```

## Layout & Spacing

Mobile-first single-column layout (`390px` reference viewport) built on a strict `4px` base grid. Horizontal page padding is `16px`, interactive list rows maintain at least `48px` touch targets (typically `68px–72px` total row height with `12px` vertical padding), and top/bottom navigation bars are compact (`56px`).

```yaml
spacing:
  xs: 4px
  sm: 8px
  md: 12px
  lg: 16px
  xl: 24px
  2xl: 32px
```

## Elevation & Depth

Performance-conscious, zero-blur, zero-heavy-shadow architecture. Hierarchy is communicated exclusively through solid surface stepping (`#090A0C` -> `#121418` -> `#191C22`) and crisp `1px` hairline borders (`#242830`). Do not use backdrop blurs, glassmorphism, or heavy drop shadows.

## Shapes

Controlled, technical corner radii: full pills (`9999px`) for search inputs, circular avatars, icon buttons, unread count badges, and the floating compose button; `12px` for cards and sheets; `6px` for inline cryptographic tags.

```yaml
rounded:
  sm: 6px
  DEFAULT: 8px
  md: 12px
  lg: 16px
  xl: 20px
  full: 9999px
```

## Motion & Micro-interaction

Motion is crisp, immediate, and strictly functional. Interactive presses and hover states resolve in `100ms` (`ease-out`) on `opacity`, `color`, and `transform` only. Only the live relay connection indicator uses a subtle, calm pulse (`2000ms`) to reflect active P2P/relay heartbeat.

```yaml
motion:
  state-change:
    duration: 100ms
    delay: 0ms
    timingFunction: ease-out
  surface-enter:
    duration: 200ms
    delay: 0ms
    timingFunction: cubic-bezier(0.2, 0, 0, 1)
```

## Voice & Content Strategy

- **Tone:** Calm, technical, and reassuring—never alarmist, hype-driven, or jargon-heavy.
- **Capitalisation:** Sentence case for UI copy and placeholders; uppercase monospace (`RELAY • 18ms`) reserved for compact telemetry tags.
- **Formatting:** Timestamps use 24-hour `HH:MM` tabular numerals (`11:42`, `11:18`) or `Yesterday`; file sizes use crisp SI units (`142 KB`).

## Components

Component implementations live as individual HTML sticker sheet files in
`components/`. Each file contains the canonical, styled HTML components with
`<!-- COMPONENT: name -->` comment markers. Read each file before use.

- **Avatar** → `@components/avatar.html` — `avatar-image`, `avatar-editable`
- **Badge** → `@components/badge.html` — `badge-numeric`, `badge-dot`
- **Button** → `@components/button.html` — `button-primary`, `button-icon`, `button-with-icon`
- **List** → `@components/list.html` — `list-single`, `list-two-line`, `list-leading-icon`, `list-trailing-action`, `list-interactive`, `list-interactive-2`
- **Searchbar** → `@components/searchbar.html` — `searchbar-standard`, `searchbar-with-suggestions`
- **Tabs** → `@components/tabs.html` — `tabs-horizontal`, `tabs-with-icon`

## Do's and Don'ts

- **Do** use solid `#090A0C`, `#121418`, `#191C22` surfaces and `1px` `#242830` borders.
- **Do** use `tabular-nums` on all timestamps, latency indicators, and file sizes.
- **Don't** use `backdrop-blur`, glassmorphism, neon glow shadows, or gradient text.
- **Don't** use emojis as UI icons; use crisp Material Symbols Outlined or inline SVGs.
