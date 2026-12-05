---
name: Shatter
description: One desktop window from an encrypted file or a capture to a cracked password.
colors:
  ink-bg: "#0c0b0a"
  surface: "#1a1816"
  surface-raised: "#221f1c"
  surface-high: "#2c2825"
  line: "rgba(255, 244, 230, 0.08)"
  line-strong: "rgba(255, 244, 230, 0.15)"
  control-line: "#726d66"
  control-line-hover: "#8a857d"
  text: "#ece9e4"
  text-dim: "#a8a39b"
  text-faint: "#938e86"
  ember: "#f97316"
  ember-hover: "#fb8a3c"
  ember-press: "#ea580c"
  ember-soft: "rgba(249, 115, 22, 0.12)"
  ember-line: "rgba(249, 115, 22, 0.45)"
  on-ember: "#140a02"
  success: "#4ade80"
  danger: "#f87171"
  warning: "#fbbf24"
  info: "#93c5fd"
typography:
  headline:
    fontFamily: "Inter, system-ui, sans-serif"
    fontSize: "20px"
    fontWeight: 600
    letterSpacing: "-0.01em"
  title:
    fontFamily: "Inter, system-ui, sans-serif"
    fontSize: "13px"
    fontWeight: 600
  body:
    fontFamily: "Inter, system-ui, sans-serif"
    fontSize: "14px"
    fontWeight: 400
    lineHeight: 1.45
  label:
    fontFamily: "Inter, system-ui, sans-serif"
    fontSize: "12px"
    fontWeight: 500
  mono:
    fontFamily: "JetBrains Mono, Consolas, monospace"
    fontSize: "13px"
    fontWeight: 400
  mono-input:
    fontFamily: "JetBrains Mono, Consolas, monospace"
    fontSize: "15px"
    lineHeight: "20px"
  mono-reveal:
    fontFamily: "JetBrains Mono, Consolas, monospace"
    fontSize: "24px"
  caption:
    fontFamily: "Inter, system-ui, sans-serif"
    fontSize: "11px"
rounded:
  hair: "2px"
  bar: "3px"
  xs: "4px"
  sm: "6px"
  md: "8px"
  pill: "999px"
spacing:
  xs: "4px"
  sm: "8px"
  md: "12px"
  lg: "16px"
  xl: "20px"
  view: "32px"
components:
  button:
    backgroundColor: "{colors.surface-raised}"
    textColor: "{colors.text}"
    rounded: "{rounded.sm}"
    height: "32px"
    padding: "0 12px"
  button-hover:
    backgroundColor: "{colors.surface-high}"
  button-primary:
    backgroundColor: "{colors.ember}"
    textColor: "{colors.on-ember}"
    rounded: "{rounded.sm}"
    height: "40px"
    padding: "0 20px"
  button-primary-hover:
    backgroundColor: "{colors.ember-hover}"
  button-ghost:
    textColor: "{colors.text-dim}"
    rounded: "{rounded.sm}"
    height: "32px"
  input:
    backgroundColor: "{colors.ink-bg}"
    textColor: "{colors.text}"
    rounded: "{rounded.sm}"
    height: "34px"
    padding: "0 10px"
  panel:
    backgroundColor: "{colors.surface}"
    rounded: "{rounded.md}"
    padding: "18px 20px"
  chip:
    textColor: "{colors.text-dim}"
    rounded: "{rounded.pill}"
    padding: "3px 9px"
  chip-active:
    backgroundColor: "{colors.ember-soft}"
    textColor: "{colors.text}"
---

# Design System: Shatter

## Overview

**Creative North Star: "The Night Shift Console"**

Shatter is a workbench for long runs, often at night: a hash goes in, a GPU works for minutes or days, and the person glances back to see what changed. The interface is a calm console around that wait. Surfaces are warm near-blacks stepped in small tonal increments, text is quiet, and orange appears only where something needs the person: the one Start button, the found password, keyboard focus, the live run.

The same screens serve pentesters who know hashcat and learners who do not, so density is moderate and every control has a plain label, with the exact flags one level down (the command panel, info tips). The established identity is dark with an orange accent; it is refined, not replaced (owner decision, 2026-12-02).

Components are quiet and precise (owner decision, 2026-12-03): thin borders, small radii, flat surfaces, one filled button per screen. The ember identity of the first version comes back (owner decision, 2026-12-05, "uygulamanın ikonuyla uyumlu olsun, turuncu rengi görelim"): the logo heads the rail, section titles are ember, Start is a wide glowing bar, and panels sit clearly above the background.

**Key Characteristics:**
- Warm near-black surfaces (#0c0b0a to #2c2825), panels clearly lifted off the background, never blue-grey.
- One accent, ember orange (#f97316), spent on action, result, focus and liveness.
- Flat panels separated by 1px hairlines; shadows only on things that float, plus the ember glow (below).
- Inter for the interface, JetBrains Mono for hashes, commands, paths and numbers.
- Plain words first, flags second.

## Colors

A warm-neutral dark palette with a single ember accent; status colors are reserved for state.

### Primary
- **Ember** (#f97316): the primary action (Start cracking), the active rail item, focus rings, the live-run dot, the selected candidate chip. Hover lifts to **Ember Glow** (#fb8a3c), press sinks to **Ember Deep** (#ea580c). Text on ember is **Char** (#140a02), 7.0:1.
- **Ember Soft** (rgba(249, 115, 22, 0.12)) and **Ember Line** (rgba(249, 115, 22, 0.45)): the tinted fill and border of an active, non-primary control (a toggled button, a picked chip).

### Neutral
- **Ink** (#0c0b0a): the window background, input wells, the rail.
- **Surface** (#1a1816): panels.
- **Surface Raised** (#221f1c): buttons, toasts, dialogs, table row hover.
- **Surface High** (#2c2825): hover on raised things, the checked segment, tooltips.
- **Hairline** (rgba(255, 244, 230, 0.07)) and **Hairline Strong** (rgba(255, 244, 230, 0.14)): panel, tooltip, toast and dialog borders.
- **Control Edge** (#726d66) and **Control Edge Hover** (#8a857d): the border of anything you can operate (fields, buttons, segments, chips); 3.45:1 on Surface, 3.2:1 on Surface Raised and 3.8:1 on Ink, so a control's edge meets WCAG 1.4.11.
- **Bone** (#ece9e4): primary text, 15.2:1 on Surface.
- **Ash** (#a8a39b): secondary text and labels, 7.3:1 on Surface.
- **Smoke** (#938e86): timestamps, hints, placeholders and table heads only, 5.4:1 on Surface and 5.0:1 on Surface Raised (4.5:1 on Surface High, so never put it there at rest).

### Window chrome
- The platform's own frame and title bar, themed dark: on Windows 11 the caption is Ink (#0c0b0a); on Windows 10 and Linux it is the system's dark variant. The page draws no title bar of its own.

### Status
- **Success** (#4ade80), **Danger** (#f87171), **Warning** (#fbbf24), **Info** (#93c5fd), each with a 10% soft fill and a ~40% line for tinted states.

### Named Rules
**The Ember Budget Rule.** One filled ember control per screen (Start). Everything else that is "on" uses Ember Soft with Ember Line, or ember text. Only Start glows at full strength; the rail item and the live run panel glow softly.

**The Warm Black Rule.** Neutrals carry a faint warm cast (rgba 255, 244, 230 for lines). No cool greys or slate.

## Typography

**Interface Font:** Inter (with system-ui, sans-serif), bundled as WOFF2.
**Mono Font:** JetBrains Mono (with Consolas, monospace), bundled as WOFF2.

**Character:** a neutral, legible sans for words, and a mono with tabular numerals for anything the person might copy or compare: hashes, commands, paths, modes, speeds.

### Hierarchy
- **Headline** (600, 20px, -0.01em): the view title (Crack, Potfile, Saved sessions, Settings).
- **Section** (700, 11.5px, 0.07em, uppercase, ember): panel titles; the page's orange thread.
- **Body** (400, 14px, 1.45): running text and controls; buttons use 500 at 13px (12px small).
- **Label** (500, 12px): field labels in Ash.
- **Mono** (400, 13px, tabular-nums): hashes, the command, paths, numbers in tables and the run panel.
- **Mono Input** (15px / 20px): the hash field, the one place the person types a hash.
- **Mono Reveal** (24px, white): the cracked password; the largest text in the app on purpose.
- **Caption** (11px): stat labels, log timestamps, the hash under a found password.

### Named Rules
**The Copyable Is Mono Rule.** Mono marks values, never decoration: if a person might paste it into a terminal or compare it digit by digit, it is mono; labels and prose never are.

## Layout

A native window frame, then a 56px icon rail on the left and a scrolling main column. Views are centered at a 880px max width with 28px/32px padding; table views (Potfile, Saved sessions) widen to 1280px on large or maximized windows; panels stack with 16px gaps. The event log is a right-side drawer that pushes the main column on wide windows and overlays it under 860px. The window's minimum size is 900x650. Spacing steps are 4, 8, 12, 16, 20 and 32px.

## Elevation & Depth

Flat by default: depth comes from tonal steps (Ink, Surface, Surface Raised, Surface High) and 1px hairlines. Shadows appear only on elements that float above the page, and as ember glow on the three things that carry the identity.

### Shadow Vocabulary
- **Tooltip** (`box-shadow: 0 6px 20px rgba(0, 0, 0, 0.45)`): info tips.
- **Toast** (`box-shadow: 0 10px 30px rgba(0, 0, 0, 0.45)`): notifications.
- **Drawer** (`box-shadow: -12px 0 32px rgba(0, 0, 0, 0.45)`): the event log.
- **Dialog** (`box-shadow: 0 24px 48px rgba(0, 0, 0, 0.5)`): confirmations.
- **Ember glow** (`0 0 0 1px` ember at 35% plus `0 10px 28px -10px` ember at 60%): the Start bar; a softer `0 0 18px -4px` on the current rail item, and `0 0 32px -16px` with an Ember Line border on the run panel while a run is going. The progress fill is an Ember Deep to Ember Glow gradient with a 10px glow.

### Named Rules
**The Float Only Rule.** Panels and buttons never cast dark shadows; only tooltips, toasts, menus, drawers and dialogs do. Ember glow is light, not depth, and is kept to Start, the current rail item and the live run panel.

## Shapes

Small, consistent corners: 6px for controls (buttons, inputs, segments), 8px for panels, toasts and dialogs, 4px for small inner pieces (the checked segment, the toast close button), 3px for the progress bar, 2px for the rail's current-view bar, fully round for chips and status dots. Borders are 1px hairlines; there are no thick or colored side borders.

## Components

### Buttons
- **Shape:** gently rounded (6px), 32px tall (28px small).
- **Default:** Surface Raised fill, Control Edge border, Bone text, 500 weight.
- **Hover / Focus:** fill steps to Surface High and the border to Control Edge Hover; focus is a 2px ember outline with 2px offset.
- **Primary:** ember fill, Char text, 40px tall, 600 weight; one per screen.
- **Ghost:** no fill or border, Ash text; for secondary actions in panel heads (Hide, Clear).
- **Danger:** Danger text on a 10% danger fill with a danger line.
- **Disabled:** 55% opacity, not-allowed cursor.

### Chips
- **Style:** pill, 12px text, at least 24px tall, Control Edge border, Ash text; used for hash type candidates.
- **State:** the picked chip gets an ember border, Ember Soft fill and Bone text; `aria-pressed` carries the state.

### Panels
- **Corner Style:** 8px.
- **Background:** Surface, with a Hairline border.
- **Shadow Strategy:** none (Float Only Rule).
- **Internal Padding:** 18px 20px; the head row has a 13px title and ghost actions on the right.

### Inputs / Fields
- **Style:** Ink well, Control Edge border, 6px radius, 34px tall; placeholders in Smoke.
- **Focus:** the border turns ember with a 3px Ember Soft ring.
- **Disabled:** 55% opacity.

### Checkbox
- **Style:** drawn, never the platform's: a 16px Surface 2 box with a Control Edge border and a 4px radius; checked, it fills ember with an On Ember check mark. Hover brightens the border; focus gets the ember outline every control gets. Locked: the whole row at 55% opacity. In forced colors the box and mark use system colours. The page declares `color-scheme: dark`, so native parts (spin buttons, scrollbars) draw dark as well.

### Banner
- **Style:** a one-line warning above the Crack view's panels: a Warning-tinted hairline and wash, a warning icon, the reason in plain words, and one button that leads to the fix (Open Settings). Only for what blocks a run, such as a missing tool.

### Run end card
- **Style:** the result slot above Start. Found: Success Soft, the password in mono 24px, and under it a Smoke caption with the account and hash. Nothing found: Surface with a Line Strong border, a Mist label "No password found", the time it took in Bone 16px sans, and "See attack profiles" beside Dismiss. A Stop, Save & exit or failure ends with no card.

### Saved queues menu
- **Style:** "Load saved queue ▾" lists only queues the user saved (the built-in profiles have their cards). Empty, it says how to save one. Delete takes two clicks, like Sessions and the potfile.

### Start bar
- **Style:** Start and Saved sessions stick to the bottom of the Crack view over a short fade into Ink, so they stay in reach however long the form grows.

### Profile cards
- **Style:** four equal cards; the time line keeps two lines, so every full-width Use button sits on one line. The profile the queue holds, unchanged, shows Ember Soft with an Ember Line border and its button reads Selected.

### Command line
- **Style:** the command is tokenized: flags in ember, their values in Bone at 600, paths in Smoke, so `-a 0 -m 1400 -w 2` read at a glance among long paths. Flags and values never break across lines; paths may.

### File warnings
- **Style:** a wordlist or rule file the backend cannot read keeps its name, struck through in Warning, with "Can't read this file" beside it. Clear rules shows only when there are rules.

### Segmented control
- **Style:** an Ink track with a Control Edge border and 2px inset; the checked option gets Surface High. It is a radio group: arrow keys, Home and End move the choice, and only the checked option is in the Tab order.

### Navigation
- **Style:** 40px icon buttons on the rail, Smoke at rest, Bone on hover. The current view is ember with a 2px ember bar on the left edge.

### Run panel (signature)
- **Style:** the live state of a run: an 8px ember dot that breathes while running (warning yellow and still when paused), a mono elapsed time and percentage (the clock holds while paused), a 6px progress bar, and tabular stats (speed, ETA, recovered, and when hashcat last saved its position). With reduced motion the dot is still.

## Do's and Don'ts

### Do:
- **Do** keep one filled ember button per screen (Ember Budget Rule).
- **Do** use mono with tabular numerals for hashes, commands, paths and numbers.
- **Do** show the exact hashcat flags one level down (command panel, info tips) under a plain-language label.
- **Do** give every control a Control Edge border (3:1), not a hairline.
- **Do** give every state a visible form: hover, focus (2px ember outline), disabled (55%), loading, empty.

### Don't:
- **Don't** add shadows to panels or buttons (Float Only Rule).
- **Don't** introduce cool greys, slate or blue-tinted neutrals (Warm Black Rule).
- **Don't** use colored side borders, gradient text or glow halos.
- **Don't** put Smoke text on Surface High at rest; it falls under 4.5:1.
- **Don't** animate decoratively; motion marks a change (a toast arriving, a result appearing, a live run).
