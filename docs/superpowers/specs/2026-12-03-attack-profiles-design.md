# Attack profiles for learners — design

Date: 2026-12-03. Implements ROADMAP §5. Builds on the built-in ladders of
§4 (`docs/superpowers/specs/2026-12-03-attack-queue-design.md`).

The owner approved the direction in the roadmap and asked that design
details be settled by the builder during the roadmap (see "Builder's calls").

## Intent

A learner who pastes a hash does not know which attack to run or whether it
will take a minute or a year. Profiles answer both: four one-click choices,
each with one plain sentence on what it does and how long it may take on the
selected device for the selected hash type. The time estimate also helps
professionals decide whether a ladder is worth starting.

## Goals

- A "Profiles" panel with the four built-in ladders (Quick check, Common
  passwords with variations, Short brute force, Thorough): name, one plain
  sentence, an estimated time, and a "Use" button that loads the ladder into
  the queue (it does not start it).
- Estimated time for each queue step and for the whole queue, in the queue
  panel.
- Estimates from the measured speed of the selected hash mode on the
  selected device. When none is known, a "Measure speed" button runs a short
  hashcat benchmark for that mode only.

## Non-goals

- Estimates for John the Ripper (the queue is hashcat-only).
- Estimates for the single attack in the form (§6, command preview, is the
  place for per-attack details).
- Exact times. Estimates are rounded to phrases ("under a minute", "about
  3 hours", "more than a year").
- Salt-aware estimates for hash lists: a note says that salted lists take
  longer with every extra hash.

## Anti-goals

- Nothing starts on its own: no benchmark without a click, no attack from
  "Use".
- The expert flow does not get longer: the panel can be collapsed, and the
  choice is remembered.

## Approaches considered

1. **Keyspace from `hashcat --keyspace`** (the roadmap's suggestion).
   Rejected: hashcat reports the base keyspace used for `-s`/`-l`, without
   the amplifier (rules, the mask's inner loop), so a wordlist with best64
   reads as the wordlist alone. It also starts a hashcat process per step.
2. **Count candidates in Python (chosen).** Wordlist lines × rules per rule
   file; masks as the product of charset sizes per position, summed over the
   increment lengths; hybrid as wordlist × mask; combinator as left × right.
   Exact for these attacks, testable without hashcat, instant after the
   first line count of a wordlist (cached by path, size and mtime).
3. **Speed from the existing four-mode speed test only.** Rejected: most hash
   modes are not in it. It still feeds the speed cache for those four.

## Design

### Candidate counting (`core/estimate.py`)

- `count_lines(path)`: lines of a wordlist, cached by (path, size, mtime).
- `count_rules(path)`: non-empty lines not starting with `#`.
- `mask_count(mask, charsets, lengths)`: `?l ?u` 26, `?d` 10, `?s` 33,
  `?a` 95, `?h ?H` 16, `?b` 256, `??` a literal, `?1`–`?4` the size of the
  custom charset (its own `?x` expanded, duplicates removed); any other
  character is a literal. Unknown `?x` → unknown (None).
- `step_candidates(step)`: per attack mode as in approach 2; None when a
  file is missing or something is unknown.

### Speed (`core/estimate.py`, `ui/api_crack.py`)

- `temp/speeds.json`: `{"<device>|<mode>": {"hps": float, "at": iso}}`.
- `measure_speed(mode, device)` runs `hashcat -b -m <mode> -d <device>
  --machine-readable` and sums the last field (H/s) of each device line
  (`device:mode:core:mem:ms:hps`). Runs on the worker thread like the speed
  test; Stop cancels it. Emits `speed_measured` with mode, device and H/s,
  or an error.
- The existing speed test also stores its results (unit strings such as
  `31239.8 MH/s` are converted).

### API

- `estimate_steps(steps, mode, device)` → `{hps, steps: [{candidates,
  seconds}], total}`; seconds is None when either side is unknown.
- `measure_speed(mode, device)` → running; result by event.

### UI

- Profiles panel between Target and Attack: four cards in a row (two on
  narrow windows). Each card: name, sentence, estimate line, "Use".
- Estimate line states: "≈ about 3 hours on this device", "Needs a
  wordlist", "Speed unknown — [Measure speed]", "Hashcat only" when the
  engine is forced to John.
- Queue panel: each step shows its estimate after the state; the header
  shows the total.
- Estimates refresh (debounced) when the hash mode, device, wordlist, queue
  or speed cache changes.

## Builder's calls

- Profile sentences:
  - Quick check: "Tries each password in your wordlist once. Finds the
    passwords people use most."
  - Common passwords with variations: "Your wordlist, then each word with
    common changes such as Password1 or p@ssword."
  - Short brute force: "Every mix of letters, digits and symbols, up to 6
    characters."
  - Thorough: "All of the above, a bigger set of changes, words with 4
    digits added, then everything up to 7 characters. Can take days."
- Phrases: under a minute; about N minutes; about N hours; about N days;
  more than a year (N rounded, ≥ 2 shows plural).
- Benchmark speed is used as is. Wordlist steps without rules on fast
  hashes run slower than the benchmark in practice, but they finish in
  seconds either way, so the phrase is still right.
- The collapsed state of the panel is stored with the other UI settings.

## Changes after the code review

- Speeds are stored per kernel type. A run without -O uses pure kernels,
  which can be several times slower (NTLM on the dev machine: 15.7 GH/s pure
  vs 64.9 GH/s optimized). Measure speed uses `-B` (hashcat 8) for a run
  without -O and falls back to `-b` when that gives nothing (hashcat 7); an
  estimate from optimized speed for a pure run is marked approximate.
- With Skip or Limit set, no times are shown.
- Measure speed turns into "Stop measuring" while it runs.
- Older estimate refreshes that finish late are dropped.
- Concurrent line counts of the same wordlist wait for the first one.
- Phrases move to the next unit when rounding reaches it ("about 1 hour",
  not "about 60 minutes").
