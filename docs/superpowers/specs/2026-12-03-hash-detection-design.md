# Better hash detection — design

Date: 2026-12-03. Implements ROADMAP §8. The owner asked for the safest
approach ("en güvenli yolu seç"); details are the builder's.

## Intent

Many hash types share a format: a 32-character hex string is MD5, NTLM, MD4
or DCC. Detection used to pick the first one silently and hide the rest in a
long label; hash lists were not detected at all. A wrong mode means a run
that finds nothing, with no hint why.

## Goals

- Show every hashcat mode that matches, as chips under the detection row;
  the most likely is picked, one click picks another.
- Remember a picked mode for that format (hex of a given length, or a
  `$id$` prefix) and pick it first next time.
- Detect hash lists (pasted, or loaded from a file) from the hash part of
  their first 20 lines (usernames, pwdump and shadow fields removed).

## Anti-goals (what "safest" rules out)

- Never guess for a mixed list: when the first lines do not agree, the mode
  is left empty and the label says so.
- A remembered choice only reorders candidates of the same format; it never
  adds a mode the detector did not find.
- A loaded list file is never read whole for detection (first lines only).
- A mode the user typed or saved is not overwritten when the app restarts.

## Approaches considered

1. **Candidates from the existing detector (chosen).** name-that-hash plus
   Shatter's patterns already return the ranked list; the page shows it.
2. **`hashcat --identify` as a second opinion.** Deferred: it starts a
   hashcat process on every detection, needs hashcat set up, and for the
   ambiguous hex formats it lists the same modes the detector already
   finds, so it adds cost without resolving the ambiguity.

## Design

- `core/detector.py`: `candidates(hash)` (one entry per mode),
  `signature(hash_part)`, `detect_target(text, usernames, remembered)` →
  `{source, kind, candidates, m_value, mixed, sampled, signature,
  remembered}`; `describe()` adds the old `algo` / `needs_manual_selection`
  fields. pwdump lines give NTLM, then LM.
- Remembered choices: `temp/mode_choices.json`, `{signature: mode}`.
- API: `detect_hash(text, usernames)`, `detect_hash_file(path, usernames)`,
  `remember_mode(signature, mode)`.
- Page: `#mode-candidates` chips ("Same format: MD5 (m=0) · NTLM (m=1000)
  …"); the type label follows the mode field; changing Usernames detects
  again.

## Builder's calls

- Chips show only when there are two or more candidates, and are hidden
  when the engine is John.
- Only a chip click is remembered; typing a mode by hand is not (it may be
  a one-off).
- A list's label adds "· from the first lines".

## Changes after the code review

- A saved mode survives a restart: the saved target is detected with the
  mode kept, not raced against a timer.
- A paste detection that finishes after a list was loaded (or the hash
  cleared) is dropped.
- pwdump picks are remembered under their own key, not "hex32".
- A list stops being sampled at the first line that differs.
- Changing Usernames detects again without clearing a typed mode.
- Chips are disabled during a run and hidden for John; an empty mode asks
  for one; "· from the first lines" only for lists.
