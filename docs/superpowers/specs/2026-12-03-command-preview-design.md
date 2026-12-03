# Command preview — design

Date: 2026-12-03. Implements ROADMAP §6. The owner approved the direction in
the roadmap and asked that details be settled by the builder (see
"Builder's calls").

## Intent

Show the exact hashcat or john command Start would run, before Start, with a
copy button. Learners see what each option does; experts check it and reuse
it in a terminal.

## Goals

- A "Command" panel above Start with the command for the current form (or
  one per queue step), updated as the form changes.
- Copy: the command quoted for the platform's shell (POSIX `shlex.join`;
  on Windows a PowerShell line: single quotes, `&` before a quoted program).
- Explain: each option with one plain line on what it does.
- Problems Start would hit while building the command (a session that
  already has a checkpoint, a John run with a hybrid attack, hashcat not set
  up) show in the panel instead of a command.

## Non-goals

- Editing the command and running the edited text.
- Commands for Restore or the speed test.

## Anti-goals

- The preview never changes anything: no temp files written or deleted, no
  engine state touched (the running engine's session and outfile in
  particular).

## Approaches considered

1. **Reuse the real builders on a throwaway engine (chosen).** The preview
   runs `_build_hashcat_cmd` / `_build_jtr_cmd` on a fresh engine object with
   the same tool paths, so the text is exactly what Start runs. The John
   builder deleted its scratch potfile while building; that moves to
   `run_crack`. John's input path gets a pure helper next to
   `write_john_input`.
2. **A separate formatter from the settings.** Rejected: it would drift from
   the real argv, and "exact" is the point.

## Design

- `core/command_preview.py`: `preview(manager, hash_value, m_value,
  settings, steps)` → `{engine, commands: [{label, argv, text, parts}],
  notes, error}`. `parts` groups a flag with its value(s):
  `{"text": "-a 0", "help": "..."}`.
- Engine choice: `CrackManager.resolve_engine`, as at Start.
- Queue (steps given, hashcat): the same run settings `_new_queue` builds,
  each step with its outfile suffix; John is refused as at Start.
- Hash list files: read whole up to 20 MB, otherwise the first 10,000 lines
  (only the list's kind matters for the command).
- API `preview_command(settings, steps)`: problems come back as data
  (`error`), not as an error envelope, so the page shows them in the panel
  without a toast.

## UI

```
Command                                    [Explain] [Copy] [Hide]
/usr/bin/hashcat -a 0 -m 0 -d 1 -w 2 --status ... rockyou.txt
Shatter writes the pasted hash to target_shatter.txt when you press Start.
  (Explain open)
  -a 0              Attack mode: each line of the wordlist is tried.
  -m 0              Hash type: mode 0 (MD5).
```

## Builder's calls

- Full paths are shown (exact command); the panel wraps long lines.
- Shatter's own plumbing (`--status`, `--outfile`, `--restore-file-path`,
  `--progress-every`) is shown and explained as such.
- Notes: the pasted hash is written to a temp file at Start; a queue's
  session name is fixed when the queue starts.
- The panel's hidden state is saved with the other UI settings; it starts
  shown. Explain starts closed.

## Changes after the code review

- The John preview uses the live engine's `jtr_exe` (the `run/` layout).
- The panel refreshes when a run ends (Save & exit may leave a checkpoint).
- The list file is read once per preview, not once per queue step.
- The page's Start checks (mode, wordlist, mask) are mirrored, so the panel
  never shows a command Start refuses.
- Windows Copy gives a PowerShell command (Windows Terminal's default).
- The list path goes through the same validator as Start; notes are dropped
  when the preview fails.
