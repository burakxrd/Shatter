# Session manager — design

Date: 2026-12-03. Implements ROADMAP §7. The owner approved the direction in
the roadmap and asked that details be settled by the builder (see
"Builder's calls").

## Intent

"Restore session…" opens a file dialog: the user has to know which
`.restore` file belongs to which run. A list of saved checkpoints with what
each one was (hash mode, attack, target, progress, date) lets them pick the
right one, resume it, or delete the ones they no longer need.

## Goals

- A Sessions view: one row per saved checkpoint in Shatter's sessions
  folder: a single run (`<name>.restore`) or a queue (`<name>.queue.json`,
  with or without its `.restore`).
- Each row: name, kind (run, or queue with "step 2 of 4"), hash mode,
  attack label, target (file name and number of hashes), progress at save
  time where it can be known, date saved.
- Resume: the same restore as today's file dialog, then the Crack view.
- Delete: removes the checkpoint's files, after a second click.
- "Open file…" keeps the file dialog for checkpoints kept elsewhere.

## Non-goals

- John the Ripper sessions (Restore is hashcat-only today).
- hashcat's own restore files outside Shatter's sessions folder.
- Renaming sessions.

## Anti-goals

- Delete never touches results: the cracked-password outfiles and the
  user's potfile stay.
- The running session cannot be deleted.

## Approaches considered

1. **Build the list from the files (chosen).** The `.restore` holds the argv
   and `words_cur`; the queue file holds the steps and the current step. No
   extra state to keep in sync.
2. **Write a sidecar file at Save & exit.** Rejected: checkpoints made before
   this change (and by hashcat itself) would be missing or unlabeled.

## Design

- `core/sessions.py`:
  - `parse_argv(argv)` → the step-like settings of a hashcat argv
    (`attack_mode`, `wordlist(s)`, `mask`, `rules`, charsets, increment),
    `m_value`, `target` path, `session`.
  - `list_sessions()` → rows, newest first. A damaged file gives a row with
    `damaged: true` (Delete only).
  - `delete_session(name)` → removes `<name>.restore`, `<name>.queue.json`,
    the queue potfile and Shatter's `target_<name>.txt` copy.
- Progress: `words_cur` / base count for attacks whose base is a wordlist
  (modes 0, 1, 6): the wordlist's line count. Masks (3, 7) show no
  percentage: hashcat's position there counts mask positions, which do not
  map to a share of the work without hashcat's own keyspace math.
- API: `list_sessions()`, `delete_session(name)`; Resume reuses
  `restore_crack(path)`.

## UI

```
Sessions                                             [Open file…] [Refresh]
 shatter2     Run · -m 1000 · Wordlist rockyou.txt + best64.rule
              target_shatter2.txt · 120 hashes · 41% · Dec 3, 14:02   [Resume] [Delete]
 queue-2026…  Queue · step 2 of 4 · -m 0 · Mask ?a×1–6
              list.txt · 3 hashes · Dec 3, 13:40                       [Resume] [Delete]
```

## Builder's calls

- A rail button for the view (icon: restore) and the Crack view's button
  renamed "Sessions…", leading to it.
- Delete asks for a second click ("Delete?" for 4 seconds) instead of a
  browser dialog (dialogs block pywebview).
- The list refreshes when the view opens and after a run ends.

## Changes after the code review

- A damaged or hand-edited file gives one damaged row; it never empties the
  list. Damaged queues can still be deleted.
- Delete removes a queue's potfile only when it is `<name>.pot` (a copied
  queue file names the original queue's potfile).
- No deletes while any run is going (hashcat, John, or starting): John's
  session files share names and are not tracked by the hashcat engine.
- A missing hash file is shown as a problem ("Resume will fail"), not as a
  hash given on the command line.
- Files over 256 MB are not read through: line counts (and the progress
  from them) are estimated and marked "≈".
- Rows whose file name Shatter would not write cannot be deleted from the
  view; a failed delete resets its button.
- A name with a saved queue belongs to that queue: a single run refuses it
  (a custom name) or skips it (the default name), so a queue's row never
  picks up another run's `.restore`.
- A queue whose hash file is missing shows the problem; a queue file with a
  non-text list path is a damaged row.
