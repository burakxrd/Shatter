# Results table for hash lists — design

Date: 2026-12-03. Branch: `feat/results-table` (from `main` at `5414c73`).
Covers `docs/ROADMAP.md` sections 2 (results for hash lists) and 3 (live
results).

## Intent

Shatter's goal is less manual work than running hashcat by hand. Today a
hash list run ends with one password in the result panel: the outfile
holds plains only (`--outfile-format 2`), so which password belongs to
which hash is lost, equal passwords collapse, hashes already in the
potfile are not shown at all, and nothing appears until the run ends.

A professional cracking a dump of hundreds of NTLM hashes, or a learner
cracking a CTF list, should see every cracked account as it is found,
with the account name when the list has one, and take the results out in
one click.

The developer's rule (2026-12-03): whatever hashcat supports, Shatter
supports too, but the user should not need to know hashcat's options to
use it. Shatter recognises the list format itself; the user can override.

## Goals

1. A results table for every crack run, filled live while the run goes.
2. Each row: account (when the list has usernames), hash, password,
   source (`this run` / `potfile`), copy button.
3. Header: "N of M cracked" (M = accounts in the list).
4. Hashes already in the potfile appear in the table, marked `potfile`,
   both before the run (the pre-run check) and after it.
5. Empty passwords are reported (shown as `(empty)`, copied as an empty
   string).
6. Lists with usernames work without the user knowing about
   `--username`: plain `user:hash`, pwdump
   (`user:rid:lm:nt:::`), and `/etc/shadow` lines.
7. Copy all and export: `user:password` (or `hash:password` when there are
   no usernames) as text, and CSV with all columns.
8. The same table for John the Ripper runs.
9. Works with "Don't use the potfile" on.

## Non-goals

- Persisting results between app sessions (export covers it).
- Editing or deleting potfile entries (separate roadmap item).
- Hash lists with mixed hash types in one run (hashcat cannot do it).
- Paging or virtual scrolling: only cracked rows are rendered, which stays
  in the low thousands for realistic runs.

## Anti-goals

- A password shown next to the wrong account or hash. Any doubt in the
  join means show the hash without an account, never a guessed one.
- Losing results: a row once shown must not vanish when the run ends, and
  export must contain everything the table shows.
- Slowing down a run: tailing the outfile must not block the output
  reader thread or hashcat.

## Facts checked on this machine (hashcat 8.1.0)

- `--outfile-format 3` is `hex_plain` in hashcat 8, not `hash:plain`.
  `--outfile-format 1,2` writes `hash[:salt]:plain`; an empty password is
  written as `hash:`. Plains with `:` or non-printables come as `$HEX[..]`
  (existing `decode_hex_password`).
- With `--username`, the outfile still holds `hash:plain` only (no user).
- hashcat detects pwdump files by itself for `-m 1000`
  ("pwdump file format detected") and cracks them with or without
  `--username`.
- `hashcat --show --username <list>` prints `user:hash:plain` for every
  cracked entry in the list, from the potfile (pwdump included).
- A `user:hash` list without `--username` fails to load.
- `john --show <list>` prints `user:plain` (`?:plain` for unlabelled
  lines); live cracks print `plain (user)`.

## Approaches considered

- **A. Backend collects results (chosen).** hashcat writes
  `hash:plain` to the outfile; the backend reads new lines on every status
  tick and emits a row per cracked account. At the end, one `--show` over
  the whole list adds rows that came from the potfile. John feeds the same
  collector from its live lines and `john --show`. Works with the potfile
  disabled, carries usernames, one code path for both engines. Most work.
- **B. Parse cracks from hashcat's stdout.** Drop the outfile; hashcat
  prints `hash:plain` on stdout. Mixed with status lines, no usernames,
  potfile hits still invisible. Rejected.
- **C. Read the potfile after the run.** No live results, nothing when the
  potfile is disabled. Rejected.

The developer picked A.

## Design

### 1. List model (`core/hashlist.py`, new)

`load_hashlist(path_or_text, mode) -> HashList` reads the target once:

- `entries`: list of `(account | None, hash_text)` in file order.
- `kind`: `plain` (one hash per line), `user` (`user:hash`), `pwdump`,
  `shadow`.
- `needs_username`: whether hashcat needs `--username`.
- `index`: normalised hash → list of entries, for the join.

Detection, first ~200 non-empty lines:

- pwdump: `^[^:]+:\d+:[0-9a-fA-F]{32}:[0-9a-fA-F]{32}:::` (for 1000 the
  NT part is the hash; for 3000 the LM part).
- shadow: `^[^:]+:\$[^:]+:\d*:` (user, crypt hash, then numeric fields).
- user: every line has a `:` and the part after the first `:` matches
  what the mode's own example looks like better than the whole line
  (heuristic: whole line fails the hash shape check for the mode, the
  remainder passes). Hash modes that contain `:` themselves (salted modes,
  NetNTLM, WPA) are only treated as `user` when the setting forces it.
- otherwise `plain`.

The user can override in the target panel: "Usernames in list:
Auto / Yes / No" (default Auto; shown only for hash lists).

For `shadow`, and for `user` lines carrying extra fields, Shatter writes a
normalised copy `TEMP_DIR/list_<session>.txt` with `user:hash` lines and
hands that to hashcat with `--username`. The user's file is never changed.
pwdump goes to hashcat as is (hashcat handles it).

Normalisation for the join: lowercase hex hashes; keep other hashes as
they are. The join key is what hashcat writes in the outfile's `hash`
field, which is the hash as hashcat parsed it; the builder confirms per
kind (pwdump: NT hash lowercase).

A single pasted hash is a one-entry list of kind `plain`; the same
pipeline serves both.

### 2. hashcat command

- `--outfile <TEMP_DIR/cracked_<session>.txt> --outfile-format 1,2`
  (replaces `2`).
- `--username` when `needs_username`.
- `--outfile-autohex-disable` is not used: `$HEX[..]` stays and is decoded.

### 3. Result collector (`core/results.py`, new)

`ResultCollector(hashlist)` holds the rows and knows what was already
emitted:

- `add_outfile_lines(lines, source="run")`: split each line on the last
  `:` (plains with `:` arrive as `$HEX`, so the last `:` is the
  separator), decode the plain, look the hash up in `index`, and produce
  one row per matching entry. A hash not found in the index produces a
  row with the hash as hashcat wrote it and no account (never a guessed
  account).
- Modes where hashcat writes the hash back in another form (22000 writes
  `MIC:MAC_AP:MAC_STA:ESSID`; other file-derived modes may too) do not
  match list lines. For those: rows are de-duplicated on the text hashcat
  wrote plus the password, so the after-run `--show` (which prints the
  same form) never doubles a row; "N of M" takes N from hashcat's own
  `Recovered` status line when it is higher than the matched count, and
  never shows N > M; the "all already cracked, skip the run" shortcut is
  taken only when every entry matched. No per-mode reverse mapping.
- `add_show_lines(lines)`: parse `--show` output (`user:hash:plain` with
  `--username`, else `hash:plain`) as `source="potfile"` for entries not
  yet cracked in this run.
- `add_john(account, plain, source)`.
- Returns only new rows; duplicates (same entry) are ignored, so repeated
  reads are safe.
- `summary()`: cracked accounts, total accounts.

Rows are emitted to the UI as one event type, replacing the current
`hash_cracked` / "Session Result" path:

```
{"type": "result_rows", "data": {"rows": [
   {"account": "bob", "hash": "8846...", "password": "password",
    "empty": false, "source": "run"}], "cracked": 12, "total": 340}}
```

### 4. Live tailing

`CrackManager` (not the reader thread) tails the outfile: on each status
event (hashcat prints status every 2 s with `--status-timer=2`) it reads
from the last byte offset to the last complete line and feeds the
collector. One more read happens after hashcat exits. Reading is
non-blocking file I/O on a small file; if it fails, it logs and retries at
the next tick.

### 5. Potfile rows

- Before the run, the existing pre-run check becomes a list check:
  `hashcat --show [--username]` on the list. Its rows enter the table as
  `potfile`. If every entry is cracked, the run is skipped, as today for
  one hash ("All N already cracked (from the potfile)").
- After the run, the same `--show` once more for completeness (catches
  hashes hashcat skipped because the potfile already had them).
- With "Don't use the potfile" on, both checks are skipped; only the
  run's outfile counts.

### 6. John

- Lists without usernames: John labels such lines `?`, so neither its live
  output nor `john --show` would say which hash was cracked. Shatter gives
  John a labelled copy, `TEMP_DIR/jtr_list_<session>.txt`, with one
  `#<line number>:<hash>` line per entry, and maps the label back to the
  entry. (John has no restore in Shatter, so the copy lives only for the
  run.) Lists with usernames go to John as they are.
- Live: the John event parser already sees `plain (label)` lines; it hands
  `(label, plain)` to the collector as `run`.
- After the run (and before it, as the potfile check): `john --show`
  lines `user:plain`, joined on the account.
- John lists with usernames work natively; no flag needed.

### 7. Restore

`run_restore` reads the outfile path from the restore file (existing
`restore_outfile`). For the account join it needs the list: the restore
argv holds the hash file path (the first positional argument after the
options; the ones after it are the wordlist or mask); the collector loads
it from there. If the file is gone, rows show hashes
without accounts.

### 8. UI

The result panel becomes a results table inside the run panel, visible
from the first row on, during the run and after it:

```
 Results                                   12 of 340 cracked
 [ Filter…            ]       [Copy all ▾]  [Export ▾]
 ┌──────────┬──────────────────────┬──────────────┬─────────┬───┐
 │ Account  │ Hash                 │ Password     │ Source  │   │
 ├──────────┼──────────────────────┼──────────────┼─────────┼───┤
 │ admin    │ 8846f7ea…30b7586c    │ password     │ run     │ ⧉ │
 │ eve      │ 31d6cfe0…e0c089c0    │ (empty)      │ potfile │ ⧉ │
 └──────────┴──────────────────────┴──────────────┴─────────┴───┘
```

- Account column hidden when the list has no usernames.
- Hash shortened in the middle, full value in the title and in copies.
- Newest rows on top during the run.
- Filter matches account, hash or password.
- Copy all: `user:password` lines (or `hash:password`).
- Export: Text (same as Copy all) or CSV (`account,hash,password,source`,
  RFC 4180 quoting), through the native save dialog (pywebview
  `create_file_dialog(SAVE_DIALOG)`), written by the backend.
- A one-hash run still shows the current big reveal (one password, Copy),
  fed by the same event; the table appears for two or more accounts.
- Hash input (developer's decision, 2026-12-03: "multi-line, but only
  when needed"): the field looks and behaves like today's single-line
  input for one hash. It becomes multi-line on its own when the content
  has more than one line (a pasted list, or several hashes from an
  extraction), growing up to about 8 lines and scrolling after that, and
  shrinks back to one line when one line is left. Enter does not add
  lines; lists arrive by paste. Pasted lists go through the same pipeline
  as a list file (written to `TEMP_DIR/target_<session>.txt`). Detection
  uses the first line, as today.
- Styles in `ui/web/shatter.css`, using the existing tokens; `app.js`
  keeps CRLF line endings.

### 9. Clean-up of the old path

- `password_found_line` / "✅ PASSWORD" synthetic lines and the
  `hash_cracked` "Session Result" event are replaced by `result_rows`.
- `onCrackDone`'s potfile lookup in JS goes away; the backend is the only
  source of results.

## Constraints

- Python 3.11+ (CI 3.11/3.12, dev 3.14); pywebview 6; hashcat 8.x
  output formats as above; john 1.9.0-jumbo.
- Linux and Windows. Paths with spaces and non-ASCII letters.
- TDD: every behaviour gets a failing test first; real-hashcat tests go
  in `tests/test_integration_api.py` style with temp potfiles, never the
  user's.
- The user's list file is never modified.

## Calls I made (for the developer to check)

1. One table for single hashes and lists; the big reveal stays for one
   account.
2. Source column `run` / `potfile` rather than hiding potfile hits.
3. Usernames: auto-detect with an Auto / Yes / No override, shown only for
   lists.
4. (Decided by the developer: multi-line only when needed; see UI.)
5. Results are not stored between app sessions; Export covers it.
6. Rows are joined to accounts by hash; when a hash cannot be matched,
   the row shows no account rather than a guess.
7. John on lists without usernames gets a labelled temp copy, so its rows
   carry the hash too.
8. Re-encoded modes (22000 and similar): no reverse mapping; rows show
   hashcat's form, de-duplicated, count capped at M.

## Left to the builder

- Exact detection regexes per mode, verified against hashcat's own
  example hashes (`hashcat -m N --example-hashes`).
- How the join key is normalised per kind, confirmed with real hashcat
  runs (pwdump, user:hash, shadow sha512crypt).
- Table styling within the existing design tokens.
