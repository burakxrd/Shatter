# Attack queue — design

Date: 2026-12-03. Implements ROADMAP §4. Prepares §5 (learner presets with
time estimates), which reuses the built-in ladders defined here.

## Intent

Professionals run the same ladder on every hash list: a wordlist, then the
wordlist with rules, then masks of growing length. Today each step is set up
by hand, started, waited for, and set up again. The queue lets the user line
the steps up once and walk away. Shatter's aim, in the user's words: as many
features as hashcat has, but easier to use than hashcat.

Users: pentesters with hundreds of NTLM hashes, and learners who do not yet
know which attacks to run (the built-in ladders are their starting point).

## Goals

- A queue of attack steps run one after another on the same target (one hash
  or a list), with hashcat.
- The queue moves on when a step is exhausted, and ends early when every
  entry of the target is cracked.
- One results table for the whole queue; each row says which step cracked it.
- Built-in ladders that load into the queue; the user's own queues can be
  saved under a name, loaded, and deleted.
- Save & exit during a queue, and Restore, continue the running step from
  its position and then run the remaining steps.

## Non-goals

- John the Ripper queues. John has its own single → wordlist → incremental
  order in one run. When the run would use John (forced, or Auto picks John
  for the hash), Start queue is refused with a message saying the queue
  needs hashcat.
- Time estimates per step (§5).
- Running steps in parallel, or across several devices separately.
- A queue spanning several targets.

## Anti-goals

- The one-attack flow must not get harder. With an empty queue, Start does
  exactly what it does today, and nothing about the queue is in the way.
- The queue never changes or deletes the user's potfile, wordlists, rules or
  hash files.

## The user's decisions

- Approach A (chosen by the user): the attack form stays as it is. An
  "Add to queue" button adds the attack the form currently describes as a
  step at the end of the queue. The queue panel sits below the attack form.
- With an empty queue, Start runs the form's attack as today. With steps in
  the queue, the start button reads "Start queue" and runs the queue; the
  form's own attack is not run unless it was added.
- Queue only with hashcat (proposed, user agreed).
- "Don't use the potfile" during a queue: the queue uses a potfile of its
  own for that run, so later steps skip what earlier steps cracked, and the
  user's potfile is untouched (proposed, user agreed).
- Built-in ladders: Quick check, Common passwords with variations, Short
  brute force, Thorough (proposed, user agreed; contents are the builder's
  call within the rules below).
- A ladder step that needs a wordlist uses the wordlist selected in the form
  when the ladder is loaded; with none selected, loading says so and the
  step is added marked "needs a wordlist" (Start queue refuses until fixed).

UI sketch (agreed):

```
[ Attack form ............ ]   [Add to queue]

Queue                                [Load ladder ▾] [Save as…]
 1. Wordlist  rockyou.txt                     ✓ done · 41 cracked
 2. Wordlist  rockyou.txt + best66.rule       ▶ running
 3. Mask      ?a ×1–6 (increment)             waiting
                                   [Start queue]  [Clear]
```

## Design

### A step

A step is the attack part of today's settings, nothing else:
`attack_mode`, `wordlist`, `wordlist2`, `rules` (list), `mask`,
`custom_charset_1..4`, `increment` (bool), `increment_min`, `increment_max`.
Target, hash mode, device, workload, potfile, optimised kernel and the other
run options come from the form and Settings at Start and are the same for
every step.

Mask steps gain increment support (`--increment`, `--increment-min`,
`--increment-max`); the attack form gets the same option for mask and hybrid
modes, since a single run benefits from it too. *(Builder-check call)*
Increment follows hashcat's own model: the step stores the full mask
(`?a?a?a?a?a?a`) and the min/max lengths, and hashcat tries the mask's
prefixes. Shatter does not invent a "unit × length" format; stored queues
stay plain hashcat settings, and §5 can ask hashcat for their keyspace.

Each step shows a one-line label built from its fields ("Wordlist
rockyou.txt + best66.rule", "Mask ?a?a?a?a?a?a, lengths 1–6", "Hybrid
rockyou.txt + ?d?d").

### Running a queue

A queue runner in the backend (core) drives the steps, so that Save & exit,
Restore and the results collector work the same way they do for one run. The
UI only sends the queue at Start and shows events.

- The target is prepared once (the hash list model from the results table
  work); one `ResultCollector` spans the whole queue.
- Before step 1, the existing potfile check runs; if everything is already
  cracked, the queue ends at once, as a single run does today.
- Each step is one hashcat run with the step's attack fields merged into the
  run settings. After a step, the runner reads its results (outfile tail and
  potfile check as today) and then:
  - every entry cracked → the queue ends, remaining steps marked "skipped";
  - hashcat exhausted the step (exit 1) or finished (exit 0) → next step;
  - Stop → the queue ends, remaining steps stay "waiting";
  - Save & exit → the queue ends and is saved (below);
  - hashcat failed (could not run, bad argument, missing file) → the queue
    ends with the error, remaining steps stay "waiting".
- Each result row records the step number that produced it; rows from the
  potfile check before step 1 have no step. *(Builder-check call)* The
  rows found so far are saved in the queue file, so after Restore the table
  shows earlier steps' rows with their step numbers again. Each step has
  its own outfile (`cracked_<session>_s<N>.txt`), so a step never deletes
  another step's results.
- Events to the UI: `queue_step` with the step index and its new state
  (running, done with cracked count, skipped, failed) and the existing
  status/progress/result_rows events per step.

### Potfile during a queue

- Potfile in use: hashcat already leaves out what is in the potfile, so a
  later step only works on what is left.
- "Don't use the potfile" on: the queue passes `--potfile-path` to a file of
  its own under the sessions folder instead of `--potfile-disable`, so later
  steps skip earlier cracks. That file is deleted when the queue ends, and
  kept while a saved queue waits for Restore.

### Save & exit and Restore

- A queue run always has a session name, so Save & exit works: the form's
  session name if set, otherwise one Shatter makes (`queue-<date>-<time>`).
- Next to the step's `.restore` file the runner keeps a queue file
  (`<session>.queue.json`): the steps, the index of the running step, each
  step's state and cracked count, the target (pasted text or list file
  path), mode, run settings, and the queue potfile path if any.
- Restore of a `.restore` that has a queue file next to it resumes that step
  from its position (as Restore does today), then runs the remaining steps
  with the saved settings, and the queue panel shows the saved queue.
- When the queue ends in any way other than Save & exit, its queue file is
  removed, like a finished session's restore file.
- *(Builder-check call)* The Restore file dialog accepts a `.queue.json` as
  well as a `.restore`. Save & exit between two steps, or before hashcat has
  written a `.restore` for the running step, still saves the queue file; its
  Restore then starts that step from the beginning (the message says so).
  Picking a `.restore` that has a queue file next to it restores the queue.

### Ladders

- Built-in ladders live in code; the user cannot delete them, but loading one
  only fills the queue, which is then editable.
- Built-ins (contents are the builder's call; rule files must be ones hashcat
  ships, found in its rules folder; hashcat 8 ships `best66.rule`, earlier
  versions `best64.rule`, so pick whichever exists):
  - Quick check: the selected wordlist.
  - Common passwords with variations: wordlist, then wordlist + best66.
  - Short brute force: mask `?a` with increment 1–6.
  - Thorough: wordlist, wordlist + best66, wordlist + a larger shipped rule
    set, hybrid wordlist + `?d?d?d?d`, mask `?a` 1–7.
- *(Builder-check call)* Loading a ladder or a saved queue replaces the
  queue (a toast says how many steps were replaced, if any); to combine,
  load first and then Add to queue.
- Saved queues: stored in Shatter's config under a name; Load ladder lists
  built-ins first, then saved ones; a saved one can be deleted from that
  menu. Saving under an existing name asks before replacing.

### Queue panel behaviour

- Steps can be removed and moved up or down while the queue is not running.
- While running, the panel shows each step's state; the form and the queue
  are locked as the form is today during a run.
- Clear empties the queue (not while running).
- The queue itself (not its run state) is kept between app starts, like the
  other form fields.

## Constraints

- Linux and Windows. Paths, encodings and process control as in the rest of
  the app (CTRL_BREAK / SIGINT, Save & exit limits documented in
  docs/WINDOWS_TEST.md).
- All new hashcat arguments go through `core.sanitizer.require`.
- The user's files are never written; Shatter's own files live under its temp
  and sessions folders.
- Tests never touch the user's real potfile or config (temp paths).

## Approaches considered

1. **Backend queue runner (chosen).** Core runs the steps; Save & exit and
   Restore can record and resume the step, the results collector spans the
   queue, and the UI stays a view.
2. **UI drives the queue** by calling `start_crack` per step. Less backend
   code, but the queue would not survive Save & exit or an app restart, and
   the collector would restart per step. Rejected: fails the restore goal.
3. **One hashcat run with several attacks.** hashcat has no such mode
   (`.hcmask` files cover only masks). Rejected.

## Left to the builder

- Exact UI layout and copy within the sketch and the existing design system.
- File and class names, event payload details beyond the fields named above.
- Contents of the built-in ladders within the rules above.
- Also on this branch: add `windows-latest` to the CI test matrix so unit and
  frontend tests run on Windows for every PR (no GPU there; real-hashcat
  integration tests skip themselves).

## Later (recorded in ROADMAP)

- Demo GIFs for the README after the roadmap is done (user request).
