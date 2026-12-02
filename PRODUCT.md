# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

(A pywebview desktop window: WebKitGTK on Linux, WebView2 on Windows. A frameless
window with its own title bar; no browser chrome, no mobile layout.)

## Users

Two groups use the same screens:

- Security professionals (pentesters, red teams) cracking hashes they recovered
  during authorized engagements. They know hashcat and want to skip typing flags.
- CTF players and learners who do not remember hashcat's modes and options and
  need the interface to explain what it is about to do.

The job in both cases: paste or extract a hash, start the right attack, watch
it run, and get the password.

## Product Purpose

Shatter puts Hashcat and John the Ripper behind one desktop interface. It
detects the hash type, extracts hashes from encrypted files and Wi-Fi captures,
builds the command, runs it, and shows the result. Success means the user does
as little by hand as possible: the user's stated goal is "reduce manual work".

## Positioning

One window covers the whole path, from an encrypted file or a capture to a
cracked password. It picks the engine (hashcat or John) and the mode for the
user instead of asking them to know which tool handles which format.

## Operating Context

- Long runs (minutes to days) on a local GPU; the user glances at progress,
  speed and ETA, pauses, checkpoints and restores sessions.
- Inputs: pasted hashes, hash files, encrypted archives and documents
  (`*2john` tools), `.cap/.pcap/.pcapng` handshakes.
- Outputs: the cracked password, the live engine log, and the potfiles.
- Runs offline; fonts and CSS are bundled.

## Capabilities and Constraints

- Engines: hashcat (all attack modes, rules, masks, custom charsets,
  skip/limit, devices, workload, temperature abort) and John the Ripper.
- Process control: pause, resume, checkpoint, restore, stop.
- Potfile viewer for hashcat and John potfiles.
- Tool discovery and, on Windows, in-app download of the tools.
- Frontend: one `index.html` with precompiled Tailwind (`style.css`) plus
  inline CSS, and vanilla JS (`app.js`, CRLF line endings). No build step at
  runtime.

## Brand Commitments

- Name: Shatter. Logo: `assets/Shatter.png` (orange mark).
- The dark interface with an orange accent is the established identity and
  stays (user decision, 2026-12-02: refine, do not replace).

## Evidence on Hand

- No testimonials, user counts or benchmarks exist; do not invent any.

## Product Principles

1. Automate the choice when the input already answers it (engine, mode,
   format); keep a manual override for the expert.
2. Show the state of a run truthfully: what is running, what it found, what failed.
3. Never lose the user's work: checkpoints, potfiles and settings survive.
4. Explain options in plain words for learners without slowing down experts.

## Accessibility & Inclusion

No product-specific requirement established; follow WCAG AA contrast and
full keyboard operation.
