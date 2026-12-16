# Security Policy

## Supported versions

Only the newest release line gets security fixes.

| Version | Supported |
|---------|-----------|
| 1.2.x   | Yes       |
| < 1.2   | No        |

## Reporting a vulnerability

Please report security problems privately, not in a public issue.

Use GitHub's private vulnerability reporting: open the repository's
**Security** tab and choose **Report a vulnerability**
(<https://github.com/burakxrd/shatter/security/advisories/new>).

Include what you found, the Shatter version and platform, and the steps to
reproduce it. You will get an answer as soon as the report has been read;
this is a one-person project, so please allow some time for a fix.

## Scope

In scope: Shatter itself, which is the code in this repository and the
packages published on its Releases page. Examples are the tool download and
checksum checks, the handling of session and restore files, the files Shatter
writes to `temp/`, and the local web page and its bridge to Python.

Out of scope: vulnerabilities in hashcat, John the Ripper or their `*2john`
extractors. Please report those to their own projects:

- hashcat: <https://github.com/hashcat/hashcat>
- John the Ripper: <https://github.com/openwall/john>
