"""
detector.py — Hash type detection using name-that-hash library.

Primary: name-that-hash (NTH) for 300+ hash types with popularity ranking.
Fallback: Hashcat-specific regex patterns for hashes NTH doesn't recognize
         (e.g., WPA*02, $pkzip2$, $keepass$, NetNTLM challenge/response, etc.)
"""

import re
from functools import lru_cache


# ──────────────────────────────────────────────
#  Hashcat-Only Fallback Patterns
#  These are hash formats that NTH does NOT reliably detect
#  but Hashcat supports. Tested empirically against NTH 1.11.
# ──────────────────────────────────────────────

_HASHCAT_FALLBACKS: list[tuple[re.Pattern, str]] = [
    # WPA/WPA2 PMKID/EAPOL (m=22000)
    (re.compile(r'^WPA\*'), "WPA/WPA2 PMKID/EAPOL (m=22000)"),

    # PKZIP variants
    (re.compile(r'(?:^|:)\$pkzip2?\$'), "PKZIP (m=17200)"),
    (re.compile(r'(?:^|:)\$zip2?\$'), "ZIP / WinZip (m=13600)"),

    # RAR
    (re.compile(r'^\$RAR3\$'), "RAR3-hp (m=12500)"),
    (re.compile(r'^\$rar5\$'), "RAR5 (m=13000)"),

    # 7-Zip
    (re.compile(r'^\$7z\$'), "7-Zip (m=11600)"),

    # PDF
    # PDF: the mode follows the security handler's revision ($pdf$V*R*...)
    (re.compile(r'^\$pdf\$\d+\*2\*'), "PDF 1.1-1.3 (m=10400)"),
    (re.compile(r'^\$pdf\$\d+\*[34]\*'), "PDF 1.4-1.6 (m=10500)"),
    (re.compile(r'^\$pdf\$\d+\*5\*'), "PDF 1.7 Level 3 (m=10600)"),
    (re.compile(r'^\$pdf\$\d+\*6\*'), "PDF 1.7 Level 8 (m=10700)"),
    (re.compile(r'^\$pdf\$'), "PDF (m=10400)"),

    # MS Office
    (re.compile(r'^\$office\$\*2010\*'), "MS Office 2010 (m=9500)"),
    (re.compile(r'^\$office\$\*2013\*'), "MS Office 2013 (m=9600)"),
    (re.compile(r'^\$office\$'), "MS Office 2007 (m=9400)"),

    # KeePass
    (re.compile(r'^\$keepass\$'), "KeePass (m=13400)"),

    # BitLocker
    (re.compile(r'^\$bitlocker\$'), "BitLocker (m=22100)"),

    # VeraCrypt
    (re.compile(r'^\$veracrypt\$'), "VeraCrypt (m=13721)"),

    # LUKS
    (re.compile(r'^\$luks\$'), "LUKS (m=14600)"),

    # FileVault 2
    (re.compile(r'^\$fvde\$'), "FileVault 2 (m=16700)"),

    # 1Password
    (re.compile(r'^\$(1password|agilekeychain)\$'), "1Password (m=6600)"),

    # LastPass
    (re.compile(r'^\$lastpass\$'), "LastPass (m=6800)"),

    # Telegram Desktop
    (re.compile(r'^\$telegram\$'), "Telegram Desktop (m=22301)"),

    # Signal
    (re.compile(r'^\$signal\$'), "Signal (m=28200)"),

    # TACACS+
    (re.compile(r'^\$tacacs-plus\$'), "TACACS+ (m=16100)"),

    # SIP Digest
    (re.compile(r'^\$sip\$'), "SIP Digest Auth (m=11400)"),

    # SNMP v3
    (re.compile(r'^\$SNMPv3\$'), "SNMP v3 (m=26700)"),

    # DPAPI
    (re.compile(r'^\$DPAPImk\$'), "DPAPI masterkey (m=15300)"),

    # GRUB2
    (re.compile(r'^grub\.pbkdf2\.sha512'), "GRUB2 (m=7200)"),

    # Kerberos 5 variants
    (re.compile(r'^\$krb5tgs\$'), "Kerberos 5 TGS-REP (m=13100)"),
    (re.compile(r'^\$krb5asrep\$'), "Kerberos 5 AS-REP (m=18200)"),
    (re.compile(r'^\$krb5pa\$23\$'), "Kerberos 5 Pre-Auth (m=7500)"),
    (re.compile(r'^\$krb5pa\$17\$'), "Kerberos 5 AES128 (m=19600)"),
    (re.compile(r'^\$krb5pa\$18\$'), "Kerberos 5 AES256 (m=19700)"),

    # NetNTLMv2 (challenge/response format)
    (re.compile(r'^[^:]+::\S+:[a-f0-9]{16}:[a-f0-9]{32}:[a-f0-9]+$', re.IGNORECASE),
     "NetNTLMv2 (m=5600)"),

    # NetNTLMv1
    (re.compile(r'^[^:]+::\S+:[a-f0-9]{48}:[a-f0-9]{48}:[a-f0-9]{16}$', re.IGNORECASE),
     "NetNTLMv1 (m=5500)"),

    # IPMI2 RAKP
    (re.compile(r'^[a-f0-9]{40}:[a-f0-9]+:[a-f0-9]+:[a-f0-9]+$', re.IGNORECASE),
     "IPMI2 RAKP (m=7300)"),

    # MSSQL 2012+
    (re.compile(r'^0x0200[a-f0-9]{136}$', re.IGNORECASE), "MSSQL 2012+ (m=1731)"),

    # MSSQL 2005
    (re.compile(r'^0x0100[a-f0-9]{88}$', re.IGNORECASE), "MSSQL 2005 (m=132)"),

    # MySQL 4.1+
    (re.compile(r'^\*[a-f0-9]{40}$', re.IGNORECASE), "MySQL 4.1+ (m=300)"),

    # PostgreSQL MD5
    (re.compile(r'^md5[a-f0-9]{32}$', re.IGNORECASE), "PostgreSQL MD5 (m=12)"),

    # macOS v10.8+
    (re.compile(r'^\$ml\$\d+\$[a-f0-9]+\$[a-f0-9]+$', re.IGNORECASE), "macOS v10.8+ (m=7100)"),

    # Oracle 11g+
    (re.compile(r'^S:[a-f0-9]{60}$', re.IGNORECASE), "Oracle 11g+ (m=112)"),

    # LDAP variants
    (re.compile(r'^\{SSHA\}'), "LDAP SSHA (m=111)"),
    (re.compile(r'^\{SSHA256\}'), "LDAP SSHA256 (m=1411)"),
    (re.compile(r'^\{SSHA512\}'), "LDAP SSHA512 (m=1711)"),

    # Cisco Type 8 / 9
    (re.compile(r'^\$8\$'), "Cisco Type 8 (m=9200)"),
    (re.compile(r'^\$9\$'), "Cisco Type 9 (m=9300)"),
]


def extract_all_m_values(detection_str: str) -> list[str]:
    """Returns all possible m= values."""
    return re.findall(r'm=(\d+)', detection_str)


def extract_m_value(detection_str: str) -> str | None:
    """Backwards compatible: Returns the first m= value."""
    values = extract_all_m_values(detection_str)
    return values[0] if values else None


@lru_cache(maxsize=128)
def detect_hash_type(hash_value: str) -> str:
    """
    Detect hash type(s) for a given hash string.

    Strategy:
        1. Try name-that-hash first (300+ types, popularity-ranked)
        2. Filter to only results that have a Hashcat mode
        3. If NTH finds nothing usable, fall back to Hashcat-specific regex patterns

    Results are cached (LRU, 128 entries) since this is called on every keystroke.

    Returns:
        Formatted string like "MD5 (m=0)  |  NTLM (m=1000)"
        or "Unknown / Custom" if nothing matches.
    """
    # Take only the first line — users may paste multi-line hash lists,
    # which would break regex anchors (^ and $).
    h = hash_value.splitlines()[0].strip() if hash_value.strip() else ""
    if not h:
        return "None"

    candidates: list[str] = []

    # ── Step 1: Hashcat-specific unambiguous patterns ──
    # Check these first, because NTH sometimes hallucinates on custom Hashcat formats
    # (e.g. $rar5$ being detected as SAP CODVN B).
    for pattern, label in _HASHCAT_FALLBACKS:
        if pattern.search(h):
            candidates.append(label)
            break

    # ── Step 2: name-that-hash (lazy import) ──
    # Only run if we didn't find a definitive Hashcat-specific match
    if not candidates:
        try:
            from name_that_hash import runner
            api_result = runner.api_return_hashes_as_dict([h])
            nth_matches = api_result.get(h, [])
        except Exception as e:
            import logging
            logging.getLogger(__name__).debug("NTH detection failed: %s", e)
            nth_matches = []

        # Filter: only keep results with a valid Hashcat mode
        for match in nth_matches:
            hc_mode = match.get("hashcat")
            name = match.get("name", "Unknown")
            extended = match.get("extended", False)

            if hc_mode is not None and not extended:
                candidates.append(f"{name} (m={hc_mode})")

    # De-duplicate while preserving order, then limit to top 5
    unique = list(dict.fromkeys(candidates))[:5]

    if not unique:
        return "Unknown / Custom"

    return "  |  ".join(unique)


# ──────────────────────────────────────────────
#  Candidates, hash lists and remembered choices
# ──────────────────────────────────────────────

_LIST_SAMPLE = 20
_PWDUMP_CANDIDATES = [{"mode": "1000", "name": "NTLM"}, {"mode": "3000", "name": "LM"}]


def candidates(hash_value: str) -> list[dict]:
    """Every hashcat mode that matches one hash, most likely first: [{mode, name}]."""
    found = detect_hash_type(hash_value.strip()) if hash_value.strip() else "None"
    out = []
    for part in found.split("  |  "):
        m = re.match(r"^(.*) \(m=(\d+)\)$", part.strip())
        if m and all(c["mode"] != m.group(2) for c in out):   # one entry per mode
            out.append({"mode": m.group(2), "name": m.group(1)})
    return out


def signature(hash_part: str) -> str | None:
    """The format a remembered choice applies to: hex of a given length, or a
    $id$ prefix. None when the format is not specific enough to remember."""
    h = hash_part.strip()
    if re.fullmatch(r"[0-9A-Fa-f]+", h):
        return f"hex{len(h)}"
    m = re.match(r"^\$([A-Za-z0-9_-]+)\$", h)
    return f"${m.group(1)}$" if m else None


def _hash_part(line: str, kind: str) -> str:
    from core.hashlist import _PWDUMP, _SHADOW
    if kind == "pwdump" and (m := _PWDUMP.match(line)):
        return m.group(3)
    if kind == "shadow" and (m := _SHADOW.match(line)):
        return m.group(2)
    if kind == "user" and ":" in line:
        return line.split(":", 1)[1]
    return line


def _same(a: list[dict], b: list[dict]) -> bool:
    return [x["mode"] for x in a] == [x["mode"] for x in b]


def detect_target(text: str, usernames: str = "auto", remembered: dict | None = None) -> dict:
    """Detection for a pasted hash or the first lines of a list.

    Returns {source: hash|list|None, kind, candidates, m_value, mixed, sampled,
    signature, remembered}. A list is detected from the hash part of its first
    lines (usernames, pwdump and shadow fields removed); when those lines do
    not agree, nothing is picked (mixed). A remembered choice is used only if
    it is one of the candidates.
    """
    from core.hashlist import scan_kind
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()][:_LIST_SAMPLE]
    result = {"source": None, "kind": "plain", "candidates": [], "m_value": None,
              "mixed": False, "sampled": len(lines), "signature": None, "remembered": False}
    if not lines:
        return result
    result["source"] = "hash" if len(lines) == 1 else "list"

    # One pasted line keeps today's detection; its hash part is a fallback.
    kind = scan_kind(lines, None, usernames)[0]
    result["kind"] = kind
    if kind == "pwdump":
        found = [list(_PWDUMP_CANDIDATES) for _ in lines]
        parts = [_hash_part(ln, kind) for ln in lines]
    else:
        found, parts = [], []
        for ln in lines:
            part = _hash_part(ln, kind)
            c = candidates(part)
            if not c and len(lines) == 1 and part != ln:
                c = candidates(ln)
            found.append(c)
            parts.append(part)
            if not _same(found[0], c):
                break   # mixed already: no need to look at the rest
    if any(not _same(found[0], c) for c in found[1:]):
        result["mixed"] = True
        return result
    cands = found[0]
    if not cands:
        return result
    # pwdump picks get their own key: a 32-hex NT field must not decide how
    # later plain 32-hex hashes are read.
    sig = "pwdump" if kind == "pwdump" else signature(parts[0])
    result["signature"] = sig
    choice = (remembered or {}).get(sig) if sig else None
    if choice and any(c["mode"] == choice for c in cands):
        cands = sorted(cands, key=lambda c: c["mode"] != choice)
        result["remembered"] = True
    result["candidates"] = cands
    result["m_value"] = cands[0]["mode"]
    return result


# Remembered choices: {signature: mode}, written when the user picks one of
# several candidates. Only ever used to reorder candidates of the same format.
def _choices_file():
    from core import TEMP_DIR
    return TEMP_DIR / "mode_choices.json"


CHOICES_FILE = None   # tests point this at a temp file


def load_choices() -> dict:
    import json
    path = CHOICES_FILE or _choices_file()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return {str(k): str(v) for k, v in data.items()} if isinstance(data, dict) else {}


def remember_choice(sig: str, mode: str) -> None:
    import json
    import os
    if not sig or not re.fullmatch(r"\d{1,6}", str(mode or "")):
        raise ValueError("Nothing to remember.")
    path = CHOICES_FILE or _choices_file()
    choices = load_choices()
    choices[str(sig)[:40]] = str(mode)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(choices, indent=1), encoding="utf-8")
    os.replace(tmp, path)


def read_list_head(path: str, lines: int = _LIST_SAMPLE) -> str:
    """The first non-empty lines of a hash list file (never the whole file)."""
    out: list[str] = []
    # utf-8-sig drops a BOM, as the list reader for hashcat does.
    with open(path, encoding="utf-8-sig", errors="replace") as f:
        for i, line in enumerate(f):
            if line.strip():
                out.append(line.rstrip("\r\n"))
            if len(out) >= lines or i > 10_000:
                break
    return "\n".join(out)


def describe(result: dict) -> dict:
    """detect_target's result plus the fields the page has always used."""
    cands = result["candidates"]
    if cands:
        algo = "  |  ".join(f"{c['name']} (m={c['mode']})" for c in cands)
    elif result["mixed"]:
        algo = "Mixed hash types"
    elif result["source"] is None:
        algo = "None"
    else:
        algo = "Unknown / Custom"
    return {**result, "algo": algo, "needs_manual_selection": result["m_value"] is None}
