"""John the Ripper format names for detected hashcat modes.

Without --format John guesses from the hash's shape, and a bare hex hash is
ambiguous: 32 hex digits load as LM, so a raw MD5 run finds nothing. The
detector gives a hashcat mode; this table turns it into John's name. Every
name was checked against John 1.9.1-ce (`john --list=formats`), and the raw
ones by cracking a sample hash.
"""

HC_TO_JOHN: dict[str, str] = {
    "0": "Raw-MD5",
    "100": "Raw-SHA1",
    "900": "Raw-MD4",
    "1000": "NT",
    "1300": "Raw-SHA224",
    "1400": "Raw-SHA256",
    "1700": "Raw-SHA512",
    "10800": "Raw-SHA384",
    "17600": "Raw-SHA3",       # SHA3-512
    "3000": "LM",
    "6000": "ripemd-160",
    "6100": "whirlpool",
    "300": "mysql-sha1",
    "400": "phpass",
    "500": "md5crypt",
    "1500": "descrypt",
    "1800": "sha512crypt",
    "7400": "sha256crypt",
    "3200": "bcrypt",
    "1100": "mscash",
    "2100": "mscash2",
    "5500": "netntlm",
    "5600": "netntlmv2",
    "13100": "krb5tgs",
    "18200": "krb5asrep",
}


def john_format_for(settings: dict, m_value: str | None) -> tuple[str | None, str | None]:
    """The --format a John run gets, and a line saying where it came from.

    A format set by the user wins. Otherwise the detected hashcat mode's John
    name; with no known name John picks the format itself.
    """
    given = (settings.get("jtr_format") or "").strip()
    if given:
        return given, None
    mode = (m_value or "").strip()
    if not mode:
        return None, None
    fmt = HC_TO_JOHN.get(mode)
    if fmt:
        return fmt, f"John format {fmt}, from the detected hashcat mode {mode}."
    return None, (f"No John format is known for hashcat mode {mode}: John picks one "
                  f"itself. If it finds nothing, set Format.")
