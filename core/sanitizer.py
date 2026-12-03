"""Logical validation of CLI arguments."""

import re
import logging

log = logging.getLogger(__name__)

# Argument types and rules
_VALIDATORS = {
    "session_name": {
        "pattern": re.compile(r'^[a-zA-Z0-9_\-.]+$'),
        "max_length": 64,
        "description": "Session name",
    },
    "workload_profile": {
        "pattern": re.compile(r'^[1-4]$'),
        "max_length": 1,
        "description": "Workload profile (1-4)",
    },
    "mask": {
        # Any printable character: masks hold literal password text, which may
        # include quotes or non-ASCII letters. A leading '-' is still rejected.
        "pattern": re.compile(r'^[^\x00-\x1f\x7f]+$'),
        "max_length": 256,
        "description": "Mask pattern",
    },
    "attack_mode": {
        "pattern": re.compile(r'^(0|1|3|6|7|9)$'),
        "max_length": 1,
        "description": "Attack mode",
    },
    "m_value": {
        "pattern": re.compile(r'^\d{1,6}$'),
        "max_length": 6,
        "description": "Hash mode",
    },
    "device": {
        "pattern": re.compile(r'^\d{1,2}(,\d{1,2})*$'),
        "max_length": 64,
        "description": "Device list",
    },
    "skip": {
        "pattern": re.compile(r'^\d{1,20}$'),
        "max_length": 20,
        "description": "Skip",
    },
    "limit": {
        "pattern": re.compile(r'^\d{1,20}$'),
        "max_length": 20,
        "description": "Limit",
    },
    "hwmon_temp_abort": {
        "pattern": re.compile(r'^\d{2,3}$'),
        "max_length": 3,
        "description": "Temperature abort",
    },
    "custom_charset": {
        "pattern": re.compile(r'^[^\x00-\x1f]{1,256}$'),
        "max_length": 256,
        "description": "Custom charset",
    },
    "increment_len": {
        "pattern": re.compile(r'^\d{1,2}$'),
        "max_length": 2,
        "description": "Increment length",
    },
    "jtr_format": {
        "pattern": re.compile(r'^[a-zA-Z0-9_\-]+$'),
        "max_length": 64,
        "description": "JtR format",
    },
    "path": {
        "pattern": re.compile(r'^[^\x00]+$'),
        "max_length": 4096,
        "description": "Path",
    },
}


def require(arg_name: str, value: str) -> str:
    """Return value if it is valid for arg_name, otherwise raise ValueError."""
    valid, err = validate_cli_arg(arg_name, str(value))
    if not valid:
        raise ValueError(err)
    return str(value)


def validate_cli_arg(arg_name: str, value: str) -> tuple[bool, str]:
    """Validates CLI argument.
    
    Returns:
        (is_valid, error_message)
    """
    if not value or not value.strip():
        return False, f"{arg_name} cannot be empty."

    # Option injection protection — values starting with '-'
    if value.startswith("-"):
        return False, f"{arg_name} cannot start with '-' (potential option injection)."

    validator = _VALIDATORS.get(arg_name)
    if not validator:
        # Unknown argument type — only length check
        if len(value) > 1024:
            return False, f"{arg_name} exceeds maximum length."
        return True, ""

    if len(value) > validator["max_length"]:
        return False, f"{validator['description']} exceeds max length ({validator['max_length']})."

    if not validator["pattern"].match(value):
        return False, f"{validator['description']} contains invalid characters."

    return True, ""
