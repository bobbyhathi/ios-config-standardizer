"""Remove secrets from a configuration before it is processed or shown.

A router config carries pre-shared keys, enable secrets, BGP neighbour
passwords, SNMP communities and server keys. None of them matter to naming,
and all of them are copied into every output: the standardised configs, the
diffs, the change scripts and the zip. Removing them first keeps them out of
all of those.

Type-5/8/9 hashes are removed too. They are not reversible the way type 7 is,
but a hash still gives an attacker something to attack offline.

This is a list of known commands, not a guarantee: a secret in a command not
listed here passes through. The patterns err towards removing too much.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import List, Optional, Tuple

PLACEHOLDER = "<REMOVED>"

# An optional IOS encryption type (0, 5, 6, 7, 8, 9) before a secret.
_TYPE = r'(?:[05-9]\s+)?'

# (what it is, regex, parent). Group 1 is the command up to the secret and is
# kept; group 2 is the secret. ``parent``, when set, is a regex the enclosing
# top-level line must match: a bare ``key 7 X`` is a secret under
# ``tacacs server``, but ``key 1`` under ``key chain`` is only a key number.
SECRET_PATTERNS: Tuple[Tuple[str, str, Optional[str]], ...] = (
    ("Keyring pre-shared key",
     rf'^(\s*pre-shared-key\s+(?:address|hostname)\s+\S+(?:\s+[\d.]+)?\s+key\s+{_TYPE})(\S+)', None),
    ("IKEv2 pre-shared key",
     rf'^(\s*pre-shared-key\s+(?:local\s+|remote\s+)?{_TYPE})(?!address\b|hostname\b)(\S+)', None),
    ("ISAKMP key", rf'^(\s*crypto\s+isakmp\s+key\s+{_TYPE})(\S+)', None),
    ("Enable secret",
     rf'^(\s*enable\s+(?:secret|password)\s+(?:level\s+\d+\s+)?{_TYPE})(\S+)', None),
    ("User password", rf'^(\s*username\s+\S+\b.*?\b(?:secret|password)\s+{_TYPE})(\S+)', None),
    ("BGP neighbour password", rf'^(\s*neighbor\s+\S+\s+password\s+{_TYPE})(\S+)', None),
    ("Line password", rf'^(\s*password\s+{_TYPE})(\S+)', None),
    ("SNMP community", r'^(\s*snmp-server\s+community\s+)(\S+)', None),
    ("SNMP host community",
     r'^(\s*snmp-server\s+host\s+\S+\s+(?:vrf\s+\S+\s+)?(?:(?:informs|traps)\s+)?'
     r'(?:version\s+(?:1|2c)\s+)?)(?!version\b|informs\b|traps\b|vrf\b)(\S+)', None),
    ("SNMPv3 auth key", r'^(\s*snmp-server\s+user\s+.*?\bauth\s+\S+\s+)(\S+)', None),
    ("SNMPv3 privacy key", r'^(\s*snmp-server\s+user\s+.*?\bpriv\s+\S+(?:\s+\d+)?\s+)(\S+)', None),
    ("TACACS/RADIUS key",
     rf'^(\s*(?:tacacs-server|radius-server)\s+(?:host\s+\S+\s+)?key\s+{_TYPE})(\S+)', None),
    ("AAA server key", rf'^(\s*key\s+{_TYPE})(\S+)',
     r'^(?:tacacs\s+server|radius\s+server)\b'),
    ("AAA server key", rf'^(\s*server-private\s+\S+.*?\bkey\s+{_TYPE})(\S+)', None),
    ("Key-chain key string", rf'^(\s*key-string\s+{_TYPE})(\S+)', None),
    ("OSPF authentication key", rf'^(\s*ip\s+ospf\s+authentication-key\s+{_TYPE})(\S+)', None),
    ("OSPF MD5 key", rf'^(\s*ip\s+ospf\s+message-digest-key\s+\d+\s+md5\s+{_TYPE})(\S+)', None),
    ("NTP authentication key", rf'^(\s*ntp\s+authentication-key\s+\d+\s+md5\s+)(\S+)', None),
    ("HSRP authentication",
     rf'^(\s*standby\s+\d+\s+authentication\s+(?:md5\s+key-string\s+{_TYPE}|text\s+|(?!md5\b)))(\S+)',
     None),
)

_COMPILED = tuple(
    (what, re.compile(pattern, re.IGNORECASE), re.compile(parent, re.IGNORECASE) if parent else None)
    for what, pattern, parent in SECRET_PATTERNS
)


@dataclass(frozen=True)
class Redaction:
    """One secret removed: where it was and what it was, never the value."""
    line: int        # 1-based
    what: str


def redact_secrets(config: str) -> Tuple[str, List[Redaction]]:
    """Return the config with every recognised secret replaced, and what was removed."""
    removed: List[Redaction] = []
    out: List[str] = []
    parent = ""
    for number, line in enumerate(config.splitlines(keepends=True), start=1):
        if line[:1] not in (" ", "\t") and line.strip() not in ("", "!"):
            parent = line.strip()
        # Every pattern, not just the first: an SNMPv3 user line carries two keys.
        for what, pattern, needs_parent in _COMPILED:
            if needs_parent is not None and (line[:1] not in (" ", "\t")
                                             or not needs_parent.match(parent)):
                continue
            match = pattern.match(line)
            if match and match.group(2) != PLACEHOLDER:
                line = line[:match.start(2)] + PLACEHOLDER + line[match.end(2):]
                removed.append(Redaction(line=number, what=what))
        out.append(line)
    return "".join(out), removed


def contains_redacted(text: str) -> bool:
    return PLACEHOLDER in text
