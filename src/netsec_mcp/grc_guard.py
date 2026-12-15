"""Guard a local demo session. Never persist request bodies."""

import hashlib
import ipaddress
import json
import os
import re
from datetime import UTC, datetime
from pathlib import Path

from filelock import FileLock

AUDIT = Path("audit_trail.jsonl")


def ticket(value=None):
    if value is None or value == "":
        return "UNASSIGNED"
    if not isinstance(value, str) or not re.fullmatch(
        r"(INC|CHG|PRB|RITM)[0-9]{6,12}", value
    ):
        raise ValueError("Expected INC, CHG, PRB or RITM plus 6-12 digits")
    return value


def pan(match):
    digits = [int(c) for c in match[0] if c.isdigit()][::-1]
    total = sum(
        d if i % 2 == 0 else d * 2 - (9 if d >= 5 else 0) for i, d in enumerate(digits)
    )
    return "[REDACTED_PCI_PAN]" if total % 10 == 0 else match[0]


class Session:
    def __init__(self):
        self.salt = os.urandom(16)

    def token(self, m):
        try:
            addr = ipaddress.ip_address(m[0])
        except ValueError:
            return m[0]
        return (
            "IP_TOKEN_"
            + hashlib.sha256(self.salt + addr.packed).hexdigest()[:8].upper()
        )

    def scrub(self, s):
        if isinstance(s, int) and not isinstance(s, bool) and s >= 100000000:
            return self.scrub(str(s))
        if isinstance(s, dict):
            result = {}
            for k, v in s.items():
                field = re.sub("[^a-z]", "", str(k).lower())
                if field.endswith(("apikey", "accesstoken", "secretaccesskey")):
                    value = "[REDACTED_API_KEY]"
                elif re.fullmatch(
                    r"(?:bank)?(?:account|acct|routing|aba)(?:number|num|no|id)?", field
                ):
                    value = "[REDACTED_GLBA_ACCT]"
                else:
                    value = self.scrub(v)
                result[self.scrub(k)] = value
            return result
        if isinstance(s, list):
            return [self.scrub(v) for v in s]
        if not isinstance(s, str):
            return s
        s = "".join(c if c.isprintable() else " " if c.isspace() else "" for c in s)
        for label, pattern in [
            ("AUTH", r"Bearer\s+\S+"),
            ("JWT", r"eyJ[\w-]*\.[\w-]+\.[\w-]*"),
            (
                "API_KEY",
                r"""(?:api[ _-]?key|secret[ _-]?access[ _-]?key|access[ _-]?token)["']?\s*[:=]\s*["']?[^"'\s,}]+|(?:AKIA|ASIA)[A-Z0-9]{16}|sk-[\w-]{8,}""",
            ),
            (
                "GLBA_ACCT",
                r"""(?:account|acct|routing|aba|bank_account)(?:[ _-]?(?:number|num|no|id))?["']?\s*[:=#.-]?\s*["']?\d(?:[ -]?\d){3,19}(?!\d)""",
            ),
            ("PII_EMAIL", r"(?<![\w.+-])[\w.+-]+@[\w.-]+"),
        ]:
            s = re.sub(pattern, f"[REDACTED_{label}]", s, flags=re.IGNORECASE)
        s = re.sub(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)", pan, s)
        s = re.sub(
            r"(?<!\d)(?:\d{3}[- ]\d\d[- ]\d{4}|\d{9})(?!\d)", "[REDACTED_GLBA_SSN]", s
        )
        return re.sub(
            r"\b(?:\d{1,3}\.){3}\d{1,3}\b|(?<!\w)[\da-fA-F]*:[\da-fA-F:]*:[\da-fA-F:]*",
            self.token,
            s,
        )


def digest(row):
    return hashlib.sha256(json.dumps(row, sort_keys=True).encode()).hexdigest()


def _verify():
    prev = "0" * 64
    rows = []
    if AUDIT.exists():
        for line in AUDIT.read_text().splitlines():
            row = json.loads(line)
            if not isinstance(row, dict) or not {"hash", "previous"} <= row.keys():
                raise ValueError("Malformed audit entry")
            stamp = row.pop("hash")
            if row["previous"] != prev or digest(row) != stamp:
                raise ValueError("Broken audit chain")
            prev = stamp
            rows.append(dict(row, hash=stamp))
    return rows


def verify():
    with FileLock(str(AUDIT) + ".lock"):
        return _verify()


def audit(tool, ticket_id=None):
    try:
        ref = ticket(ticket_id)
    except ValueError:
        ref = "INVALID"
    with FileLock(str(AUDIT) + ".lock"):
        rows = _verify()
        row = {
            "time": datetime.now(UTC).isoformat(),
            "tool": tool,
            "ticket_id": ref,
            "previous": rows[-1]["hash"] if rows else "0" * 64,
        }
        with AUDIT.open("a") as f:
            f.write(json.dumps(dict(row, hash=digest(row))) + "\n")
    if ref == "INVALID":
        raise ValueError("Invalid ticket ID")
    return ref
