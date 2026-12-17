import logging
import re

_PATTERNS = [
    (re.compile(r"(Bearer\s+)[A-Za-z0-9_\-\.]+", re.I), r"\1[REDACTED]"),
    (re.compile(r"(password=)[^&\s]+", re.I), r"\1[REDACTED]"),
    (re.compile(r"(csrf_token=)[^&\s]+", re.I), r"\1[REDACTED]"),
]


class RedactFilter(logging.Filter):
    """Masks tokens and passwords so they never reach the log file."""

    def filter(self, record):
        msg = record.getMessage()
        for pattern, repl in _PATTERNS:
            msg = pattern.sub(repl, msg)
        record.msg, record.args = msg, ()
        return True
