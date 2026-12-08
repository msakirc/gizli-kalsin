"""gizli-kalsin: a reversible-redaction gateway and guardrails for Claude Code.

Called redact-guard until 2026-12-08; settings under the old name keep working."""
import os as _os

__version__ = "2026-12-08a"


def env(name: str, default=None):
    """GIZLI_KALSIN_<name>, else the same variable under the old name (REDACT_GUARD_<name>)."""
    v = _os.environ.get("GIZLI_KALSIN_" + name)
    return v if v is not None else _os.environ.get("REDACT_GUARD_" + name, default)
