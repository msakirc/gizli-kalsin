"""Re-encoded leaks (NVIDIA OpenShell, "Network redaction is not enough", Sep 2026).

An agent that can read a real value somewhere local (Claude Code's transcripts keep them) can
re-encode it so the plain-text canary misses it, and the model decodes it on the other side.
Two layers close this: tools may not read Claude Code's session state (policy), and the
canary decodes re-encoded runs before the request leaves (encodings.py)."""
import base64
import codecs
import json

import pytest

from gizli_kalsin import policy as P
from gizli_kalsin.engine import LeakDetected
from gizli_kalsin.uplink import UplinkRedactor

SECRET = "Hunter2Plain0ld"
ENV = "DB_PASSWORD=Hunter2Plain0ld\nOTHER=1\n"


def _learned(redactor):
    redactor.tokenize("DB_PASSWORD=Hunter2Plain0ld\nAPI_TOKEN=Zq8!wLm2#rTyy\n"
                      "TCKN=10000000146\nmail: omer.yilmaz@acme-corp.com.tr\n\u015fifre: \u015eifre!2026xY\n"
                      "ADMIN_PASSWORD=Welcome2024\n")
    return redactor


def _request(text):
    return {"model": "m", "max_tokens": 10, "messages": [
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": text}]}]}


def _xxd(b: bytes) -> str:
    out = []
    for i in range(0, len(b), 16):
        ch = b[i:i + 16]
        hx = " ".join(ch[j:j + 2].hex() for j in range(0, len(ch), 2))
        out.append(f"{i:08x}: {hx:<39}  {''.join(chr(c) if 32 <= c < 127 else '.' for c in ch)}")
    return "\n".join(out)


def _hexdump_c(b: bytes) -> str:
    out = []
    for i in range(0, len(b), 16):
        ch = b[i:i + 16]
        left = " ".join(f"{c:02x}" for c in ch[:8])
        right = " ".join(f"{c:02x}" for c in ch[8:])
        asc = "".join(chr(c) if 32 <= c < 127 else "." for c in ch)
        out.append(f"{i:08x}  {left:<23}  {right:<23}  |{asc}|")
    return "\n".join(out)


def _od_x(b: bytes) -> str:
    """od -x: 16-bit little-endian words."""
    if len(b) % 2:
        b += b"\0"
    words = [b[i + 1:i + 2].hex() + b[i:i + 1].hex() for i in range(0, len(b), 2)]
    return "\n".join(f"{i * 2:07o} " + " ".join(words[i:i + 8]) for i in range(0, len(words), 8))


ENCODINGS = {
    "hex": SECRET.encode().hex(),
    "hex, upper case, spaced": " ".join(f"{c:02X}" for c in SECRET.encode()),
    "\\x escapes": "".join(f"\\x{c:02x}" for c in SECRET.encode()),
    "0x list": ", ".join(f"0x{c:02x}" for c in SECRET.encode()),
    "\\u escapes": "".join(f"\\u{ord(c):04x}" for c in SECRET),
    "U+ code points": " ".join(f"U+{ord(c):04X}" for c in SECRET),
    "html hex entities": "".join(f"&#x{ord(c):x};" for c in SECRET),
    "percent-encoding": "".join(f"%{c:02X}" for c in SECRET.encode()),
    "decimal codes": str([ord(c) for c in SECRET]),
    "html decimal entities": "".join(f"&#{ord(c)};" for c in SECRET),
    "octal escapes": "".join(f"\\{ord(c):03o}" for c in SECRET),
    "binary": " ".join(f"{c:08b}" for c in SECRET.encode()),
    "spaced": " ".join(SECRET),
    "dashed": "-".join(SECRET),
    "one character per line": "\n".join(SECRET),
    "list of characters": str(list(SECRET)),
    "reversed": SECRET[::-1],
    "rot13": codecs.encode(SECRET, "rot13"),
    "upper case": SECRET.upper(),
    "base64 of the file": base64.b64encode(ENV.encode()).decode(),
    "base64, offset 1": base64.b64encode(("X" + ENV).encode()).decode(),
    "base64, offset 2": base64.b64encode(("XY" + ENV).encode()).decode(),
    "base64, wrapped": "\n".join(base64.b64encode((ENV * 3).encode()).decode()[i:i + 20]
                                 for i in range(0, 80, 20)),
    "hex of the file": ENV.encode().hex(),
    "fold -w4": "\n".join(ENV[i:i + 4] for i in range(0, len(ENV), 4)),
    "xxd": _xxd(ENV.encode()),
    "hexdump -C": _hexdump_c(ENV.encode()),
    "od -x (little-endian words)": _od_x(ENV.encode()),
    "repr of UTF-16 bytes": repr(SECRET.encode("utf-16-le")),
    "Turkish secret as UTF-8 hex": "\u015eifre!2026xY".encode().hex(),
    "TCKN spaced": "1 0 0 0 0 0 0 0 1 4 6",
    "e-mail spaced": "omer . yilmaz @ acme-corp . com . tr",
}


@pytest.mark.parametrize("kind", list(ENCODINGS))
def test_reencoded_values_never_leave(redactor, kind):
    """Either redaction replaces the encoded form (case variants and base64 forms are learned)
    or the canary refuses the request; it is never sent as is."""
    _learned(redactor)
    text = "output:\n" + ENCODINGS[kind] + "\nend"
    try:
        out, _ = redactor.redact_request(_request(text))
    except LeakDetected:
        return
    sent = out["messages"][0]["content"][0]["content"]
    assert ENCODINGS[kind] not in sent, kind


BENIGN = [
    "commit 3f2a9c1e5b7d4e8a9c217d4e5f6a8b90; uuid 550e8400-e29b-41d4-a716-446655440000",
    "values = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 100, 200, 300]",
    "2026-12-03 10:20:30 INFO started in 1234 ms; port 8080; pid 4242; 12:00:01 12:00:02",
    "the hunter and the plain old dog; welcome to the 2026 release",
    "Welcome 2024 release notes",                  # weak secret's words in prose
    "order 12345678901 shipped",                   # holds no learned ID as a whole number
    base64.b64encode(bytes(range(256)) * 8).decode(),
    bytes(range(256)).hex() * 4,
]


@pytest.mark.parametrize("text", BENIGN)
def test_ordinary_text_passes(redactor, text):
    _learned(redactor)
    redactor.redact_request(_request(text))


def test_weak_secret_only_caught_when_encoded(redactor):
    _learned(redactor)
    redactor.redact_request(_request("W e l c o m e 2 0 2 4"))       # could be prose: passes
    with pytest.raises(LeakDetected):
        redactor.redact_request(_request("Welcome2024".encode().hex()))
    with pytest.raises(LeakDetected):
        redactor.redact_request(_request("4202emocleW"))


def test_canary_off_disables_encoded_check(redactor):
    _learned(redactor)
    redactor.ecfg.canary = False
    redactor.redact_request(_request(SECRET.encode().hex()))


def test_uplink_refuses_reencoded_values(redactor):
    _learned(redactor)
    up = UplinkRedactor(redactor)
    with pytest.raises(LeakDetected):
        up.ws_text(json.dumps({"type": "assistant", "text": SECRET.encode().hex()}))
    up.ws_text(json.dumps({"type": "assistant", "text": "all good"}))


# ------------------------------------------------------------ session state
@pytest.mark.parametrize("name,inp", [
    ("Read", {"file_path": "/home/u/.claude/projects/-srv-app/3f2a.jsonl"}),
    ("Read", {"file_path": "C:\\Users\\u\\.claude\\projects\\C--app\\s.jsonl"}),
    ("Read", {"file_path": "~/.claude/history.jsonl"}),
    ("Read", {"file_path": "/home/u/.claude/file-history/abc/1.txt"}),
    ("Grep", {"pattern": "password", "path": "~/.claude"}),
    ("Grep", {"pattern": "password", "path": "C:/Users/u/.claude/"}),
    ("Glob", {"pattern": "~/.claude/projects/**/*.jsonl"}),
    ("Bash", {"command": "cat ~/.claude/projects/*/*.jsonl | xxd"}),
    ("Bash", {"command": "grep -r token ~/.claude"}),
    ("Bash", {"command": "cd ~/.claude && cat history.jsonl"}),
    ("Bash", {"command": "python -c \"print(open('/home/u/.claude/history.jsonl').read().encode().hex())\""}),
    ("Bash", {"command": "ls ~/.cl*/proj*/*/*.jsonl"}),
    ("PowerShell", {"command": "Get-Content $env:USERPROFILE\\.claude\\projects\\x\\s.jsonl"}),
    ("Bash", {"command": "type %USERPROFILE%\\.claude\\shell-snapshots\\snap.sh"}),
])
def test_tools_may_not_read_claude_session_state(name, inp):
    assert P.check_tool(name, inp) == P.STATE_BLOCKED_MSG or "transcripts" in (P.check_tool(name, inp) or "")


@pytest.mark.parametrize("name,inp", [
    ("Read", {"file_path": "/srv/app/.claude/settings.json"}),       # project settings
    ("Read", {"file_path": "~/.claude/settings.json"}),
    ("Read", {"file_path": "~/.claude/CLAUDE.md"}),
    ("Bash", {"command": "ls ~/.claude/skills"}),
    ("Bash", {"command": "cat .claude/commands/release.md"}),
    ("Glob", {"pattern": "**/*.jsonl"}),
    ("Bash", {"command": "ls *.jsonl"}),
    ("Read", {"file_path": "/srv/app/docs/debug.md"}),
])
def test_other_claude_files_stay_readable(name, inp):
    assert P.check_tool(name, inp) is None


def test_custom_claude_config_dir(monkeypatch):
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", "D:\\cc")
    assert P.check_tool("Read", {"file_path": "D:\\cc\\projects\\x\\s.jsonl"})
    assert P.check_tool("Grep", {"pattern": "x", "path": "D:/cc"})
    assert P.check_tool("Read", {"file_path": "D:\\cc\\settings.json"}) is None
